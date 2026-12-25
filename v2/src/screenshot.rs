//! v2.8 — captura da viewport da aba ativa via WebView2 `CapturePreview`
//! (PNG) e codificação em base64 para o contexto multimodal da IA.

use base64::Engine as _;

/// Codifica bytes PNG em base64 padrão (sem prefixo `data:`).
pub fn encode_png_base64(png: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(png)
}

/// Confere a assinatura PNG (8 bytes mágicos) antes de aceitar a captura.
pub fn is_png(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && bytes[..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]
}

/// Dispara `CapturePreview` (PNG) no webview e entrega o resultado no callback
/// `on_done`, chamado na thread de UI quando o WebView2 concluir (ou falhar).
#[cfg(windows)]
pub fn capture_png_async<F>(webview: &wry::WebView, on_done: F) -> Result<(), String>
where
    F: FnOnce(Result<Vec<u8>, String>) + Send + 'static,
{
    use std::cell::RefCell;
    use std::rc::Rc;

    use webview2_com::Microsoft::Web::WebView2::Win32::COREWEBVIEW2_CAPTURE_PREVIEW_IMAGE_FORMAT_PNG;
    use webview2_com::CapturePreviewCompletedHandler;
    use windows::Win32::Foundation::HGLOBAL;
    use windows::Win32::System::Com::StructuredStorage::CreateStreamOnHGlobal;
    use wry::WebViewExtWindows;

    let core = webview.webview();
    let stream = unsafe { CreateStreamOnHGlobal(HGLOBAL(std::ptr::null_mut()), true) }
        .map_err(|e| format!("CreateStreamOnHGlobal: {e}"))?;
    let stream_for_read = stream.clone();
    let done = Rc::new(RefCell::new(Some(on_done)));
    let handler = CapturePreviewCompletedHandler::create(Box::new(move |result| {
        let outcome = match result {
            Ok(()) => read_stream_png(&stream_for_read),
            Err(err) => Err(format!("CapturePreview falhou: {err}")),
        };
        if let Some(callback) = done.borrow_mut().take() {
            callback(outcome);
        }
        Ok(())
    }));
    unsafe {
        core.CapturePreview(
            COREWEBVIEW2_CAPTURE_PREVIEW_IMAGE_FORMAT_PNG,
            &stream,
            &handler,
        )
    }
    .map_err(|e| format!("CapturePreview: {e}"))
}

/// Lê o PNG inteiro do `IStream` (posiciona no início, mede por `Stat` e lê
/// em blocos até o fim).
#[cfg(windows)]
fn read_stream_png(stream: &windows::Win32::System::Com::IStream) -> Result<Vec<u8>, String> {
    use windows::Win32::System::Com::{STATFLAG_DEFAULT, STATSTG, STREAM_SEEK_SET};

    unsafe { stream.Seek(0, STREAM_SEEK_SET, None) }
        .map_err(|e| format!("Seek do stream: {e}"))?;
    let mut stat = STATSTG::default();
    unsafe { stream.Stat(&mut stat, STATFLAG_DEFAULT) }
        .map_err(|e| format!("Stat do stream: {e}"))?;
    let size = stat.cbSize as usize;
    if size == 0 || size > 64 * 1024 * 1024 {
        return Err(format!("tamanho de captura inválido: {size} bytes"));
    }
    let mut bytes = vec![0u8; size];
    let mut filled = 0usize;
    while filled < size {
        let mut read: u32 = 0;
        let hr = unsafe {
            stream.Read(
                bytes[filled..].as_mut_ptr() as *mut core::ffi::c_void,
                (size - filled) as u32,
                Some(&mut read),
            )
        };
        if hr.is_err() {
            return Err(format!("Read do stream falhou: {hr:?}"));
        }
        if read == 0 {
            break;
        }
        filled += read as usize;
    }
    bytes.truncate(filled);
    if !is_png(&bytes) {
        return Err("captura não é um PNG válido".to_string());
    }
    Ok(bytes)
}

#[cfg(not(windows))]
pub fn capture_png_async<F>(_webview: &wry::WebView, _on_done: F) -> Result<(), String>
where
    F: FnOnce(Result<Vec<u8>, String>) + Send + 'static,
{
    Err("captura de tela disponível apenas no Windows".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_png_base64_without_data_prefix() {
        let png = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x01];
        assert!(is_png(&png));
        assert!(!is_png(&png[..7]));
        assert!(!is_png(b"not a png"));
        let encoded = encode_png_base64(&png);
        assert!(!encoded.starts_with("data:"));
        assert_eq!(encoded, "iVBORw0KGgoAAQ==");
    }
}
