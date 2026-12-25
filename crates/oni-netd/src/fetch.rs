//! Busca de listas de filtro via motor Tor (sem DNS do sistema).
//!
//! `fetch_url` fala HTTP/1.1 direto pelo `TorEngine::connect` (TLS quando
//! `https`), segue até 5 redirecionamentos, aceita `Content-Length`, chunked e
//! corpo delimitado por EOF, e respeita o teto de bytes da lista.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_native_tls::TlsConnector;

use crate::tor::{BoxStream, TorEngine, Upstream};

/// Teto de bytes lidos por resposta (espelha o cap de lista do store).
pub const MAX_LIST_FETCH_BYTES: usize = 8 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Busca `url` (http ou https) usando apenas o `engine` (Tor), com timeout
/// total e teto de bytes. Retorna o corpo como `String`.
pub async fn fetch_url(
    engine: &dyn TorEngine,
    url: &str,
    timeout: Duration,
    max_bytes: usize,
) -> Result<String, String> {
    let limit = max_bytes.min(MAX_LIST_FETCH_BYTES);
    let max_bytes = if max_bytes == 0 { MAX_LIST_FETCH_BYTES } else { limit };
    match tokio::time::timeout(timeout, fetch_inner(engine, url, max_bytes)).await {
        Ok(result) => result,
        Err(_) => Err(format!("tempo esgotado após {}s", timeout.as_secs())),
    }
}

async fn fetch_inner(
    engine: &dyn TorEngine,
    url: &str,
    max_bytes: usize,
) -> Result<String, String> {
    let mut current = url::Url::parse(url).map_err(|e| format!("URL inválida: {e}"))?;
    for _ in 0..=MAX_REDIRECTS {
        let response = fetch_once(engine, &current, max_bytes).await?;
        match response {
            FetchOutcome::Redirect(next) => {
                current = next;
            }
            FetchOutcome::Body(body) => return Ok(body),
        }
    }
    Err(format!(
        "redirecionamentos demais (mais de {MAX_REDIRECTS})"
    ))
}

enum FetchOutcome {
    Redirect(url::Url),
    Body(String),
}

async fn fetch_once(
    engine: &dyn TorEngine,
    url: &url::Url,
    max_bytes: usize,
) -> Result<FetchOutcome, String> {
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(format!("esquema não suportado: {scheme}"));
    }
    let host = url
        .host_str()
        .ok_or_else(|| "URL sem host".to_string())?
        .to_string();
    let port = url.port_or_known_default().unwrap_or(80);
    let stream = engine
        .connect(&host, port)
        .await
        .map_err(|e| format!("falha ao conectar via Tor em {host}: {e}"))?;

    let mut stream: BoxStream = if scheme == "https" {
        let connector = native_tls::TlsConnector::new().map_err(|e| format!("TLS: {e}"))?;
        let connector = TlsConnector::from(connector);
        Box::new(
            connector
                .connect(&host, stream)
                .await
                .map_err(|e| format!("TLS com {host}: {e}"))?,
        )
    } else {
        stream
    };

    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: oni/2.5\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        url_request_target(url),
        host_header(url, &host, scheme)
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| format!("envio: {e}"))?;
    stream.flush().await.map_err(|e| format!("envio: {e}"))?;

    read_response(&mut *stream, url, max_bytes).await
}

fn url_request_target(url: &url::Url) -> String {
    let mut target = url.path().to_string();
    if target.is_empty() {
        target.push('/');
    }
    if let Some(query) = url.query() {
        target.push('?');
        target.push_str(query);
    }
    target
}

fn host_header(url: &url::Url, host: &str, scheme: &str) -> String {
    let default_port = if scheme == "https" { 443 } else { 80 };
    let host_part = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    match url.port() {
        Some(p) if p != default_port => format!("{host_part}:{p}"),
        _ => host_part,
    }
}

async fn read_response(
    stream: &mut dyn Upstream,
    url: &url::Url,
    max_bytes: usize,
) -> Result<FetchOutcome, String> {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 8192];

    // Lê até o fim do cabeçalho.
    let header_end = loop {
        if let Some(pos) = find_crlfcrlf(&buf) {
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err("cabeçalho HTTP grande demais".to_string());
        }
        let n = stream.read(&mut tmp).await.map_err(|e| format!("leitura: {e}"))?;
        if n == 0 {
            return Err("conexão fechada antes do cabeçalho".to_string());
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut body: Vec<u8> = buf[header_end + 4..].to_vec();

    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().ok_or_else(|| "resposta HTTP vazia".to_string())?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(format!("versão HTTP inesperada: {version}"));
    }
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("status HTTP inválido: {status_line}"))?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut location: Option<String> = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        match name.as_str() {
            "content-length" => {
                content_length = value.parse::<usize>().ok();
            }
            "transfer-encoding" => {
                if value
                    .split(',')
                    .any(|v| v.trim().eq_ignore_ascii_case("chunked"))
                {
                    chunked = true;
                }
            }
            "location" => location = Some(value.to_string()),
            _ => {}
        }
    }

    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        let loc = location.ok_or_else(|| format!("redirecionamento {status} sem Location"))?;
        let next = url
            .join(&loc)
            .map_err(|e| format!("Location inválido: {e}"))?;
        return Ok(FetchOutcome::Redirect(next));
    }
    if !(200..300).contains(&status) {
        return Err(format!("HTTP {status}"));
    }

    if chunked {
        let decoded = read_chunked(stream, body, max_bytes).await?;
        return Ok(FetchOutcome::Body(
            String::from_utf8_lossy(&decoded).into_owned(),
        ));
    }

    if let Some(len) = content_length {
        if len > max_bytes {
            return Err(format!("resposta grande demais ({len} bytes)"));
        }
        while body.len() < len {
            let n = stream.read(&mut tmp).await.map_err(|e| format!("leitura: {e}"))?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
            if body.len() > max_bytes {
                return Err("resposta grande demais".to_string());
            }
        }
        body.truncate(len);
    } else {
        loop {
            if body.len() > max_bytes {
                return Err("resposta grande demais".to_string());
            }
            let n = stream.read(&mut tmp).await.map_err(|e| format!("leitura: {e}"))?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        if body.len() > max_bytes {
            return Err("resposta grande demais".to_string());
        }
    }

    Ok(FetchOutcome::Body(
        String::from_utf8_lossy(&body).into_owned(),
    ))
}

async fn read_chunked(
    stream: &mut dyn Upstream,
    mut buf: Vec<u8>,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut out: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    let mut tmp = [0u8; 8192];
    loop {
        let line = loop {
            if let Some(rel) = find_crlf(&buf[pos..]) {
                let line = buf[pos..pos + rel].to_vec();
                pos += rel + 2;
                break line;
            }
            let n = stream.read(&mut tmp).await.map_err(|e| format!("leitura: {e}"))?;
            if n == 0 {
                return Err("conexão fechada no chunked".to_string());
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.len() > max_bytes + MAX_HEADER_BYTES {
                return Err("resposta chunked grande demais".to_string());
            }
        };
        let size_text = String::from_utf8_lossy(&line);
        let size_hex = size_text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("tamanho de chunk inválido: {size_hex:?}"))?;
        if size == 0 {
            break;
        }
        if out.len().saturating_add(size) > max_bytes {
            return Err("resposta grande demais".to_string());
        }
        while buf.len().saturating_sub(pos) < size + 2 {
            let n = stream.read(&mut tmp).await.map_err(|e| format!("leitura: {e}"))?;
            if n == 0 {
                return Err("conexão fechada no chunked".to_string());
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        out.extend_from_slice(&buf[pos..pos + size]);
        pos += size + 2;
        // Compacta o buffer consumido para não crescer sem limite.
        if pos > 64 * 1024 {
            buf.drain(..pos);
            pos = 0;
        }
    }
    Ok(out)
}

fn find_crlfcrlf(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(bytes: &[u8]) -> Option<usize> {
    bytes.windows(2).position(|w| w == b"\r\n")
}
