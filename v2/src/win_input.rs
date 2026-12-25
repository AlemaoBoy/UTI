//! v2.8 — injeção nativa de mouse/teclado (Win32 `SendInput`) para as
//! ferramentas `click` e `fill` da IA.
//!
//! Sites que checam `event.isTrusted` ignoram eventos sintéticos de JS;
//! eventos injetados pelo `SendInput` chegam ao WebView2 como entrada real do
//! SO. A conversão de coordenadas CSS da viewport para pixels físicos da tela
//! fica em [`css_to_screen`] (pura, testável sem janela).

/// Converte um ponto em pixels CSS da viewport da aba para coordenadas
/// físicas da tela.
///
/// - `client_origin`: origem (0,0) da área cliente da janela em pixels físicos
///   (`ClientToScreen`).
/// - `content_offset_dip`: deslocamento lógico (DIP) do webview da aba dentro
///   da área cliente (ex.: `(0, CHROME_HEIGHT)`).
/// - `css_point`: ponto em pixels CSS relativo à viewport da aba.
/// - `zoom`: fator de zoom da aba (CSS px × zoom = DIP).
/// - `scale`: fator de escala do monitor (`window.scale_factor()`).
pub fn css_to_screen(
    client_origin: (i32, i32),
    content_offset_dip: (f64, f64),
    css_point: (f64, f64),
    zoom: f64,
    scale: f64,
) -> (i32, i32) {
    let x = client_origin.0 as f64 + (content_offset_dip.0 + css_point.0 * zoom) * scale;
    let y = client_origin.1 as f64 + (content_offset_dip.1 + css_point.1 * zoom) * scale;
    (x.round() as i32, y.round() as i32)
}

/// Move o cursor para `(x, y)` na tela e injeta um clique esquerdo nativo.
pub fn click_at(x: i32, y: i32) -> Result<(), String> {
    imp::click_at(x, y)
}

/// Seleciona todo o conteúdo do campo focado (Ctrl+A nativo).
pub fn select_all() -> Result<(), String> {
    imp::select_all()
}

/// Digita `text` como eventos de teclado Unicode nativos.
pub fn type_text(text: &str) -> Result<(), String> {
    imp::type_text(text)
}

/// Traz a janela para o primeiro plano antes de injetar entrada.
pub fn focus_window(hwnd: isize) {
    imp::focus_window(hwnd)
}

/// Origem da área cliente da janela em coordenadas físicas da tela.
pub fn client_origin_screen(hwnd: isize) -> Result<(i32, i32), String> {
    imp::client_origin_screen(hwnd)
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;

    use windows::Win32::Foundation::{HWND, POINT};
    use windows::Win32::Graphics::Gdi::ClientToScreen;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYBD_EVENT_FLAGS,
        KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, MOUSEINPUT, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP,
        MOUSE_EVENT_FLAGS, VIRTUAL_KEY, VK_A, VK_CONTROL,
    };
    use windows::Win32::UI::WindowsAndMessaging::{SetCursorPos, SetForegroundWindow};

    fn hwnd(raw: isize) -> HWND {
        HWND(raw as *mut c_void)
    }

    fn send(inputs: &[INPUT]) -> Result<(), String> {
        let sent = unsafe { SendInput(inputs, std::mem::size_of::<INPUT>() as i32) };
        if sent as usize != inputs.len() {
            return Err(format!(
                "SendInput enviou {sent} de {} eventos",
                inputs.len()
            ));
        }
        Ok(())
    }

    fn mouse(flags: MOUSE_EVENT_FLAGS) -> INPUT {
        INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: 0,
                    dy: 0,
                    mouseData: 0,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    }

    fn key(vk: VIRTUAL_KEY, scan: u16, flags: KEYBD_EVENT_FLAGS) -> INPUT {
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: vk,
                    wScan: scan,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    }

    pub fn focus_window(raw: isize) {
        if raw != 0 {
            unsafe {
                let _ = SetForegroundWindow(hwnd(raw));
            }
        }
    }

    pub fn client_origin_screen(raw: isize) -> Result<(i32, i32), String> {
        if raw == 0 {
            return Err("janela sem HWND".to_string());
        }
        let mut point = POINT { x: 0, y: 0 };
        let ok = unsafe { ClientToScreen(hwnd(raw), &mut point) };
        if !ok.as_bool() {
            return Err("ClientToScreen falhou".to_string());
        }
        Ok((point.x, point.y))
    }

    pub fn click_at(x: i32, y: i32) -> Result<(), String> {
        unsafe { SetCursorPos(x, y).map_err(|e| format!("SetCursorPos: {e}"))? };
        // Dá tempo do WebView2 processar o movimento antes do botão.
        std::thread::sleep(std::time::Duration::from_millis(30));
        send(&[mouse(MOUSEEVENTF_LEFTDOWN), mouse(MOUSEEVENTF_LEFTUP)])
    }

    pub fn select_all() -> Result<(), String> {
        send(&[
            key(VK_CONTROL, 0, KEYBD_EVENT_FLAGS(0)),
            key(VK_A, 0, KEYBD_EVENT_FLAGS(0)),
            key(VK_A, 0, KEYEVENTF_KEYUP),
            key(VK_CONTROL, 0, KEYEVENTF_KEYUP),
        ])
    }

    pub fn type_text(text: &str) -> Result<(), String> {
        let mut inputs = Vec::new();
        for unit in text.encode_utf16() {
            inputs.push(key(VIRTUAL_KEY(0), unit, KEYEVENTF_UNICODE));
            inputs.push(key(
                VIRTUAL_KEY(0),
                unit,
                KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
            ));
        }
        if inputs.is_empty() {
            return Ok(());
        }
        // Lotes pequenos evitam estourar buffers de entrada de apps lentos.
        for chunk in inputs.chunks(64) {
            send(chunk)?;
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn click_at(_x: i32, _y: i32) -> Result<(), String> {
        Err("injeção nativa disponível apenas no Windows".to_string())
    }

    pub fn select_all() -> Result<(), String> {
        Err("injeção nativa disponível apenas no Windows".to_string())
    }

    pub fn type_text(_text: &str) -> Result<(), String> {
        Err("injeção nativa disponível apenas no Windows".to_string())
    }

    pub fn focus_window(_raw: isize) {}

    pub fn client_origin_screen(_raw: isize) -> Result<(i32, i32), String> {
        Err("injeção nativa disponível apenas no Windows".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn css_to_screen_applies_content_offset_zoom_and_scale() {
        // Janela em (100, 50), conteúdo abaixo do chrome (0, 84), 100% e 1.0.
        assert_eq!(
            css_to_screen((100, 50), (0.0, 84.0), (200.0, 300.0), 1.0, 1.0),
            (300, 434)
        );
        // Zoom 110%: CSS px × 1.1 antes de somar o offset.
        assert_eq!(
            css_to_screen((0, 0), (0.0, 84.0), (100.0, 100.0), 1.1, 1.0),
            (110, 194)
        );
        // Escala 1.5 (150%): offset e ponto escalam juntos.
        assert_eq!(
            css_to_screen((10, 20), (0.0, 84.0), (100.0, 200.0), 1.0, 1.5),
            (160, 446)
        );
        // Arredondamento para o pixel físico mais próximo.
        assert_eq!(
            css_to_screen((0, 0), (0.0, 0.0), (10.4, 10.6), 1.0, 1.0),
            (10, 11)
        );
    }
}
