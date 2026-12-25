//! oni v2 — navegador (Rust + wry/WebView2), casco de laboratório da v2.
//!
//! Uso:
//!   oni-v2.exe                       abre o navegador
//!   oni-v2.exe <url|texto>           abre com a URL/busca inicial
//!   oni-v2.exe --smoke               verificação automatizada ponta a ponta
//!   oni-v2.exe --data-dir <pasta>    usa um perfil de dados alternativo

mod ai;
mod app;
mod data;
mod ipc;
mod permissions;
mod screenshot;
mod video;
mod win_input;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::window::WindowBuilder;

use app::{App, Smoke, UserEvent};

/// `%LOCALAPPDATA%\oni\v2` no Windows; `~/.local/share/oni/v2` em Unix.
fn default_data_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(local).join("oni").join("v2");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("oni")
            .join("v2");
    }
    PathBuf::from(".oni-v2")
}

struct Cli {
    smoke: bool,
    data_dir: PathBuf,
    initial_url: Option<String>,
}

fn parse_cli(args: &[String]) -> Cli {
    let mut smoke = false;
    let mut data_dir = default_data_dir();
    let mut initial_url = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--smoke" {
            smoke = true;
        } else if arg == "--data-dir" {
            if let Some(dir) = iter.next() {
                data_dir = PathBuf::from(dir);
            }
        } else if arg.starts_with("--") {
            // Flags futuras são ignoradas de propósito (compatibilidade de atalhos).
        } else if initial_url.is_none() {
            initial_url = Some(arg.clone());
        }
    }
    Cli {
        smoke,
        data_dir,
        initial_url,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cli = parse_cli(&args);
    let initial_url = cli
        .initial_url
        .unwrap_or_else(|| app::START_URL.to_string());

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let window = match WindowBuilder::new()
        .with_title("oni")
        .with_inner_size(LogicalSize::new(1280.0, 820.0))
        .with_min_inner_size(LogicalSize::new(760.0, 480.0))
        .build(&event_loop)
    {
        Ok(window) => window,
        Err(err) => {
            eprintln!("[oni] falha ao criar a janela: {err}");
            std::process::exit(1);
        }
    };

    let smoke = cli.smoke.then(Smoke::new);

    let mut app = match App::new(window, proxy, cli.data_dir, initial_url, smoke) {
        Ok(app) => app,
        Err(err) => {
            eprintln!("[oni] falha ao iniciar: {err}");
            std::process::exit(1);
        }
    };

    event_loop.run(move |event, _window_target, control_flow| {
        if app.smoke_active() {
            *control_flow = ControlFlow::WaitUntil(Instant::now() + Duration::from_millis(100));
        } else {
            *control_flow = ControlFlow::Wait;
        }

        match event {
            Event::NewEvents(_) => app.tick_smoke(),
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                *control_flow = ControlFlow::Exit;
            }
            Event::WindowEvent {
                event: WindowEvent::Resized(_),
                ..
            }
            | Event::WindowEvent {
                event: WindowEvent::ScaleFactorChanged { .. },
                ..
            } => app.on_resized(),
            Event::UserEvent(user_event) => app.handle_event(user_event),
            _ => {}
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_flags_and_url() {
        let cli = parse_cli(&[
            "--smoke".to_string(),
            "--data-dir".to_string(),
            "C:\\tmp\\oni".to_string(),
            "example.com".to_string(),
        ]);
        assert!(cli.smoke);
        assert_eq!(cli.data_dir, PathBuf::from("C:\\tmp\\oni"));
        assert_eq!(cli.initial_url.as_deref(), Some("example.com"));
    }

    #[test]
    fn cli_ignores_unknown_flags_and_defaults() {
        let cli = parse_cli(&["--future-flag".to_string()]);
        assert!(!cli.smoke);
        assert!(cli.initial_url.is_none());
        assert!(cli.data_dir.ends_with("oni/v2") || cli.data_dir.ends_with("oni\\v2"));
    }
}
