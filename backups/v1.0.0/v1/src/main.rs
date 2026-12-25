//! oni v1 — protótipo de navegador (Rust + wry/WebView2, acesso normal à internet).
//!
//! Uso:
//!   oni-v1.exe            abre o navegador
//!   oni-v1.exe --smoke    verificação automatizada: chrome IPC -> example.com -> sai

mod app;
mod ipc;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::window::WindowBuilder;

use app::{App, Smoke, UserEvent};

/// %LOCALAPPDATA%\oni\v1 no Windows; ~/.local/share/oni/v1 em Unix.
fn data_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(local).join("oni").join("v1");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".local").join("share").join("oni").join("v1");
    }
    PathBuf::from(".oni-v1")
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let smoke_flag = args.iter().any(|arg| arg == "--smoke");
    let initial_url = args
        .iter()
        .find(|arg| !arg.starts_with("--"))
        .cloned()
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

    let smoke = smoke_flag.then(Smoke::new);

    let mut app = match App::new(window, proxy, data_dir(), initial_url, smoke) {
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
