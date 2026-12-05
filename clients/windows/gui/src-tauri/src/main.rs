//! NEXUS VPN — interface do Windows (janela + ícone da bandeja).
//!
//! O túnel roda no serviço `NexusVPN` (SYSTEM). Esta interface fala com ele pelo
//! named pipe `\\.\pipe\nexus-vpn`, protegido por ACL (somente usuários com logon
//! interativo e administradores). Fechar a janela só a esconde: a VPN continua.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde_json::Value;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, WindowEvent};

const PIPE: &str = r"\\.\pipe\nexus-vpn";
const TRAY_ON: &[u8] = include_bytes!("../icons/tray-on.png");
const TRAY_OFF: &[u8] = include_bytes!("../icons/tray-off.png");

static QUITTING: AtomicBool = AtomicBool::new(false);

/// Requisição HTTP/1.0 sobre o named pipe (o serviço fecha a conexão ao responder).
fn pipe_call(method: &str, path: &str, body: Option<&Value>) -> Result<(u16, Value), String> {
    let payload = body.map(|b| b.to_string()).unwrap_or_default();
    let mut last_err = String::new();
    for _ in 0..20 {
        match std::fs::OpenOptions::new().read(true).write(true).open(PIPE) {
            Ok(mut f) => {
                let req = format!(
                    "{method} {path} HTTP/1.0\r\nHost: nexus\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
                    payload.len()
                );
                f.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
                let mut buf = Vec::new();
                f.read_to_end(&mut buf).map_err(|e| e.to_string())?;
                return parse_response(&buf);
            }
            Err(e) => {
                // ERROR_PIPE_BUSY (231): todas as instâncias ocupadas — tenta de novo
                last_err = e.to_string();
                if e.raw_os_error() == Some(2) {
                    return Err("O serviço NEXUS VPN não está em execução. Reinstale o aplicativo ou inicie o serviço \"NEXUS VPN\" em services.msc.".into());
                }
                if e.raw_os_error() == Some(5) {
                    return Err("Acesso negado ao serviço NEXUS VPN (somente usuários locais autorizados).".into());
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    Err(format!("serviço ocupado: {last_err}"))
}

fn parse_response(buf: &[u8]) -> Result<(u16, Value), String> {
    let text = String::from_utf8_lossy(buf);
    let (head, body) = text.split_once("\r\n\r\n").ok_or("resposta inválida do serviço")?;
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or("status inválido")?;
    let v = serde_json::from_str::<Value>(body).unwrap_or(Value::String(body.to_string()));
    Ok((status, v))
}

#[tauri::command]
async fn ipc(method: String, path: String, body: Option<Value>) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let (status, data) = pipe_call(&method, &path, body.as_ref())?;
        Ok(serde_json::json!({ "status": status, "data": data }))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn quit_ui(app: AppHandle) {
    QUITTING.store(true, Ordering::SeqCst);
    app.exit(0);
}

fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

fn setup_tray(app: &AppHandle) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "Abrir NEXUS VPN", true, None::<&str>)?;
    let toggle = MenuItem::with_id(app, "toggle", "Conectar / Desconectar", true, None::<&str>)?;
    let close_ui = MenuItem::with_id(app, "close_ui", "Fechar interface (VPN continua)", true, None::<&str>)?;
    let quit_all = MenuItem::with_id(app, "quit_all", "Desconectar e sair", true, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let menu = Menu::with_items(app, &[&open, &toggle, &sep, &close_ui, &quit_all])?;
    let off = Image::from_bytes(TRAY_OFF)?;
    TrayIconBuilder::with_id("main")
        .icon(off)
        .tooltip("NEXUS VPN")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, ev| match ev.id.as_ref() {
            "open" => show_main(app),
            "toggle" => {
                let app = app.clone();
                std::thread::spawn(move || {
                    let connected = pipe_call("GET", "/status", None)
                        .map(|(_, s)| s["state"].as_str().map(|x| x != "disconnected" && x != "error").unwrap_or(false))
                        .unwrap_or(false);
                    let path = if connected { "/disconnect" } else { "/connect" };
                    if pipe_call("POST", path, None).map(|(s, _)| s >= 300).unwrap_or(true) {
                        show_main(&app);
                    }
                });
            }
            "close_ui" => {
                QUITTING.store(true, Ordering::SeqCst);
                app.exit(0);
            }
            "quit_all" => {
                let _ = pipe_call("POST", "/disconnect", None);
                QUITTING.store(true, Ordering::SeqCst);
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, ev| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = ev {
                show_main(tray.app_handle());
            }
        })
        .build(app)?;

    // Atualiza ícone e dica da bandeja conforme o estado do serviço.
    let handle = app.clone();
    std::thread::spawn(move || {
        let on = Image::from_bytes(TRAY_ON).ok();
        let off = Image::from_bytes(TRAY_OFF).ok();
        let mut last = String::new();
        loop {
            let (tip, is_on) = match pipe_call("GET", "/status", None) {
                Ok((_, s)) => {
                    let st = s["state"].as_str().unwrap_or("").to_string();
                    let label = match st.as_str() {
                        "connected" => format!("NEXUS VPN — conectado ({} online)", s["online_peers"].as_u64().unwrap_or(0)),
                        "connecting" => "NEXUS VPN — conectando…".to_string(),
                        "error" => "NEXUS VPN — erro".to_string(),
                        _ => "NEXUS VPN — desconectado".to_string(),
                    };
                    (label, st == "connected")
                }
                Err(_) => ("NEXUS VPN — serviço indisponível".to_string(), false),
            };
            if tip != last {
                if let Some(tray) = handle.tray_by_id("main") {
                    let _ = tray.set_tooltip(Some(&tip));
                    let img = if is_on { on.clone() } else { off.clone() };
                    let _ = tray.set_icon(img);
                }
                last = tip;
            }
            std::thread::sleep(Duration::from_secs(3));
        }
    });
    Ok(())
}

fn main() {
    let start_hidden = std::env::args().any(|a| a == "--tray");
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| show_main(app)))
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec!["--tray"]),
        ))
        .invoke_handler(tauri::generate_handler![ipc, quit_ui])
        .setup(move |app| {
            setup_tray(app.handle())?;
            if !start_hidden {
                show_main(app.handle());
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if !QUITTING.load(Ordering::SeqCst) {
                    api.prevent_close(); // fechar a janela só esconde: a VPN segue no serviço
                    let _ = window.hide();
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("falha ao iniciar a interface NEXUS VPN");
}
