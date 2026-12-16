// VPS Desk — Copyright (c) 2026 MiKoChanCCC (https://github.com/MiKoChanCCC)
// Repository: https://github.com/MiKoChanCCC/vps-desk

pub const APP_AUTHOR_URL: &str = "https://github.com/MiKoChanCCC";
pub const APP_REPO_URL: &str = "https://github.com/MiKoChanCCC/vps-desk";

pub mod commands;
pub mod intel;
pub mod models;
pub mod rdp;
pub mod ssh;
pub mod store;
pub mod wireguard;

use crate::commands::AppState;
use crate::rdp::launcher::cleanup_windows_rdp_credential;
use std::sync::atomic::{AtomicBool, Ordering};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, RunEvent, WindowEvent};

static QUITTING: AtomicBool = AtomicBool::new(false);

fn show_main_window(app: &AppHandle) {
    let window = app
        .get_webview_window("main")
        .or_else(|| app.webview_windows().values().next().cloned());
    if let Some(win) = window {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

fn setup_system_tray(app: &tauri::App) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app, "tray_show", "显示主窗口", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "tray_quit", "退出 VPS Desk", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show_item, &quit_item])?;

    let mut builder = TrayIconBuilder::with_id("main-tray")
        .tooltip("VPS Desk")
        .menu(&menu)
        .show_menu_on_left_click(cfg!(target_os = "macos"))
        .on_menu_event(|app, event| match event.id().as_ref() {
            "tray_show" => show_main_window(app),
            "tray_quit" => {
                QUITTING.store(true, Ordering::SeqCst);
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if cfg!(not(target_os = "macos")) {
                match event {
                    TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    }
                    | TrayIconEvent::DoubleClick {
                        button: MouseButton::Left,
                        ..
                    } => {
                        show_main_window(tray.app_handle());
                    }
                    _ => {}
                }
            }
        });

    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }

    builder.build(app)?;
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app = tauri::Builder::default()
        .setup(|app| {
            cleanup_windows_rdp_credential();
            let data_dir = app
                .path()
                .app_data_dir()
                .expect("failed to resolve app data directory");
            app.manage(AppState::new(data_dir));
            setup_system_tray(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if !QUITTING.load(Ordering::SeqCst) {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::list_profiles,
            commands::delete_profile,
            commands::confirm_host_key,
            commands::has_active_rdp_tunnel,
            commands::connect_server,
            commands::disconnect_server,
            commands::inspect_server,
            commands::probe_egress_ip,
            commands::lookup_ip_intel,
            commands::detect_local_public_ip,
            commands::start_deploy_step,
            commands::resume_job,
            commands::get_work_account,
            commands::get_magpie_info,
            commands::start_magpie_tunnel,
            commands::stop_magpie_tunnel,
            rdp::clipboard::get_rdp_clipboard_status,
            commands::get_rdp_preferences,
            commands::save_rdp_preferences,
            commands::get_wireguard_config,
            commands::save_wireguard_config,
            commands::get_wireguard_info,
            commands::get_hotspot_status,
            commands::start_wireguard_hotspot,
            commands::stop_wireguard_hotspot,
            commands::open_remote_desktop,
            commands::open_ssh_terminal,
            commands::open_external_url,
        ])
        .build(tauri::generate_context!())
        .expect("error while building VPS Desk");

    app.run(|app_handle, event| match event {
        #[cfg(target_os = "macos")]
        RunEvent::Reopen { .. } => {
            show_main_window(app_handle);
        }
        RunEvent::ExitRequested { .. } => {
            QUITTING.store(true, Ordering::SeqCst);
        }
        RunEvent::Exit => {
            cleanup_windows_rdp_credential();
            if let Some(state) = app_handle.try_state::<AppState>() {
                tauri::async_runtime::block_on(state.teardown_active());
            }
        }
        _ => {}
    });
}
