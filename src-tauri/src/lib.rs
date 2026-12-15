pub mod commands;
pub mod intel;
pub mod models;
pub mod rdp;
pub mod ssh;
pub mod store;
pub mod wireguard;

use crate::commands::AppState;
use crate::rdp::launcher::cleanup_windows_rdp_credential;
use tauri::{Manager, RunEvent};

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
            Ok(())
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

    app.run(|app_handle, event| {
        if let RunEvent::Exit = event {
            cleanup_windows_rdp_credential();
            if let Some(state) = app_handle.try_state::<AppState>() {
                tauri::async_runtime::block_on(state.teardown_active());
            }
        }
    });
}
