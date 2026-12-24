//! Windows Service Control Manager integration: `veylon-node service-run --dir DIR` is the command
//! registered by packaging/windows/install-service.ps1. Stop/shutdown requests end the process
//! (the node's storage is append-only and replays cleanly on the next start).
#![cfg(windows)]
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;
use windows_service::service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

pub const SERVICE_NAME: &str = "VeylonNode";
static DIR: OnceLock<Option<PathBuf>> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

pub fn run(dir: Option<PathBuf>) -> Result<(), String> {
    let _ = DIR.set(dir);
    crate::selfupdate::AS_SERVICE.store(true, std::sync::atomic::Ordering::Relaxed);
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(|e| format!("not started by the Windows service manager: {e}"))
}

fn service_main(_args: Vec<OsString>) {
    let handler = move |ev| match ev {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            crate::door::release_mappings();
            std::process::exit(0)
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(h) = service_control_handler::register(SERVICE_NAME, handler) else { return };
    let _ = h.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });
    let dir = DIR.get().cloned().flatten();
    let code = match crate::pow_cli::load(dir).and_then(|(cfg, path)| crate::pownode::run(cfg, Some(path))) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            1
        }
    };
    let _ = h.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(code),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });
}
