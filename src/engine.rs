use crate::scan;
use std::{path::PathBuf, sync::atomic::AtomicBool};

#[derive(Debug)]
pub struct Components {
    pub nmap: Result<(PathBuf, String), String>,
    pub npcap: Result<(), String>,
}

impl Components {
    pub fn detect() -> Self {
        let npcap = driver();
        let nmap = scan::find_nmap()
            .ok_or_else(|| "Не найден в Program Files или PATH.".to_owned())
            .and_then(|path| scan::version(&path, &AtomicBool::new(false)).map(|v| (path, v)));
        Self { nmap, npcap }
    }
    pub fn enhanced(&self) -> Option<&PathBuf> {
        self.npcap.as_ref().ok()?;
        Some(&self.nmap.as_ref().ok()?.0)
    }
}

#[cfg(windows)]
fn driver() -> Result<(), String> {
    use std::{io, ptr};
    use windows_sys::{
        Win32::{
            Foundation::ERROR_SERVICE_DOES_NOT_EXIST,
            System::{Registry::*, Services::*},
        },
        core::w,
    };
    // SAFETY: local service manager, read-only handles, valid UTF-16 literals.
    // Save the last error before closing the handles.
    let mut status = SERVICE_STATUS::default();
    unsafe {
        let manager = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return Err(format!(
                "Нет доступа к диспетчеру служб: {}",
                io::Error::last_os_error()
            ));
        }
        let service = OpenServiceW(manager, w!("npcap"), SERVICE_QUERY_STATUS);
        let opened = !service.is_null();
        let success = opened && QueryServiceStatus(service, &mut status) != 0;
        let error = io::Error::last_os_error();
        if opened {
            CloseServiceHandle(service);
        }
        CloseServiceHandle(manager);
        if !success {
            if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
                return Err("Драйвер не установлен.".into());
            }
            return Err(format!("Не удалось проверить службу npcap: {error}"));
        }
    }
    if status.dwCurrentState != SERVICE_RUNNING {
        return Err("Служба npcap не запущена. Попросите администратора запустить её или восстановить установку Npcap.".into());
    }
    let mut admin_only = 0u32;
    let mut size = size_of::<u32>() as u32;
    // SAFETY: the result buffer and its size describe one DWORD.
    let read = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!("SYSTEM\\CurrentControlSet\\Services\\npcap\\Parameters"),
            w!("AdminOnly"),
            RRF_RT_REG_DWORD,
            ptr::null_mut(),
            ptr::from_mut(&mut admin_only).cast(),
            &mut size,
        )
    };
    if read == 0 && admin_only != 0 && !scan::can_detect_os() {
        return Err(
            "Доступ к Npcap ограничен. Запустите LAN Scanner от имени администратора.".into(),
        );
    }
    let system =
        PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()))
            .join("System32");
    if ![system.join("Npcap"), system]
        .iter()
        .any(|dir| dir.join("wpcap.dll").is_file() && dir.join("Packet.dll").is_file())
    {
        return Err("Не найдены библиотеки Npcap. Восстановите установку драйвера.".into());
    }
    Ok(())
}

#[cfg(not(windows))]
fn driver() -> Result<(), String> {
    Ok(())
}
