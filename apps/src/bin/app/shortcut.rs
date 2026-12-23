//! Desktop and menu shortcut. The Windows zip and the Linux archive have no installer, so the first
//! start creates the shortcut once. `veylon-app --no-shortcut` (or VEYLON_NO_SHORTCUT=1) skips it,
//! `veylon-app --make-shortcut` makes it again, `veylon-app --remove-shortcut` removes it.
use std::path::PathBuf;

fn marker() -> Option<PathBuf> {
    let base = if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from)?
    } else {
        std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?
    };
    Some(base.join("Veylon").join("shortcut-made"))
}

#[cfg(windows)]
fn windows_shortcut(exe: &std::path::Path, remove: bool) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    let script = if remove {
        "foreach($d in @([Environment]::GetFolderPath('Desktop'),[Environment]::GetFolderPath('Programs'))){ $f=Join-Path $d 'Veylon.lnk'; if(Test-Path $f){Remove-Item $f -Force} }"
    } else {
        "$e=$env:VEY_EXE; $w=Split-Path $e; $sh=New-Object -ComObject WScript.Shell; foreach($d in @([Environment]::GetFolderPath('Desktop'),[Environment]::GetFolderPath('Programs'))){ $l=$sh.CreateShortcut((Join-Path $d 'Veylon.lnk')); $l.TargetPath=$e; $l.WorkingDirectory=$w; $l.IconLocation=$e+',0'; $l.Description='Veylon wallet, node and miner'; $l.Save() }"
    };
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script])
        .env("VEY_EXE", exe)
        .creation_flags(0x0800_0000)
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(if remove { "shortcut removed from the Desktop and the Start menu".into() } else { "shortcut \"Veylon\" created on the Desktop and in the Start menu".into() })
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

#[cfg(not(windows))]
fn linux_shortcut(exe: &std::path::Path, remove: bool) -> Result<String, String> {
    let home = PathBuf::from(std::env::var_os("HOME").ok_or("HOME is not set")?);
    let apps = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).unwrap_or_else(|| home.join(".local/share")).join("applications");
    let entry = apps.join("veylon.desktop");
    let desk = std::process::Command::new("xdg-user-dir").arg("DESKTOP").output().ok().and_then(|o| String::from_utf8(o.stdout).ok()).map(|s| PathBuf::from(s.trim())).filter(|p| p.is_dir()).unwrap_or_else(|| home.join("Desktop"));
    let on_desk = desk.join("veylon.desktop");
    if remove {
        let _ = std::fs::remove_file(&entry);
        let _ = std::fs::remove_file(&on_desk);
        return Ok("shortcut removed from the applications menu and the Desktop".into());
    }
    let quoted = exe.display().to_string().replace('\\', "\\\\").replace('"', "\\\"");
    let text = format!("[Desktop Entry]\nType=Application\nName=Veylon\nComment=Veylon wallet, node and miner\nExec=\"{quoted}\"\nPath={}\nTerminal=false\nCategories=Network;Finance;\n", exe.parent().map(|p| p.display().to_string()).unwrap_or_default());
    std::fs::create_dir_all(&apps).map_err(|e| e.to_string())?;
    std::fs::write(&entry, &text).map_err(|e| e.to_string())?;
    let mut place = String::from("the applications menu");
    if desk.is_dir() {
        if std::fs::write(&on_desk, &text).is_ok() {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&on_desk, std::fs::Permissions::from_mode(0o755));
            place.push_str(" and the Desktop");
        }
    }
    Ok(format!("shortcut \"Veylon\" created in {place}"))
}

fn apply(remove: bool) -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    #[cfg(windows)]
    return windows_shortcut(&exe, remove);
    #[cfg(not(windows))]
    return linux_shortcut(&exe, remove);
}

/// Handles the three flags. Returns true when the program should exit (a flag was given).
pub fn handle_args(args: &[String]) -> bool {
    let has = |f: &str| args.iter().any(|a| a == f);
    if has("--make-shortcut") || has("--remove-shortcut") {
        let remove = has("--remove-shortcut");
        match apply(remove) {
            Ok(m) => {
                println!("{m}");
                if let Some(mk) = marker() {
                    if remove { let _ = std::fs::remove_file(mk); } else { let _ = std::fs::create_dir_all(mk.parent().unwrap()); let _ = std::fs::write(mk, "1"); }
                }
            }
            Err(e) => eprintln!("shortcut failed: {e}"),
        }
        return true;
    }
    false
}

/// Windows: the zip has no installer. When the program is started from a folder that is not the install
/// folder (for example Downloads) and nothing is installed yet, install it (copy to %LOCALAPPDATA%\Veylon\app,
/// shortcuts with the icon, start at sign-in) and open the installed copy. Returns true when the installed
/// copy was opened and this process should exit. Any failure just means: keep running from here.
pub fn auto_install(args: &[String]) -> bool {
    if !cfg!(windows) || args.iter().any(|a| a == "--no-install" || a == "--no-shortcut") || std::env::var_os("VEYLON_NO_SHORTCUT").is_some() || std::env::var_os("VEYLON_NO_INSTALL").is_some() {
        return false;
    }
    let (here, there) = (veylon_desktop::exe_dir(), veylon_desktop::install_dir());
    if std::fs::canonicalize(&here).ok() == std::fs::canonicalize(&there).ok() {
        return false;
    }
    let name = std::env::current_exe().ok().and_then(|p| p.file_name().map(|n| n.to_owned()));
    let Some(name) = name else { return false };
    if there.join(&name).exists() || there.join("veylon-app.exe").exists() {
        return false;
    }
    if veylon_desktop::install().is_err() {
        return false;
    }
    let _ = veylon_desktop::set_autostart(true);
    let installed = there.join(&name);
    let installed = if installed.exists() { installed } else { there.join("veylon-app.exe") };
    std::process::Command::new(installed).current_dir(&there).args(args.iter().skip(1)).spawn().is_ok()
}

/// Once per computer: create the shortcut on the first start.
pub fn first_start(args: &[String]) {
    if args.iter().any(|a| a == "--no-shortcut") || std::env::var_os("VEYLON_NO_SHORTCUT").is_some() {
        return;
    }
    let Some(mk) = marker() else { return };
    if mk.exists() {
        return;
    }
    if apply(false).is_ok() {
        let _ = std::fs::create_dir_all(mk.parent().unwrap());
        let _ = std::fs::write(mk, "1");
    }
}
