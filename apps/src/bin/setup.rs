//! Veylon-Setup.exe: ONE file that installs Veylon on Windows.
//! The release script appends the Windows package (a zip) and a 16-byte trailer to this program:
//!   [setup program][zip bytes]["VEYSET01"][zip length, u64 little endian]
//! Double-click: it unpacks the zip into %LOCALAPPDATA%\Veylon\app, makes the Desktop and Start menu shortcuts
//! (with the Veylon icon), turns on start at sign-in, and opens the app. No administrator rights are needed.
//! Wallet and chain data (%LOCALAPPDATA%\Veylon) are never touched. Safe to run again: it upgrades the programs.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const MAGIC: &[u8; 8] = b"VEYSET01";

fn say(m: &str) {
    println!("[veylon] {m}");
}

/// The zip appended to this program.
fn payload(exe: &[u8]) -> Result<&[u8], String> {
    if exe.len() < 16 || &exe[exe.len() - 16..exe.len() - 8] != MAGIC {
        return Err("this setup file has no program package inside (it was not made by the release script)".into());
    }
    let mut n = [0u8; 8];
    n.copy_from_slice(&exe[exe.len() - 8..]);
    let n = u64::from_le_bytes(n) as usize;
    if n == 0 || n > exe.len() - 16 {
        return Err("the package inside this setup file is damaged".into());
    }
    let end = exe.len() - 16;
    Ok(&exe[end - n..end])
}

fn run(cmd: &mut Command) -> Result<String, String> {
    let out = cmd.stdin(Stdio::null()).output().map_err(|e| e.to_string())?;
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if out.status.success() {
        Ok(text)
    } else {
        Err(text.trim().to_string())
    }
}

#[cfg(windows)]
fn no_window(c: &mut Command) -> &mut Command {
    use std::os::windows::process::CommandExt;
    c.creation_flags(0x0800_0000)
}
#[cfg(not(windows))]
fn no_window(c: &mut Command) -> &mut Command {
    c
}

fn ps(script: &str, dst: &Path) -> Result<String, String> {
    let mut c = Command::new("powershell.exe");
    c.args(["-NoProfile", "-NonInteractive", "-Command", script]).env("VEY_DST", dst);
    run(no_window(&mut c))
}

/// Closes the Veylon programs that run from the install folder. A running wallet send is never interrupted.
fn stop_programs(dst: &Path) -> Result<(), String> {
    let list = "$d=$env:VEY_DST; $p=@(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'veylon-*' -and $_.Path -and $_.Path.StartsWith($d, [StringComparison]::OrdinalIgnoreCase) });";
    let busy = ps(&format!("{list} @($p | Where-Object {{ $_.Name -eq 'veylon-wallet' }}).Count"), dst)?;
    if busy.trim() != "0" {
        return Err("a wallet transaction is still running. Wait until it finishes, then run this file again.".into());
    }
    ps(&format!("{list} $p | ForEach-Object {{ try {{ $_.Kill(); $_.WaitForExit(8000) | Out-Null }} catch {{}} }}"), dst)?;
    Ok(())
}

fn install() -> Result<(), String> {
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe = fs::read(&me).map_err(|e| format!("cannot read the setup file: {e}"))?;
    let zip = payload(&exe)?;
    let dst = veylon_desktop::install_dir();
    say(&format!("installing into {}", dst.display()));
    fs::create_dir_all(&dst).map_err(|e| format!("cannot create {}: {e}", dst.display()))?;
    stop_programs(&dst)?;
    let tmp: PathBuf = std::env::temp_dir().join(format!("veylon-setup-{}.zip", std::process::id()));
    fs::write(&tmp, zip).map_err(|e| e.to_string())?;
    say("unpacking the programs ...");
    let r = run(Command::new("tar").arg("-xf").arg(&tmp).arg("-C").arg(&dst));
    let _ = fs::remove_file(&tmp);
    r.map_err(|e| format!("could not unpack: {e}"))?;
    let console = dst.join("veylon-console.exe");
    if !console.is_file() {
        return Err("the package has no veylon-console.exe".into());
    }
    say("creating the shortcuts with the Veylon icon ...");
    run(Command::new(&console).arg("install")).map_err(|e| format!("shortcut step failed: {e}"))?;
    // VEYLON_SETUP_NO_SYSTEM (tests only): leave the sign-in start entry and the PATH of the real user alone
    let system = std::env::var_os("VEYLON_SETUP_NO_SYSTEM").is_none();
    if system {
        let _ = run(Command::new(&console).args(["autostart", "on"]));
    }
    // veylon-console and veylon-wallet work in every new terminal
    if system { let _ = ps("$d=$env:VEY_DST; $u=[Environment]::GetEnvironmentVariable('Path','User'); if(-not $u){$u=''}; if(($u -split ';') -notcontains $d){ [Environment]::SetEnvironmentVariable('Path',($u.TrimEnd(';')+';'+$d).TrimStart(';'),'User') }", &dst); }
    say("installed. Shortcuts \"Veylon\" are on the Desktop and in the Start menu. It starts when you sign in.");
    if std::env::var_os("VEYLON_SETUP_NO_START").is_none() {
        let app = dst.join("veylon-app.exe");
        if app.is_file() {
            let _ = Command::new(&app).current_dir(&dst).spawn();
            say("the Veylon window is opening.");
        }
    }
    Ok(())
}

fn main() {
    if !cfg!(windows) {
        eprintln!("[veylon] this setup is for Windows. On Linux use: curl -fsSL https://aegisai-sol.github.io/veylon-site/downloads/install-veylon.sh | sudo sh");
        std::process::exit(1);
    }
    println!("\n  V E Y L O N   setup\n");
    match install() {
        Ok(()) => {
            std::thread::sleep(std::time::Duration::from_secs(4));
        }
        Err(e) => {
            eprintln!("[veylon] ERROR: {e}");
            if std::env::var_os("VEYLON_SETUP_NO_WAIT").is_none() {
                eprintln!("Press Enter to close.");
                let mut s = String::new();
                let _ = std::io::stdin().read_line(&mut s);
            }
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_appended_package() {
        let mut f = b"program bytes".to_vec();
        let zip = b"PK-fake-zip";
        f.extend_from_slice(zip);
        f.extend_from_slice(MAGIC);
        f.extend_from_slice(&(zip.len() as u64).to_le_bytes());
        assert_eq!(payload(&f).unwrap(), zip);
    }

    #[test]
    fn refuses_a_file_without_a_package() {
        assert!(payload(b"just a program").is_err());
        let mut f = b"x".to_vec();
        f.extend_from_slice(MAGIC);
        f.extend_from_slice(&999u64.to_le_bytes());
        assert!(payload(&f).is_err());
    }
}
