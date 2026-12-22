//! Embeds the Veylon icon and version details into the Windows programs.
//! Works on Windows MSVC runners (via Windows SDK rc.exe), zigbuild (zig rc), and llvm-rc.
use std::{env, fs, path::PathBuf, process::Command};

fn find_windows_rc() -> Option<PathBuf> {
    if let Ok(status) = Command::new("rc.exe").arg("/?").output() {
        if status.status.success() || !status.stdout.is_empty() || !status.stderr.is_empty() {
            return Some(PathBuf::from("rc.exe"));
        }
    }
    let kits = PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if let Ok(entries) = fs::read_dir(&kits) {
        let mut versions: Vec<PathBuf> = entries.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
        versions.sort();
        for dir in versions.into_iter().rev() {
            for arch in ["x64", "arm64", "x86"] {
                let candidate = dir.join(arch).join("rc.exe");
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

fn main() {
    println!("cargo:rerun-if-changed=assets/veylon.ico");
    println!("cargo:rerun-if-changed=assets/icon.png");
    println!("cargo:rerun-if-env-changed=RC_ZIG");
    println!("cargo:rerun-if-env-changed=CARGO_ZIGBUILD_ZIG_PATH");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") || env::var("VEYLON_SKIP_RESOURCE").as_deref() == Ok("1") {
        return;
    }
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let ico = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("assets").join("veylon.ico");
    let ico = ico.to_str().expect("icon path").replace('\\', "/");
    let version = env::var("CARGO_PKG_VERSION").unwrap();
    let numbers = version.split('.').chain(["0"]).take(4).collect::<Vec<_>>().join(",");
    let script = format!(
        r#"1 ICON "{ico}"
1 VERSIONINFO
FILEVERSION {numbers}
PRODUCTVERSION {numbers}
FILEOS 0x40004
FILETYPE 0x1
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "ProductName", "Veylon SuperApp"
      VALUE "FileDescription", "Veylon SuperApp"
      VALUE "ProductVersion", "{version}"
      VALUE "FileVersion", "{version}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#
    );
    let (rc, res) = (out.join("veylon.rc"), out.join("veylon.res"));
    fs::write(&rc, script).expect("write veylon.rc");

    let chosen_zig = env::var("RC_ZIG").or_else(|_| env::var("CARGO_ZIGBUILD_ZIG_PATH")).ok();
    let compiled = if let Some(zig) = chosen_zig {
        let st = Command::new(&zig)
            .args(["rc", "/:auto-includes", "none", "/fo"])
            .arg(&res)
            .arg("--")
            .arg(&rc)
            .status()
            .unwrap_or_else(|e| panic!("cannot run `{zig} rc` to embed the icon: {e}"));
        assert!(st.success(), "`{zig} rc` failed, the icon was not embedded");
        true
    } else if let Some(rc_exe) = find_windows_rc() {
        let st = Command::new(&rc_exe)
            .args(["/nologo", "/fo"])
            .arg(&res)
            .arg(&rc)
            .status()
            .unwrap_or_else(|e| panic!("cannot run Windows SDK rc.exe: {e}"));
        assert!(st.success(), "Windows SDK rc.exe failed, the icon was not embedded");
        true
    } else if let Ok(st) = Command::new("zig")
        .args(["rc", "/:auto-includes", "none", "/fo"])
        .arg(&res)
        .arg("--")
        .arg(&rc)
        .status()
    {
        assert!(st.success(), "`zig rc` failed, the icon was not embedded");
        true
    } else if let Ok(st) = Command::new("llvm-rc")
        .args(["/fo"])
        .arg(&res)
        .arg(&rc)
        .status()
    {
        assert!(st.success(), "`llvm-rc` failed, the icon was not embedded");
        true
    } else {
        println!("cargo:warning=No rc.exe, zig, or llvm-rc found; Windows executable will not have embedded icon");
        false
    };

    if compiled {
        println!("cargo:rustc-link-arg-bins={}", res.display());
    }
}
