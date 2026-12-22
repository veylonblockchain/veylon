//! Embeds the exact source commit into `--version` (Gate 0: build provenance).
//! Order: VEYLON_GIT_HASH env (release builds) -> `git rev-parse` -> "unknown".
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=VEYLON_GIT_HASH");
    println!("cargo:rerun-if-changed=../../.git/HEAD");
    // HEAD only holds "ref: refs/heads/x"; the commit itself lives in the ref file, so watch that and the index too
    if let Ok(head) = std::fs::read_to_string("../../.git/HEAD") {
        if let Some(r) = head.trim().strip_prefix("ref: ") {
            println!("cargo:rerun-if-changed=../../.git/{r}");
        }
    }
    println!("cargo:rerun-if-changed=../../.git/index");
    let from_env = std::env::var("VEYLON_GIT_HASH").ok().filter(|s| !s.trim().is_empty());
    let hash = from_env.unwrap_or_else(|| {
        let run = |args: &[&str]| Command::new("git").args(args).output().ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
        match run(&["rev-parse", "--short=12", "HEAD"]) {
            Some(h) if !h.is_empty() => {
                let dirty = run(&["status", "--porcelain", "--untracked-files=no"]).map(|s| !s.is_empty()).unwrap_or(false);
                if dirty { format!("{h}-dirty") } else { h }
            }
            _ => "unknown".to_string(),
        }
    });
    println!("cargo:rustc-env=VEYLON_GIT_HASH={hash}");
}