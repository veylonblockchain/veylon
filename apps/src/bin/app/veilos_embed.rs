//! Embedded VeilOS desktop window.
//!
//! The VeilOS page, its scripts and styles are compiled into the Veylon app
//! binary (`include_bytes!`). A tiny loopback-only HTTP server hands those
//! embedded bytes to a native WebView window created in-process by this same
//! executable (`veylon-app --veilos-window main|test`). No browser and no
//! internet download of the shell are needed; chain data still comes from the
//! selected Veylon node, exactly as on the website.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

const PAGE: &[u8] = include_bytes!("../../../../website-v2/veilos/index.html");
const MANIFEST: &[u8] = include_bytes!("../../../../website-v2/veilos/manifest.json");
const CSS: &[u8] = include_bytes!("../../../../website-v2/veilos/veilos.css");
const SHELL_CSS: &[u8] = include_bytes!("../../../../website-v2/veilos/veilos-shell.css");
const JS: &[u8] = include_bytes!("../../../../website-v2/veilos/veilos.js");
const HOLO_JS: &[u8] = include_bytes!("../../../../website-v2/veilos/veilos-holo.js");
const MEDIA_JS: &[u8] = include_bytes!("../../../../website-v2/veilos/veilos-media.js");
const READER_JS: &[u8] = include_bytes!("../../../../website-v2/veilos/veilos-reader.js");
const HOLO_GATE_JS: &[u8] = include_bytes!("../../../../website-v2/veilos/veilos-hologate.js");
const CROSSCHAIN_JS: &[u8] = include_bytes!("../../../../website-v2/veilos/veilos-crosschain.js");
const SHELL_JS: &[u8] = include_bytes!("../../../../website-v2/veilos/veilos-shell.js");
const LOGO_512: &[u8] = include_bytes!("../../../../website-v2/veilos/assets/logo-512.png");
const LOGO_192: &[u8] = include_bytes!("../../../../website-v2/veilos/assets/logo-192.png");
const FAVICON_32: &[u8] = include_bytes!("../../../../website-v2/veilos/assets/favicon-32.png");
const APPLE_TOUCH: &[u8] = include_bytes!("../../../../website-v2/veilos/assets/apple-touch-icon.png");
const DEV_LIGHT_CSS: &[u8] = include_bytes!("../../../../website-v2/assets/dev-light.css");
const DEVMODE_BOOT_JS: &[u8] = include_bytes!("../../../../website-v2/assets/devmode-boot.js");
const TRANSPARENCY_CSS: &[u8] = include_bytes!("../../../../website-v2/assets/transparency.css");
const TRANSPARENCY_JS: &[u8] = include_bytes!("../../../../website-v2/assets/transparency.js");
const VEYLON_MESH_JS: &[u8] = include_bytes!("../../../../website-v2/assets/veylon-mesh.js");

const HTML: &str = "text/html; charset=utf-8";
const JS_T: &str = "application/javascript; charset=utf-8";
const CSS_T: &str = "text/css; charset=utf-8";
const JSON_T: &str = "application/json; charset=utf-8";
const PNG_T: &str = "image/png";

fn lookup(path: &str) -> Option<(&'static str, &'static [u8])> {
    Some(match path {
        "/veilos/index.html" => (HTML, PAGE),
        "/veilos/manifest.json" => (JSON_T, MANIFEST),
        "/veilos/veilos.css" => (CSS_T, CSS),
        "/veilos/veilos-shell.css" => (CSS_T, SHELL_CSS),
        "/veilos/veilos.js" => (JS_T, JS),
        "/veilos/veilos-holo.js" => (JS_T, HOLO_JS),
        "/veilos/veilos-media.js" => (JS_T, MEDIA_JS),
        "/veilos/veilos-reader.js" => (JS_T, READER_JS),
        "/veilos/veilos-hologate.js" => (JS_T, HOLO_GATE_JS),
        "/veilos/veilos-crosschain.js" => (JS_T, CROSSCHAIN_JS),
        "/veilos/veilos-shell.js" => (JS_T, SHELL_JS),
        "/veilos/assets/logo-512.png" => (PNG_T, LOGO_512),
        "/veilos/assets/logo-192.png" => (PNG_T, LOGO_192),
        "/veilos/assets/favicon-32.png" => (PNG_T, FAVICON_32),
        "/veilos/assets/apple-touch-icon.png" => (PNG_T, APPLE_TOUCH),
        "/assets/dev-light.css" => (CSS_T, DEV_LIGHT_CSS),
        "/assets/devmode-boot.js" => (JS_T, DEVMODE_BOOT_JS),
        "/assets/transparency.css" => (CSS_T, TRANSPARENCY_CSS),
        "/assets/transparency.js" => (JS_T, TRANSPARENCY_JS),
        "/assets/veylon-mesh.js" => (JS_T, VEYLON_MESH_JS),
        _ => return None,
    })
}

fn handle(mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let mut buf = [0u8; 8192];
    let n = match stream.read(&mut buf) {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let req = String::from_utf8_lossy(&buf[..n]);
    let mut first = req.lines().next().unwrap_or("").split_whitespace();
    let method = first.next().unwrap_or("");
    let target = first.next().unwrap_or("/");
    let raw_path = target.split(['?', '#']).next().unwrap_or("/");
    let path: String = raw_path.trim_end_matches('/').to_string();
    let write = |stream: &mut TcpStream, status: &str, ctype: &str, body: &[u8], extra: &str| {
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n{extra}Connection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(head.as_bytes());
        if method != "HEAD" {
            let _ = stream.write_all(body);
        }
        let _ = stream.flush();
    };
    if path == "" || path == "/veilos" || path == "/veilos/index" {
        write(&mut stream, "302 Found", "text/plain", b"VeilOS", "Location: /veilos/index.html\r\n");
        return;
    }
    match lookup(&path) {
        Some((ctype, body)) => write(&mut stream, "200 OK", ctype, body, ""),
        None => write(&mut stream, "404 Not Found", "text/plain; charset=utf-8", b"Not embedded in this app", ""),
    }
}

/// Starts the loopback-only server on an ephemeral port and returns that port.
pub fn start_embedded_server() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("Cannot open local VeilOS port: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            std::thread::spawn(move || handle(conn));
        }
    });
    Ok(port)
}

/// Opens the embedded VeilOS desktop in a native WebView window of this process.
pub fn run_window(testnet: bool) -> Result<(), String> {
    let port = start_embedded_server()?;
    let url = if testnet {
        format!("http://127.0.0.1:{port}/veilos/index.html?net=testnet")
    } else {
        format!("http://127.0.0.1:{port}/veilos/index.html")
    };

    use tao::dpi::LogicalSize;
    use tao::event::{Event, WindowEvent};
    use tao::event_loop::{ControlFlow, EventLoop};
    use tao::window::WindowBuilder;

    let event_loop = EventLoop::new();
    let window = WindowBuilder::new()
        .with_title(if testnet { "VeilOS — Veylon Testnet" } else { "VeilOS — Veylon" })
        .with_inner_size(LogicalSize::new(1180.0, 760.0))
        .with_min_inner_size(LogicalSize::new(360.0, 560.0))
        .build(&event_loop)
        .map_err(|e| format!("Cannot open VeilOS window: {e}"))?;

    let builder = wry::WebViewBuilder::new()
        .with_url(url)
        .with_background_color((9, 12, 22, 255))
        .with_new_window_req_handler(|_url, _features| wry::NewWindowResponse::Deny);

    #[cfg(any(target_os = "windows", target_os = "macos", target_os = "ios", target_os = "android"))]
    let _webview = builder.build(&window).map_err(|e| format!("Cannot start VeilOS WebView: {e}"))?;

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "ios", target_os = "android")))]
    let _webview = {
        use tao::platform::unix::WindowExtUnix;
        use wry::WebViewBuilderExtUnix;
        let vbox = window.default_vbox().ok_or_else(|| "No GTK container for VeilOS WebView".to_string())?;
        builder.build_gtk(vbox).map_err(|e| format!("Cannot start VeilOS WebView: {e}"))?
    };

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        if let Event::WindowEvent { event: WindowEvent::CloseRequested, .. } = event {
            *control_flow = ControlFlow::Exit;
        }
    });
}

/// Launches the embedded VeilOS window as a child of this executable and
/// returns its process id.
pub fn launch_embedded(testnet: bool) -> Result<u32, String> {
    let exe = std::env::current_exe().map_err(|e| format!("Cannot find the app executable: {e}"))?;
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--veilos-window").arg(if testnet { "testnet" } else { "mainnet" });
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let child = cmd.spawn().map_err(|e| format!("Cannot start VeilOS window: {e}"))?;
    Ok(child.id())
}

/// True when this process was started as the embedded VeilOS window.
pub fn requested_mode() -> Option<bool> {
    let args: Vec<String> = std::env::args().collect();
    let i = args.iter().position(|a| a == "--veilos-window")?;
    let net = args.get(i + 1).map(|s| s.as_str()).unwrap_or("mainnet");
    Some(net.eq_ignore_ascii_case("testnet"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_embedded_pages_are_non_empty_and_typed() {
        for path in [
            "/veilos/index.html",
            "/veilos/manifest.json",
            "/veilos/veilos.css",
            "/veilos/veilos-shell.css",
            "/veilos/veilos.js",
            "/veilos/veilos-holo.js",
            "/veilos/veilos-media.js",
            "/veilos/veilos-reader.js",
            "/veilos/veilos-hologate.js",
            "/veilos/veilos-crosschain.js",
            "/veilos/veilos-shell.js",
            "/veilos/assets/logo-512.png",
            "/veilos/assets/logo-192.png",
            "/veilos/assets/favicon-32.png",
            "/veilos/assets/apple-touch-icon.png",
            "/assets/dev-light.css",
            "/assets/devmode-boot.js",
            "/assets/transparency.css",
            "/assets/transparency.js",
            "/assets/veylon-mesh.js",
        ] {
            let (ct, body) = lookup(path).unwrap_or_else(|| panic!("missing {path}"));
            assert!(!ct.is_empty() && !body.is_empty(), "empty {path}");
        }
        assert!(lookup("/etc/passwd").is_none());
    }

    #[test]
    fn loopback_server_serves_page_and_rejects_unknown_paths() {
        let port = start_embedded_server().unwrap();
        let get = |path: &str| -> String {
            use std::io::Write as _;
            let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
            write!(s, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).unwrap();
            String::from_utf8_lossy(&out[..out.len().min(400)]).to_string()
        };
        let page = get("/veilos/index.html");
        assert!(page.starts_with("HTTP/1.1 200 OK"), "{page}");
        assert!(page.contains("text/html"));
        let redir = get("/");
        assert!(redir.starts_with("HTTP/1.1 302 Found"), "{redir}");
        let missing = get("/veilos/../../secret");
        assert!(missing.starts_with("HTTP/1.1 404 Not Found"), "{missing}");
    }
}
