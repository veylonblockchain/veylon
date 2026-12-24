//! Veylon-Setup.exe: ONE file that installs Veylon on Windows, with a setup window
//! (Welcome -> Folder -> Install -> Start), like other programs.
//! The release script appends the Windows package (a zip) and a 16-byte trailer to this program:
//!   [setup program][zip bytes]["VEYSET01"][zip length, u64 little endian]
//! The window asks where to install (default %LOCALAPPDATA%\Veylon\app), unpacks every program (app, node, miner,
//! wallet, console) into that folder, makes the Desktop and Start menu shortcuts, turns on start at sign-in, lists
//! Veylon in "Apps & features" and opens the app. No administrator rights are needed.
//! Wallet and chain data (%LOCALAPPDATA%\Veylon) are never touched. Safe to run again: it upgrades the programs.
//! Without a window (scripts, tests): `--silent [--dir FOLDER] [--no-desktop] [--no-menu] [--no-autostart] [--no-path] [--no-start]`.
//! Everything that happens is also written to %TEMP%\veylon-setup.log.
#![cfg_attr(windows, windows_subsystem = "windows")]
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const MAGIC: &[u8; 8] = b"VEYSET01";
const VERSION: &str = env!("CARGO_PKG_VERSION");

fn log(m: &str) {
    let line = format!("[veylon] {m}\n");
    eprint!("{line}");
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(std::env::temp_dir().join("veylon-setup.log")) {
        let _ = f.write_all(line.as_bytes());
    }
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

fn ps(script: &str, dst: &Path) -> Result<String, String> {
    let mut c = veylon_desktop::quiet("powershell.exe");
    c.args(["-NoProfile", "-NonInteractive", "-Command", script]).env("VEY_DST", dst);
    run(&mut c)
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

#[derive(Clone)]
struct Opts {
    dir: PathBuf,
    desktop: bool,
    menu: bool,
    autostart: bool,
    path: bool,
    start: bool,
}

impl Opts {
    fn defaults() -> Opts {
        Opts { dir: veylon_desktop::install_dir(), desktop: true, menu: true, autostart: true, path: true, start: true }
    }
}

/// A folder that already holds other files (not Veylon) gets its own "Veylon" sub-folder.
fn resolve_dir(p: &Path) -> PathBuf {
    let veylon_here = p.join("veylon-console.exe").is_file() || p.join("veylon-app.exe").is_file();
    let has_files = fs::read_dir(p).map(|mut d| d.next().is_some()).unwrap_or(false);
    if has_files && !veylon_here {
        p.join("Veylon")
    } else {
        p.to_path_buf()
    }
}

fn check_dir(p: &Path) -> Result<(), String> {
    let s = p.to_string_lossy();
    if s.trim().is_empty() || !p.is_absolute() {
        return Err("choose a full folder path, for example C:\\Veylon".into());
    }
    if s.contains('"') || s.contains('<') || s.contains('>') || s.contains('|') || s.contains('*') || s.contains('?') {
        return Err("the folder name has a character that Windows does not allow".into());
    }
    Ok(())
}

/// Does everything. `progress(fraction, text)` is called as the work goes on.
fn install(o: &Opts, progress: &dyn Fn(f32, &str)) -> Result<PathBuf, String> {
    check_dir(&o.dir)?;
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe = fs::read(&me).map_err(|e| format!("cannot read the setup file: {e}"))?;
    let zip = payload(&exe)?;
    let dst = resolve_dir(&o.dir);
    log(&format!("installing {VERSION} into {}", dst.display()));
    progress(0.05, "folder");
    fs::create_dir_all(&dst).map_err(|e| format!("cannot create {}: {e}", dst.display()))?;
    let probe = dst.join(".veylon-write-test");
    fs::write(&probe, b"x").map_err(|e| format!("cannot write into {}: {e}. Choose another folder.", dst.display()))?;
    let _ = fs::remove_file(&probe);
    progress(0.12, "close");
    stop_programs(&dst)?;
    progress(0.2, "unpack");
    let tmp: PathBuf = std::env::temp_dir().join(format!("veylon-setup-{}.zip", std::process::id()));
    fs::write(&tmp, zip).map_err(|e| e.to_string())?;
    let r = run(veylon_desktop::quiet("tar").arg("-xf").arg(&tmp).arg("-C").arg(&dst));
    let _ = fs::remove_file(&tmp);
    r.map_err(|e| format!("could not unpack: {e}"))?;
    let console = dst.join("veylon-console.exe");
    let app = dst.join("veylon-app.exe");
    for need in ["veylon-console.exe", "veylon-app.exe", "veylon-node.exe", "veylon-miner.exe", "veylon-wallet.exe"] {
        if !dst.join(need).is_file() {
            return Err(format!("the package has no {need}"));
        }
    }
    let _ = fs::write(dst.join("veylon-icon.png"), veylon_desktop::app_icon_png());
    progress(0.65, "shortcuts");
    // the programs find their folder through this note (a custom folder), also the updater and the start at sign-in
    veylon_desktop::set_install_dir(&dst)?;
    if o.desktop || o.menu {
        veylon_desktop::set_shortcuts(&app, o.desktop, o.menu, false).map_err(|e| format!("shortcut step failed: {e}"))?;
    }
    progress(0.8, "system");
    // VEYLON_SETUP_NO_SYSTEM (tests only): leave the sign-in start entry, the PATH and Apps & features of the real user alone
    if std::env::var_os("VEYLON_SETUP_NO_SYSTEM").is_none() {
        if o.autostart {
            let _ = run(veylon_desktop::quiet(&console).args(["autostart", "on"]));
        }
        if o.path {
            veylon_desktop::set_user_path(&dst, true);
        }
        veylon_desktop::register_uninstall(&dst, VERSION)?;
    }
    progress(1.0, "done");
    log("installed");
    Ok(dst)
}

fn start_app(dst: &Path) {
    if std::env::var_os("VEYLON_SETUP_NO_START").is_some() {
        return;
    }
    let app = dst.join("veylon-app.exe");
    if app.is_file() {
        let _ = Command::new(&app).current_dir(dst).spawn();
        log("the Veylon window is opening");
    }
}

fn silent(args: &[String]) -> i32 {
    let mut o = Opts::defaults();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--dir" => {
                if let Some(d) = it.next() {
                    o.dir = PathBuf::from(d);
                }
            }
            "--no-desktop" => o.desktop = false,
            "--no-menu" => o.menu = false,
            "--no-autostart" => o.autostart = false,
            "--no-path" => o.path = false,
            "--no-start" => o.start = false,
            _ => {}
        }
    }
    match install(&o, &|f, t| log(&format!("{:>3}%  {t}", (f * 100.0) as u32))) {
        Ok(dst) => {
            if o.start {
                start_app(&dst);
            }
            log(&format!("OK {}", dst.display()));
            0
        }
        Err(e) => {
            log(&format!("ERROR: {e}"));
            1
        }
    }
}

#[cfg(feature = "gui")]
mod window {
    use super::*;
    use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke};
    use std::sync::{Arc, Mutex};

    const BG: Color32 = Color32::from_rgb(11, 6, 24);
    const SIDE: Color32 = Color32::from_rgb(18, 10, 46);
    const CARD: Color32 = Color32::from_rgb(24, 15, 56);
    const LINE: Color32 = Color32::from_rgb(54, 38, 104);
    const TEXT: Color32 = Color32::from_rgb(245, 243, 255);
    const MUTED: Color32 = Color32::from_rgb(172, 162, 206);
    const VIOLET: Color32 = Color32::from_rgb(124, 58, 237);
    const CYAN: Color32 = Color32::from_rgb(34, 211, 238);
    const GOOD: Color32 = Color32::from_rgb(52, 211, 153);
    const BAD: Color32 = Color32::from_rgb(248, 113, 113);

    #[derive(Clone, Copy, PartialEq)]
    enum Page {
        Welcome,
        Folder,
        Installing,
        Done,
        Failed,
    }

    #[derive(Default)]
    struct Shared {
        frac: f32,
        stage: String,
        result: Option<Result<PathBuf, String>>,
        picked: Option<PathBuf>,
        picking: bool,
    }

    struct Setup {
        page: Page,
        bg: bool,
        o: Opts,
        path_text: String,
        shared: Arc<Mutex<Shared>>,
        logo: egui::TextureHandle,
        installed: Option<PathBuf>,
        error: String,
        upgrade: bool,
    }

    fn system_is_bulgarian() -> bool {
        let out = veylon_desktop::quiet("reg.exe").args(["query", r"HKCU\Control Panel\International", "/v", "LocaleName"]).output();
        out.map(|o| String::from_utf8_lossy(&o.stdout).to_lowercase().contains("bg-")).unwrap_or(false)
    }

    impl Setup {
        fn t<'a>(&self, bg: &'a str, en: &'a str) -> &'a str {
            if self.bg {
                bg
            } else {
                en
            }
        }

        fn stage_text(&self, key: &str) -> &'static str {
            match (key, self.bg) {
                ("folder", true) => "Създавам папката ...",
                ("folder", false) => "Creating the folder ...",
                ("close", true) => "Затварям работещите програми на Veylon ...",
                ("close", false) => "Closing running Veylon programs ...",
                ("unpack", true) => "Разопаковам приложение, нод, копач и портфейл ...",
                ("unpack", false) => "Unpacking app, node, miner and wallet ...",
                ("shortcuts", true) => "Правя пряк път с иконата на Veylon ...",
                ("shortcuts", false) => "Creating the shortcut with the Veylon icon ...",
                ("system", true) => "Настройвам стартиране и списъка с програми ...",
                ("system", false) => "Setting up start at sign-in and the program list ...",
                (_, true) => "Готово.",
                (_, false) => "Done.",
            }
        }

        fn begin_install(&mut self, ctx: &egui::Context) {
            self.page = Page::Installing;
            let mut o = self.o.clone();
            o.dir = PathBuf::from(self.path_text.trim());
            let shared = self.shared.clone();
            let ctx = ctx.clone();
            {
                let mut s = shared.lock().unwrap();
                s.frac = 0.0;
                s.stage = "folder".into();
                s.result = None;
            }
            std::thread::spawn(move || {
                let sh = shared.clone();
                let c2 = ctx.clone();
                let r = install(&o, &move |f, t| {
                    let mut s = sh.lock().unwrap();
                    s.frac = f;
                    s.stage = t.to_string();
                    c2.request_repaint();
                });
                shared.lock().unwrap().result = Some(r);
                ctx.request_repaint();
            });
        }

        fn browse(&self, ctx: &egui::Context) {
            let shared = self.shared.clone();
            {
                let mut s = shared.lock().unwrap();
                if s.picking {
                    return;
                }
                s.picking = true;
            }
            let start = self.path_text.clone();
            let desc = self.t("Избери папка за Veylon", "Choose a folder for Veylon").to_string();
            let ctx = ctx.clone();
            std::thread::spawn(move || {
                let script = "Add-Type -AssemblyName System.Windows.Forms; $f=New-Object System.Windows.Forms.FolderBrowserDialog; $f.Description=$env:VEY_DESC; $f.ShowNewFolderButton=$true; if($env:VEY_START -and (Test-Path -LiteralPath (Split-Path -LiteralPath $env:VEY_START -ErrorAction SilentlyContinue))){ $f.SelectedPath=(Split-Path -LiteralPath $env:VEY_START) }; $top=New-Object System.Windows.Forms.Form; $top.TopMost=$true; if($f.ShowDialog($top) -eq 'OK'){ Write-Output $f.SelectedPath }";
                let out = veylon_desktop::quiet("powershell.exe").args(["-NoProfile", "-STA", "-NonInteractive", "-Command", script]).env("VEY_DESC", desc).env("VEY_START", start).output();
                let mut s = shared.lock().unwrap();
                s.picking = false;
                if let Ok(o) = out {
                    let p = String::from_utf8_lossy(&o.stdout).trim().to_string();
                    if !p.is_empty() {
                        s.picked = Some(PathBuf::from(p));
                    }
                }
                ctx.request_repaint();
            });
        }
    }

    fn primary(ui: &mut egui::Ui, label: &str, enabled: bool) -> bool {
        let b = egui::Button::new(RichText::new(label).size(14.0).strong().color(Color32::WHITE)).fill(VIOLET).stroke(Stroke::new(1.0_f32, CYAN)).corner_radius(CornerRadius::same(8)).min_size(egui::vec2(120.0, 34.0));
        ui.add_enabled(enabled, b).clicked()
    }

    fn secondary(ui: &mut egui::Ui, label: &str, enabled: bool) -> bool {
        let b = egui::Button::new(RichText::new(label).size(14.0).color(TEXT)).fill(CARD).stroke(Stroke::new(1.0_f32, LINE)).corner_radius(CornerRadius::same(8)).min_size(egui::vec2(100.0, 34.0));
        ui.add_enabled(enabled, b).clicked()
    }

    impl eframe::App for Setup {
        fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
            // results from the background threads
            {
                let mut s = self.shared.lock().unwrap();
                if let Some(p) = s.picked.take() {
                    self.path_text = p.to_string_lossy().to_string();
                }
                if self.page == Page::Installing {
                    if let Some(r) = s.result.take() {
                        match r {
                            Ok(d) => {
                                self.installed = Some(d);
                                self.page = Page::Done;
                            }
                            Err(e) => {
                                self.error = e;
                                self.page = Page::Failed;
                            }
                        }
                    }
                }
            }
            let steps: [(Page, &str, &str); 4] = [(Page::Welcome, "Добре дошли", "Welcome"), (Page::Folder, "Папка", "Folder"), (Page::Installing, "Инсталиране", "Install"), (Page::Done, "Готово", "Start")];
            egui::SidePanel::left("side").exact_width(176.0).frame(egui::Frame::new().fill(SIDE).inner_margin(Margin::same(16))).show(ctx, |ui| {
                ui.add(egui::Image::new(&self.logo).fit_to_exact_size(egui::vec2(64.0, 64.0)));
                ui.add_space(6.0);
                ui.label(RichText::new("V E Y L O N").size(16.0).strong().color(TEXT));
                ui.label(RichText::new(format!("{} {VERSION}", self.t("Инсталатор", "Setup"))).size(12.0).color(MUTED));
                ui.add_space(24.0);
                let current = match self.page {
                    Page::Failed => Page::Installing,
                    p => p,
                };
                let idx = |p: Page| steps.iter().position(|s| s.0 == p).unwrap_or(0);
                for (i, (_, bg, en)) in steps.iter().enumerate() {
                    let (mark, color) = if i < idx(current) {
                        ("✓", GOOD)
                    } else if i == idx(current) {
                        ("●", CYAN)
                    } else {
                        ("○", MUTED)
                    };
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(mark).size(14.0).color(color));
                        ui.label(RichText::new(self.t(bg, en)).size(14.0).color(if i == idx(current) { TEXT } else { MUTED }));
                    });
                    ui.add_space(4.0);
                }
            });
            egui::TopBottomPanel::bottom("buttons").frame(egui::Frame::new().fill(BG).inner_margin(Margin::symmetric(18, 12))).show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| match self.page {
                        Page::Welcome => {
                            if primary(ui, self.t("Напред", "Next"), true) {
                                self.page = Page::Folder;
                            }
                            if secondary(ui, self.t("Отказ", "Cancel"), true) {
                                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                            }
                        }
                        Page::Folder => {
                            let ok = check_dir(Path::new(self.path_text.trim())).is_ok();
                            if primary(ui, self.t("Инсталирай", "Install"), ok) {
                                self.begin_install(ctx);
                            }
                            if secondary(ui, self.t("Назад", "Back"), true) {
                                self.page = Page::Welcome;
                            }
                            if secondary(ui, self.t("Отказ", "Cancel"), true) {
                                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                            }
                        }
                        Page::Installing => {
                            secondary(ui, self.t("Моля, изчакай ...", "Please wait ..."), false);
                        }
                        Page::Done => {
                            let label = if self.o.start { self.t("Стартирай Veylon", "Start Veylon") } else { self.t("Затвори", "Close") };
                            if primary(ui, label, true) {
                                if self.o.start {
                                    if let Some(d) = &self.installed {
                                        start_app(d);
                                    }
                                }
                                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                            }
                        }
                        Page::Failed => {
                            if primary(ui, self.t("Затвори", "Close"), true) {
                                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                            }
                            if secondary(ui, self.t("Опитай пак", "Try again"), true) {
                                self.page = Page::Folder;
                            }
                        }
                    });
                });
            });
            egui::CentralPanel::default().frame(egui::Frame::new().fill(BG).inner_margin(Margin::symmetric(24, 20))).show(ctx, |ui| match self.page {
                Page::Welcome => {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(self.t("Добре дошли във Veylon", "Welcome to Veylon")).size(22.0).strong().color(TEXT));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::TOP), |ui| {
                            if secondary(ui, if self.bg { "English" } else { "Български" }, true) {
                                self.bg = !self.bg;
                            }
                        });
                    });
                    ui.add_space(10.0);
                    ui.add(egui::Label::new(RichText::new(self.t(
                        "Този помощник ще инсталира Veylon на твоя компютър: приложението, нода, копача и портфейла, всичко на едно място.",
                        "This wizard installs Veylon on your computer: the app, the node, the miner and the wallet, all in one place.",
                    )).size(14.0).color(TEXT)).wrap());
                    ui.add_space(10.0);
                    for (bg, en) in [
                        ("Не са нужни администраторски права.", "No administrator rights are needed."),
                        ("Портфейлът и данните на веригата не се пипат. Повторно пускане само обновява програмите.", "Your wallet and chain data are never touched. Running it again only updates the programs."),
                        ("Можеш да го премахнеш по всяко време от Настройки > Приложения.", "You can remove it any time from Settings > Apps."),
                    ] {
                        ui.add(egui::Label::new(RichText::new(format!("•  {}", self.t(bg, en))).size(13.0).color(MUTED)).wrap());
                    }
                    ui.add_space(12.0);
                    ui.label(RichText::new(self.t("Натисни „Напред“, за да продължиш.", "Click Next to continue.")).size(13.0).color(MUTED));
                }
                Page::Folder => {
                    ui.label(RichText::new(self.t("Къде да се инсталира?", "Where should Veylon be installed?")).size(20.0).strong().color(TEXT));
                    ui.add_space(8.0);
                    ui.add(egui::Label::new(RichText::new(self.t("Veylon ще се инсталира в тази папка. Ако не съществува, ще бъде създадена.", "Veylon will be installed in this folder. It is created if it does not exist.")).size(13.0).color(MUTED)).wrap());
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut self.path_text).desired_width(ui.available_width() - 120.0).font(egui::FontId::proportional(14.0)));
                        let picking = self.shared.lock().unwrap().picking;
                        if secondary(ui, self.t("Избери ...", "Browse ..."), !picking) {
                            self.browse(ctx);
                        }
                    });
                    match check_dir(Path::new(self.path_text.trim())) {
                        Err(e) => {
                            ui.label(RichText::new(self.t("Въведи пълен път до папка, например C:\\Veylon", &e)).size(12.5).color(BAD));
                        }
                        Ok(()) => {
                            let r = resolve_dir(Path::new(self.path_text.trim()));
                            if r != Path::new(self.path_text.trim()) {
                                ui.label(RichText::new(format!("{} {}", self.t("Папката не е празна, ще се ползва:", "The folder is not empty, Veylon goes into:"), r.display())).size(12.5).color(CYAN));
                            } else if self.upgrade {
                                ui.label(RichText::new(self.t("Veylon вече е тук: ще се обнови.", "Veylon is already here: it will be updated.")).size(12.5).color(CYAN));
                            }
                        }
                    }
                    ui.label(RichText::new(self.t("Нужно място: около 80 MB.", "Space needed: about 80 MB.")).size(12.5).color(MUTED));
                    ui.add_space(12.0);
                    ui.label(RichText::new(self.t("Още неща", "Also")).size(14.0).strong().color(TEXT));
                    let (l1, l2, l3, l4) = (
                        self.t("Пряк път на работния плот", "Desktop shortcut").to_string(),
                        self.t("Пряк път в менюто Старт", "Start menu shortcut").to_string(),
                        self.t("Стартирай Veylon при влизане в Windows", "Start Veylon when I sign in to Windows").to_string(),
                        self.t("Добави към PATH (veylon-console и veylon-wallet в терминала)", "Add to PATH (veylon-console and veylon-wallet in a terminal)").to_string(),
                    );
                    ui.checkbox(&mut self.o.desktop, RichText::new(l1).size(14.0).color(TEXT));
                    ui.checkbox(&mut self.o.menu, RichText::new(l2).size(14.0).color(TEXT));
                    ui.checkbox(&mut self.o.autostart, RichText::new(l3).size(14.0).color(TEXT));
                    ui.checkbox(&mut self.o.path, RichText::new(l4).size(14.0).color(TEXT));
                }
                Page::Installing => {
                    ui.label(RichText::new(self.t("Инсталирам Veylon ...", "Installing Veylon ...")).size(20.0).strong().color(TEXT));
                    ui.add_space(14.0);
                    let (frac, stage) = {
                        let s = self.shared.lock().unwrap();
                        (s.frac, s.stage.clone())
                    };
                    ui.add(egui::ProgressBar::new(frac.max(0.03)).fill(VIOLET).show_percentage());
                    ui.add_space(8.0);
                    ui.label(RichText::new(self.stage_text(&stage)).size(13.0).color(MUTED));
                    ctx.request_repaint_after(std::time::Duration::from_millis(200));
                }
                Page::Done => {
                    ui.label(RichText::new(self.t("Veylon е инсталиран", "Veylon is installed")).size(22.0).strong().color(GOOD));
                    ui.add_space(10.0);
                    if let Some(d) = &self.installed {
                        ui.label(RichText::new(format!("{}  {}", self.t("Папка:", "Folder:"), d.display())).size(13.0).color(TEXT));
                    }
                    ui.add_space(8.0);
                    for (bg, en) in [
                        ("Приложение, нод, копач и портфейл са вътре в тази папка.", "App, node, miner and wallet are inside this folder."),
                        ("Прякът път „Veylon“ е готов.", "The \"Veylon\" shortcut is ready."),
                        ("Следващите версии се обновяват сами и заедно.", "Next versions update themselves, all together."),
                    ] {
                        ui.add(egui::Label::new(RichText::new(format!("•  {}", self.t(bg, en))).size(13.0).color(MUTED)).wrap());
                    }
                    ui.add_space(14.0);
                    let l = self.t("Стартирай Veylon сега", "Start Veylon now").to_string();
                    ui.checkbox(&mut self.o.start, RichText::new(l).size(14.0).color(TEXT));
                }
                Page::Failed => {
                    ui.label(RichText::new(self.t("Инсталацията не успя", "The installation failed")).size(22.0).strong().color(BAD));
                    ui.add_space(10.0);
                    ui.add(egui::Label::new(RichText::new(&self.error).size(13.0).color(TEXT)).wrap());
                    ui.add_space(8.0);
                    ui.label(RichText::new(self.t("Нищо друго не е променено. Опитай с друга папка.", "Nothing else was changed. Try another folder.")).size(13.0).color(MUTED));
                }
            });
        }
    }

    fn open(renderer: eframe::Renderer) -> eframe::Result<()> {
        let icon = eframe::icon_data::from_png_bytes(veylon_desktop::app_icon_png()).unwrap_or_default();
        let options = eframe::NativeOptions {
            renderer,
            viewport: egui::ViewportBuilder::default()
                .with_inner_size([640.0, 420.0])
                .with_resizable(false)
                .with_maximize_button(false)
                .with_active(true)
                .with_title(format!("Veylon {VERSION}"))
                .with_icon(icon.clone()),
            ..Default::default()
        };
        eframe::run_native(
            "Veylon setup",
            options,
            Box::new(move |cc| {
                cc.egui_ctx.request_repaint();
                let mut v = egui::Visuals::dark();
                v.panel_fill = BG;
                v.window_fill = CARD;
                v.override_text_color = Some(TEXT);
                // check-box labels take their colour from the widget state, not from override_text_color
                v.widgets.inactive.fg_stroke.color = TEXT;
                v.widgets.hovered.fg_stroke.color = TEXT;
                v.widgets.active.fg_stroke.color = TEXT;
                v.selection.bg_fill = VIOLET.gamma_multiply(0.7);
                cc.egui_ctx.set_visuals(v);
                let image = egui::ColorImage::from_rgba_unmultiplied([icon.width as usize, icon.height as usize], &icon.rgba);
                let logo = cc.egui_ctx.load_texture("logo", image, egui::TextureOptions::LINEAR);
                let o = Opts::defaults();
                let upgrade = o.dir.join("veylon-console.exe").is_file();
                let bg = std::env::var("VEYLON_SETUP_LANG").map(|v| v == "bg").unwrap_or_else(|_| system_is_bulgarian());
                Ok(Box::new(Setup { page: Page::Welcome, bg, path_text: o.dir.to_string_lossy().to_string(), o, shared: Default::default(), logo, installed: None, error: String::new(), upgrade }))
            }),
        )
    }

    /// OpenGL first leaves a blank window on some Windows PCs (as in the app): DirectX / Vulkan first, OpenGL second.
    pub fn run() -> Result<(), String> {
        let wgpu_first = match std::env::var("VEYLON_RENDERER") {
            Ok(v) if v.eq_ignore_ascii_case("wgpu") => true,
            Ok(v) if v.eq_ignore_ascii_case("glow") => false,
            _ => cfg!(windows),
        };
        let (first, second) = if wgpu_first { (eframe::Renderer::Wgpu, eframe::Renderer::Glow) } else { (eframe::Renderer::Glow, eframe::Renderer::Wgpu) };
        if open(first).is_err() {
            open(second).map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

fn main() {
    if !cfg!(windows) {
        eprintln!("[veylon] this setup is for Windows. On Linux use: curl -fsSL https://aegisai-sol.github.io/veylon-site/downloads/install-veylon.sh | sudo sh");
        std::process::exit(1);
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--silent" || a == "/S" || a == "--quiet") {
        std::process::exit(silent(&args));
    }
    #[cfg(feature = "gui")]
    {
        match window::run() {
            Ok(()) => return,
            Err(e) => log(&format!("the setup window could not open ({e}); installing without a window")),
        }
    }
    std::process::exit(silent(&args));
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

    #[test]
    fn a_full_path_is_needed() {
        assert!(check_dir(Path::new("")).is_err());
        assert!(check_dir(Path::new("relative\\dir")).is_err());
        #[cfg(windows)]
        assert!(check_dir(Path::new("C:\\Veylon")).is_ok());
    }
}
