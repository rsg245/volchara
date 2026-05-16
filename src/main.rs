use eframe::egui;
use reqwest::Proxy;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};
use regex::Regex;

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Copy)]
enum ProxyEngine {
    #[serde(rename = "awg-prx")] AwgProxy,
    #[serde(rename = "singbox")] SingBox,
    #[serde(rename = "xray-core")] XrayCore,
}

impl ProxyEngine {
    fn display_name(&self) -> &str {
        match self {
            Self::AwgProxy => "AmneziaWG Proxy",
            Self::SingBox => "Sing-Box",
            Self::XrayCore => "Xray-Core",
        }
    }
    fn bin_name(&self) -> &str {
        match self {
            Self::AwgProxy => if cfg!(target_os = "windows") { "./wireproxy-awg.exe" } else { "./wireproxy-awg" },
            Self::SingBox => if cfg!(target_os = "windows") { "./sing-box.exe" } else { "./singbox" },
            Self::XrayCore => if cfg!(target_os = "windows") { "./xray.exe" } else { "./xray" },
        }
    }
}

fn toggle_ui(ui: &mut egui::Ui, on: &mut bool) -> egui::Response {
    let desired_size = ui.spacing().interact_size.y * egui::vec2(2.0, 1.0);
    let (rect, mut response) = ui.allocate_exact_size(desired_size, egui::Sense::click());
    if response.clicked() { *on = !*on; response.mark_changed(); }
    if ui.is_rect_visible(rect) {
        let how_on = ui.ctx().animate_bool(response.id, *on);
        let visuals = ui.style().interact_selectable(&response, *on);
        let rect = rect.expand(visuals.expansion);
        let radius = 0.5 * rect.height();
        ui.painter().rect(rect, radius, visuals.bg_fill, visuals.bg_stroke);
        let circle_x = egui::lerp((rect.left() + radius)..=(rect.right() - radius), how_on);
        let center = egui::pos2(circle_x, rect.center().y);
        let circle_fill = if *on { visuals.fg_stroke.color } else { visuals.bg_stroke.color };
        ui.painter().circle(center, 0.75 * radius, circle_fill, visuals.fg_stroke);
    }
    response
}

#[derive(PartialEq, Clone, Copy)]
enum Tab { Profiles, ConfigEditor(Option<usize>), IpCheck, Latency, About, LogView(u64) }

#[derive(Serialize, Deserialize, Clone)]
struct Profile {
    name: String,
    path: String,
    #[serde(rename = "proxy-engine")]
    proxy_engine: ProxyEngine,
    #[serde(skip)] 
    process_id: Option<u64>,
}

struct ActiveProcess { id: u64, name: String, child: Child, logs: String, proxy_url: String }
struct IpResult { service: String, ip: String, status: String }
struct LatencyResult { target: String, ms: String, status: String }

struct WireproxyApp {
    profiles: Vec<Profile>,
    active_processes: Vec<ActiveProcess>,
    current_tab: Tab,
    rx: Receiver<(u64, String)>,
    tx: Sender<(u64, String)>,
    ip_table: Vec<IpResult>,
    latency_table: Vec<LatencyResult>,
    is_checking_ip: bool,
    is_checking_latency: bool,
    new_profile_name: String,
    new_profile_path: String,
    selected_engine: ProxyEngine,
    next_id: u64,
    edit_buffer: String,
    is_dark: bool,
}

impl WireproxyApp {
    fn new(_cc: &eframe::CreationContext<'_>) -> Self {
        let (tx, rx) = std::sync::mpsc::channel();
        let profiles = fs::read_to_string("profiles.json")
            .and_then(|s| serde_json::from_str(&s).map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e)))
            .unwrap_or_default();
        Self {
            profiles, active_processes: Vec::new(), current_tab: Tab::Profiles,
            rx, tx, ip_table: Vec::new(), latency_table: Vec::new(),
            is_checking_ip: false, is_checking_latency: false,
            new_profile_name: String::new(), new_profile_path: String::new(),
            selected_engine: ProxyEngine::AwgProxy, next_id: 1, edit_buffer: String::new(),
            is_dark: true,
        }
    }

    fn save_profiles(&self) {
        if let Ok(json) = serde_json::to_string_pretty(&self.profiles) { let _ = fs::write("profiles.json", json); }
    }

    // fn get_proxy_from_file(path: &str) -> Option<String> {
    //     let content = fs::read_to_string(path).ok()?;
    //     let re_socks = Regex::new(r"(?i)\[Socks5\][\s\S]*?BindAddress\s*=\s*([^\s\r\n]+)").ok()?;
    //     let re_http = Regex::new(r"(?i)\[Http\][\s\S]*?BindAddress\s*=\s*([^\s\r\n]+)").ok()?;
    //     if let Some(caps) = re_socks.captures(&content) { return Some(format!("socks5h://{}", caps.get(1)?.as_str())); }
    //     if let Some(caps) = re_http.captures(&content) { return Some(format!("http://{}", caps.get(1)?.as_str())); }
    //     None
    // }
         fn get_proxy_from_file(path: &str) -> Option<String> {
        let content = fs::read_to_string(path).ok()?;
        
        // 1. Парсинг для .conf (AmneziaWG) - без изменений
        let re_conf = Regex::new(r"(?i)\[Socks5\][\s\S]*?BindAddress\s*=\s*([^\s\r\n]+)").ok()?;
        if let Some(caps) = re_conf.captures(&content) {
            return Some(format!("socks5h://{}", caps.get(1)?.as_str()));
        }

        // 2. Парсинг для .json (Xray/Sing-box)
        // Ищем блок, где протокол именно "socks". 
        // Данная регулярка ищет "protocol":"socks", а затем порт в радиусе 100 символов вокруг,
        // чтобы не убежать в соседний HTTP блок.
        let re_json_socks = Regex::new(r#"(?s)"protocol"\s*:\s*"socks".{0,100}"port"\s*:\s*(\d+)"#).ok()?;
        let re_json_socks_alt = Regex::new(r#"(?s)"port"\s*:\s*(\d+).{0,100}"protocol"\s*:\s*"socks""#).ok()?;

        let port = if let Some(caps) = re_json_socks.captures(&content) {
            Some(caps.get(1)?.as_str())
        } else if let Some(caps) = re_json_socks_alt.captures(&content) {
            Some(caps.get(1)?.as_str())
        } else {
            None
        };

        if let Some(p) = port {
            // Ищем listen (адрес). Если не находим в этом же файле, по умолчанию 127.0.0.1
            let re_listen = Regex::new(r#""listen"\s*:\s*"([^"]+)""#).ok()?;
            let listen = re_listen.captures(&content)
                .map(|c| c.get(1).unwrap().as_str())
                .unwrap_or("127.0.0.1");
            
            return Some(format!("socks5h://{}:{}", listen, p));
        }

        None
    }


    fn stop_process(&mut self, proc_id: u64) {
        if let Some(pos) = self.active_processes.iter().position(|p| p.id == proc_id) {
            let mut proc = self.active_processes.remove(pos);
            let _ = proc.child.kill();
            if let Some(p) = self.profiles.iter_mut().find(|p| p.process_id == Some(proc_id)) { p.process_id = None; }
            if self.current_tab == Tab::LogView(proc_id) { self.current_tab = Tab::Profiles; }
        }
    }
}

impl eframe::App for WireproxyApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let theme = if self.is_dark { catppuccin_egui::MOCHA } else { catppuccin_egui::LATTE };
        catppuccin_egui::set_theme(ctx, theme);
        
        while let Ok((id, line)) = self.rx.try_recv() {
            if line.starts_with("IP_DATA|") {
                let p: Vec<&str> = line.split('|').collect();
                if p.len() == 4 { 
                    self.ip_table.push(IpResult { service: p[1].to_string(), ip: p[2].to_string(), status: p[3].to_string() }); 
                }
            } else if line.starts_with("LAT_DATA|") {
                let p: Vec<&str> = line.split('|').collect();
                if p.len() == 4 { 
                    self.latency_table.push(LatencyResult { target: p[1].to_string(), ms: p[2].to_string(), status: p[3].to_string() }); 
                }
            } else if line == "IP_DONE" { self.is_checking_ip = false;
            } else if line == "LAT_DONE" { self.is_checking_latency = false;
            } else if let Some(proc) = self.active_processes.iter_mut().find(|p| p.id == id) {
                proc.logs.push_str(&format!("{}\n", line));
                if proc.logs.len() > 20000 { proc.logs.drain(..5000); }
            }
            ctx.request_repaint();
        }

        egui::TopBottomPanel::bottom("status_bar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                let count = self.active_processes.len();
                if count > 0 { ui.colored_label(theme.green, format!("✔ Активно: {}", count)); } 
                else { ui.label("Туннели не запущены"); }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(egui::RichText::new(format!("v{}", env!("CARGO_PKG_VERSION"))).weak());
                    ui.add_space(8.0);
                    if ui.button(if self.is_dark { "🌙" } else { "☀️" }).clicked() { self.is_dark = !self.is_dark; }
                });
            });
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut self.current_tab, Tab::Profiles, "👥 Профили");
                ui.selectable_value(&mut self.current_tab, Tab::ConfigEditor(None), "📝 Редактор");
                ui.selectable_value(&mut self.current_tab, Tab::IpCheck, "🌍 IP");
                ui.selectable_value(&mut self.current_tab, Tab::Latency, "⚡ Пинг");
                ui.selectable_value(&mut self.current_tab, Tab::About, "ℹ Инфо");
                if !self.active_processes.is_empty() {
                    ui.separator();
                    for proc in &self.active_processes { ui.selectable_value(&mut self.current_tab, Tab::LogView(proc.id), format!("📜 {}", proc.name)); }
                }
            });
            ui.separator();

            let (mut action_stop, mut action_start, mut to_remove, mut go_to_editor) = (None, None, None, None);

            match self.current_tab {
                Tab::Profiles => {
                    ui.add_space(5.0);
                    ui.group(|ui| {
                        let total_width = ui.available_width();
                        let right_col_width = 135.0; 
                        let left_col_width = total_width - right_col_width - 15.0;
                        egui::Grid::new("add_grid").spacing([5.0, 5.0]).show(ui, |ui| {
                            ui.vertical(|ui| {
                                ui.add_sized([left_col_width, 25.0], egui::TextEdit::singleline(&mut self.new_profile_name).hint_text("Имя профиля"));
                                ui.add_space(5.0);
                                ui.add_sized([left_col_width, 25.0], egui::TextEdit::singleline(&mut self.new_profile_path).hint_text("Путь к конфигу"));
                            });
                            ui.vertical(|ui| {
                                ui.horizontal(|ui| {
                                    if ui.add_sized([85.0, 25.0], egui::Button::new("📂 Обзор")).clicked() {
                                        if let Some(path) = rfd::FileDialog::new().pick_file() {
                                            self.new_profile_path = path.display().to_string();
                                            if self.new_profile_name.is_empty() { self.new_profile_name = path.file_stem().unwrap().to_string_lossy().into(); }
                                        }
                                    }
                                    if ui.add_sized([right_col_width - 95.0, 25.0], egui::Button::new("➕")).clicked() && !self.new_profile_path.is_empty() {
                                        self.profiles.push(Profile { name: self.new_profile_name.clone(), path: self.new_profile_path.clone(), proxy_engine: self.selected_engine, process_id: None });
                                        self.new_profile_name.clear(); self.new_profile_path.clear(); self.save_profiles();
                                    }
                                });
                                ui.add_space(5.0);
                                egui::ComboBox::from_id_source("eng").selected_text(self.selected_engine.display_name()).width(right_col_width).show_ui(ui, |ui| {
                                    ui.selectable_value(&mut self.selected_engine, ProxyEngine::AwgProxy, ProxyEngine::AwgProxy.display_name());
                                    ui.selectable_value(&mut self.selected_engine, ProxyEngine::SingBox, ProxyEngine::SingBox.display_name());
                                    ui.selectable_value(&mut self.selected_engine, ProxyEngine::XrayCore, ProxyEngine::XrayCore.display_name());
                                });
                            });
                            ui.end_row();
                        });
                    });

                    ui.add_space(10.0);
                    egui::ScrollArea::vertical().id_source("plist_scroll").show(ui, |ui| {
                        for (idx, profile) in self.profiles.iter_mut().enumerate() {
                            ui.push_id(idx, |ui| {
                                ui.group(|ui| {
                                    ui.horizontal(|ui| {
                                        ui.vertical(|ui| {
                                            ui.horizontal(|ui| {
                                                ui.strong(egui::RichText::new(&profile.name).size(21.0));
                                                ui.add_space(8.0);
                                                egui::Frame::none().fill(ui.visuals().faint_bg_color).stroke(egui::Stroke::new(1.0, egui::Color32::GRAY)).rounding(4.0).inner_margin(egui::Margin::symmetric(6.0, 2.0)).show(ui, |ui| {
                                                        ui.label(egui::RichText::new(profile.proxy_engine.display_name()).size(15.0).strong().color(theme.red));
                                                });
                                            });
                                            ui.add_space(8.0);
                                            ui.label(egui::RichText::new(&profile.path).size(15.0).weak());
                                        });
                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                            let mut is_running = profile.process_id.is_some();
                                            if toggle_ui(ui, &mut is_running).changed() {
                                                if is_running { action_start = Some(idx); } else if let Some(pid) = profile.process_id { action_stop = Some(pid); }
                                            }
                                            if ui.button("✏").clicked() { go_to_editor = Some(idx); }
                                            if profile.process_id.is_none() { if ui.button("🗑").clicked() { to_remove = Some(idx); } } 
                                            else { if ui.button("📋").clicked() { self.current_tab = Tab::LogView(profile.process_id.unwrap()); } }
                                        });
                                    });
                                });
                                ui.add_space(5.0);
                            });
                        }
                    });
                }
                Tab::ConfigEditor(selected_idx) => {
                    ui.vertical(|ui| {
                        ui.horizontal_wrapped(|ui| {
                            for (idx, p) in self.profiles.iter().enumerate() {
                                if ui.selectable_label(selected_idx == Some(idx), &p.name).clicked() {
                                    self.edit_buffer = fs::read_to_string(&p.path).unwrap_or_default();
                                    self.current_tab = Tab::ConfigEditor(Some(idx));
                                }
                            }
                        });
                        ui.separator();
                        if let Some(idx) = selected_idx {
                            ui.horizontal(|ui| { 
                                if ui.button("💾 Сохранить").clicked() { let _ = fs::write(&self.profiles[idx].path, &self.edit_buffer); }
                                if ui.button("🔄 Обновить").clicked() { self.edit_buffer = fs::read_to_string(&self.profiles[idx].path).unwrap_or_default(); }
                                ui.label(egui::RichText::new(format!("📄 {}", self.profiles[idx].path)).weak());
                            });
                            ui.add_space(4.0);
                            egui::ScrollArea::vertical().id_source("editor_scroll").show(ui, |ui| { 
                                ui.add(egui::TextEdit::multiline(&mut self.edit_buffer).font(egui::TextStyle::Monospace).desired_width(f32::INFINITY)); 
                            });
                        }
                    });
                }
                Tab::IpCheck => {
                    ui.vertical_centered(|ui| {
                        ui.horizontal_wrapped(|ui| {
                            for proc in &self.active_processes {
                                if ui.button(&proc.name).clicked() && !self.is_checking_ip {
                                    self.is_checking_ip = true; self.ip_table.clear();
                                    let tx = self.tx.clone(); let proxy_url = proc.proxy_url.clone();
                                    thread::spawn(move || {
                                        if let Ok(proxy) = Proxy::all(&proxy_url) {
                                            if let Ok(client) = reqwest::blocking::Client::builder().proxy(proxy).user_agent("curl/8.0").timeout(Duration::from_secs(7)).build() {
                                                for (n, u) in [("2ip.ru", "https://2ip.ru"), ("ipinfo.io", "https://ipinfo.io/ip"),("ifconfig.me", "https://ifconfig.me"),("ipify.org", "https://api.ipify.org")] {
                                                    let res = client.get(u).send().and_then(|r| r.text()).map(|t| format!("IP_DATA|{}|{}|✅ OK", n, t.trim())).unwrap_or(format!("IP_DATA|{}|---|❌ Error", n));
                                                    let _ = tx.send((0, res));
                                                }
                                            }
                                        }
                                        let _ = tx.send((0, "IP_DONE".into()));
                                    });
                                }
                            }
                        });
                        ui.add_space(15.0);
                        egui::Grid::new("ipg_grid").striped(true).show(ui, |ui| {
                            ui.strong("Сервис"); ui.strong("IP Адрес"); ui.strong("Статус"); ui.end_row();
                            for row in &self.ip_table { ui.label(&row.service); ui.label(&row.ip); ui.label(&row.status); ui.end_row(); }
                        });
                    });
                }
                Tab::Latency => {
                    ui.vertical_centered(|ui| {
                        ui.horizontal_wrapped(|ui| {
                            for proc in &self.active_processes {
                                if ui.button(&proc.name).clicked() && !self.is_checking_latency {
                                    self.is_checking_latency = true; self.latency_table.clear();
                                    let tx = self.tx.clone(); let proxy_url = proc.proxy_url.clone();
                                    thread::spawn(move || {
                                        if let Ok(p) = Proxy::all(&proxy_url) {
                                            if let Ok(cl) = reqwest::blocking::Client::builder().proxy(p).timeout(Duration::from_secs(5)).build() {
                                                for (n, h) in [("google.com", "google.com"), ("cloudflare.com", "cloudflare.com"),("yandex.com", "yandex.com")] {
                                                    let start = Instant::now();
                                                    let res = cl.head(format!("http://{}", h)).send();
                                                    let msg = if res.is_ok() { format!("LAT_DATA|{}|{} ms|✅ OK", n, start.elapsed().as_millis()) } else { format!("LAT_DATA|{}|---|❌ Error", n) };
                                                    let _ = tx.send((0, msg));
                                                }
                                            }
                                        }
                                        let _ = tx.send((0, "LAT_DONE".into()));
                                    });
                                }
                            }
                        });
                        ui.add_space(15.0);
                        egui::Grid::new("latg_grid").striped(true).show(ui, |ui| {
                            ui.strong("Цель"); ui.strong("TCP RTT"); ui.strong("Статус"); ui.end_row();
                            for row in &self.latency_table { ui.label(&row.target); ui.label(&row.ms); ui.label(&row.status); ui.end_row(); }
                        });
                    });
                }
                Tab::LogView(pid) => {
                    if let Some(proc) = self.active_processes.iter().find(|p| p.id == pid) {
                        ui.horizontal(|ui| {
                            ui.heading(format!("Логи: {}", proc.name));
                            if ui.button("❌ Стоп").clicked() { action_stop = Some(pid); }
                        });
                        egui::ScrollArea::vertical().stick_to_bottom(true).show(ui, |ui| {
                            ui.add(egui::TextEdit::multiline(&mut proc.logs.clone()).font(egui::TextStyle::Monospace).desired_width(f32::INFINITY).desired_rows(25));
                        });
                    } else { self.current_tab = Tab::Profiles; }
                }
                Tab::About => {
                    ui.vertical_centered(|ui| {
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            ui.label("Лицензия:");
                            ui.hyperlink_to("AGPL-3.0-only", "https://www.gnu.org/licenses/agpl-3.0.html");
                        });
                        ui.horizontal(|ui| {
                            ui.label("Авторы:");
                            ui.hyperlink_to("Maxim Balashov", "https://github.com/rsg245");
                        });
                        ui.horizontal(|ui| {
                            ui.label("Email:");
                            ui.hyperlink_to("me@rsg.su", "me@rsg.su");
                        });
                        ui.add_space(20.0);
                        ui.separator();
                        ui.add_space(10.0);
                        ui.heading("Использованные проекты");
                        ui.add_space(5.0);
                        ui.hyperlink_to("AmneziaWG Go", "https://github.com/amnezia-vpn/amneziawg-go/");
                        ui.add_space(5.0);
                        ui.hyperlink_to("Wireproxy AWG", "https://github.com/artem-russkikh/wireproxy-awg");
                        ui.add_space(10.0);
                        ui.separator();
                        ui.heading("О программе");
                        ui.add_space(5.0);
                        ui.hyperlink_to("Github", "https://github.com/rsg245/volchara");
                        ui.add_space(5.0);
                        ui.hyperlink_to("Codeberg", "https://codeberg.org/rsg245/volchara");
                        ui.add_space(10.0);
                        ui.separator();
                        ui.add_space(20.0);
                        ui.label(format!("{}-v{}-linux-portable-amd64", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION")));
                    });
                }
            }

            if let Some(idx) = go_to_editor { self.edit_buffer = fs::read_to_string(&self.profiles[idx].path).unwrap_or_default(); self.current_tab = Tab::ConfigEditor(Some(idx)); }
            if let Some(idx) = to_remove { self.profiles.remove(idx); self.save_profiles(); }
            if let Some(pid) = action_stop { self.stop_process(pid); }
            if let Some(idx) = action_start {
                let profile = &mut self.profiles[idx];
                let proc_id = self.next_id; self.next_id += 1;
                let bin = profile.proxy_engine.bin_name();
                let mut cmd = Command::new(bin);
                if profile.proxy_engine == ProxyEngine::AwgProxy { cmd.arg("-c").arg(&profile.path); } else { cmd.arg("run").arg("-c").arg(&profile.path); }
                if let Ok(mut child) = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() {
                    let out = child.stdout.take().unwrap(); let err = child.stderr.take().unwrap();
                    let proxy = Self::get_proxy_from_file(&profile.path).unwrap_or("socks5h://127.0.0.1:10808".into());
                    self.active_processes.push(ActiveProcess { id: proc_id, name: profile.name.clone(), child, logs: String::new(), proxy_url: proxy });
                    profile.process_id = Some(proc_id);
                    let tx = self.tx.clone(); thread::spawn(move || { for l in BufReader::new(out).lines().flatten() { let _ = tx.send((proc_id, l)); } });
                    let tx2 = self.tx.clone(); thread::spawn(move || { for l in BufReader::new(err).lines().flatten() { let _ = tx2.send((proc_id, format!("[!] {}", l))); } });
                }
            }
        });
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions { viewport: egui::ViewportBuilder::default().with_inner_size([750.0, 650.0]), ..Default::default() };
    eframe::run_native("Volchara Desktop", options, Box::new(|cc| Box::new(WireproxyApp::new(cc))))
}
