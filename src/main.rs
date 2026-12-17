#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod compare;
mod engine;
mod model;
#[cfg(windows)]
mod names;
#[cfg(windows)]
mod portable;
mod report;
mod scan;
#[cfg(test)]
mod tests;
mod ui;
#[cfg(windows)]
mod windows_net;
mod xml;

use eframe::egui;
use model::Host;
use report::Format;
use scan::{Event, Plan, Profile, Target};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

struct Settings {
    network: String,
    address: String,
    profile: Profile,
    custom: String,
    versions: bool,
    os: bool,
    deep_os: bool,
    privileged: bool,
    batch: usize,
}

impl Settings {
    fn new() -> Self {
        let privileged = scan::can_detect_os();
        Self {
            network: "192.168.1.0/24".into(),
            address: String::new(),
            profile: Profile::Balanced,
            custom: String::new(),
            versions: true,
            os: false,
            deep_os: privileged,
            privileged,
            batch: 32,
        }
    }
    fn plan(&self, deep: bool) -> Result<Plan, String> {
        if deep {
            Plan::deep(&self.address, self.deep_os)
        } else {
            Plan::network(
                &self.network,
                self.profile,
                &self.custom,
                self.versions,
                self.os,
                self.batch,
            )
        }
    }
}

#[derive(Default)]
struct Results {
    target: String,
    mode: &'static str,
    started_at: String,
    tcp_scope: String,
    coverage: Option<(usize, usize)>,
    finished: bool,
    progress: Option<(String, f32)>,
    hosts: Vec<Host>,
    ports: Vec<(usize, usize)>,
    total: Option<usize>,
    messages: Vec<(String, bool)>,
    cancelled: bool,
    show_ports: bool,
    selected: Option<usize>,
    notice: Option<(String, bool)>,
}

impl Results {
    fn incomplete_hosts(&self) -> usize {
        self.hosts.iter().filter(|h| h.status != "ok").count()
    }

    fn missing_hosts(&self) -> usize {
        self.total
            .unwrap_or_default()
            .saturating_sub(self.hosts.len())
    }

    fn inventory_incomplete(&self) -> bool {
        !self.finished
            || self.cancelled
            || self.total != Some(self.hosts.len())
            || self.coverage.is_some_and(|(done, total)| done < total)
            || self.messages.iter().any(|m| m.1)
    }

    fn incomplete(&self) -> bool {
        self.inventory_incomplete() || self.incomplete_hosts() > 0
    }

    fn status(&self) -> &'static str {
        if !self.finished {
            "Выполняется"
        } else if self.cancelled {
            "Остановлено · неполный отчёт"
        } else if self.incomplete() {
            "Завершено · неполный отчёт"
        } else if !self.messages.is_empty() {
            "Завершено с предупреждениями"
        } else {
            "Завершено"
        }
    }

    fn can_save(&self) -> bool {
        self.finished && !self.target.is_empty()
    }

    fn receive(&mut self, event: Event) {
        match event {
            Event::Coverage { checked, planned } => self.coverage = Some((checked, planned)),
            #[cfg(windows)]
            Event::Name(index, name) => {
                if let Some(host) = self.hosts.get_mut(index) {
                    host.hostname = name;
                }
            }
            #[cfg(windows)]
            Event::Progress(stage, fraction) => self.progress = Some((stage, fraction)),
            Event::Found(n) => {
                self.progress = None;
                self.total = Some(n)
            }
            Event::Message(text, error) => self.messages.push((text, error)),
            Event::Batch(hosts) => {
                self.progress = None;
                for host in hosts {
                    let index = self.hosts.len();
                    self.ports.extend((0..host.ports.len()).map(|p| (index, p)));
                    self.hosts.push(host);
                }
            }
        }
    }

    fn save(&mut self, frame: &eframe::Frame, format: Format, deep: bool) {
        if !self.can_save() {
            return;
        }
        let ext = format.extension();
        let stem = if deep {
            "deep_scan_results"
        } else {
            "scan_results"
        };
        let suffix = if self.incomplete() { "_incomplete" } else { "" };
        let Some(mut path) = rfd::FileDialog::new()
            .set_parent(frame)
            .set_title(if self.incomplete() {
                "Сохранить неполный отчёт"
            } else {
                "Сохранить отчёт"
            })
            .add_filter(format!("Отчёт {}", ext.to_uppercase()), &[ext])
            .set_file_name(format!("{stem}{suffix}.{ext}"))
            .save_file()
        else {
            return;
        };
        if path.extension().is_none() {
            path.set_extension(ext);
            if path.exists()
                && rfd::MessageDialog::new()
                    .set_parent(frame)
                    .set_title("Заменить файл?")
                    .set_description(path.display().to_string())
                    .set_buttons(rfd::MessageButtons::YesNo)
                    .show()
                    != rfd::MessageDialogResult::Yes
            {
                return;
            }
        }
        self.notice = Some(match report::save(&path, format, self) {
            Ok(()) => (format!("Сохранено в {}", path.display()), false),
            Err(e) => (format!("Не удалось сохранить отчёт: {e}"), true),
        });
    }
}

struct Job {
    stop: Arc<AtomicBool>,
    events: Receiver<Event>,
    thread: JoinHandle<()>,
    start: Instant,
}

impl Job {
    fn start(plan: Plan, path: Option<PathBuf>, ctx: egui::Context) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let (sender, events) = mpsc::channel();
        let thread = thread::spawn(move || {
            let send = |event| {
                let _ = sender.send(event);
                ctx.request_repaint();
            };
            if let Some(path) = path {
                scan::execute(
                    plan,
                    &flag,
                    |args, targets, timeout| scan::run_nmap(&path, args, targets, timeout, &flag),
                    send,
                );
            } else {
                #[cfg(windows)]
                portable::execute(plan, &flag, send);
                #[cfg(not(windows))]
                send(Event::Message(
                    "Для этой платформы нужен Nmap.".into(),
                    true,
                ));
            }
        });
        Self {
            stop,
            events,
            thread,
            start: Instant::now(),
        }
    }
}

struct Scanner {
    settings: Settings,
    deep: bool,
    results: [Results; 2],
    comparisons: [compare::Comparison; 2],
    format: Format,
    job: Option<Job>,
    components: Option<engine::Components>,
    check: Option<JoinHandle<engine::Components>>,
    show_components: bool,
    portable_only: bool,
    pending: bool,
    input_error: String,
}

impl Scanner {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        ui::style(&cc.egui_ctx);
        let mut app = Self {
            settings: Settings::new(),
            deep: false,
            results: Default::default(),
            comparisons: Default::default(),
            format: Format::Csv,
            job: None,
            components: None,
            check: None,
            show_components: false,
            portable_only: false,
            pending: false,
            input_error: String::new(),
        };
        app.check_nmap();
        app
    }
    fn check_nmap(&mut self) {
        self.check = Some(thread::spawn(engine::Components::detect));
    }

    fn enhanced(&self) -> Option<&PathBuf> {
        if self.portable_only {
            return None;
        }
        self.components.as_ref()?.enhanced()
    }

    fn start(&mut self, ctx: &egui::Context) {
        let path = self.enhanced().cloned();
        let plan = match self.settings.plan(self.deep) {
            Ok(plan) => plan,
            Err(error) => {
                self.input_error = error;
                return;
            }
        };
        #[cfg(windows)]
        if path.is_none()
            && let Err(e) = portable::validate(&plan.target)
        {
            self.input_error = e;
            return;
        }
        self.input_error.clear();
        let target = match plan.target {
            Target::Single(ip) => ip.to_string(),
            Target::Network(net) => net.to_string(),
        };
        self.results[self.deep as usize] = Results {
            target,
            started_at: compare::local_time(),
            tcp_scope: plan.tcp_scope(),
            mode: if path.is_some() {
                "Расширенный"
            } else {
                "Portable"
            },
            ..Default::default()
        };
        self.job = Some(Job::start(plan, path, ctx.clone()));
    }

    fn poll(&mut self, ctx: &egui::Context) {
        if let Some(check) = self.check.take() {
            if check.is_finished() {
                self.components = Some(check.join().unwrap_or_else(|_| engine::Components {
                    nmap: Err("Сбой проверки Nmap".into()),
                    npcap: Err("Сбой проверки Npcap".into()),
                }));
                if std::mem::take(&mut self.pending) {
                    self.start(ctx);
                }
            } else {
                self.check = Some(check);
                ctx.request_repaint_after(Duration::from_millis(100));
            }
        }
        if let Some(job) = self.job.take() {
            let result = &mut self.results[self.deep as usize];
            let done = job.thread.is_finished();
            for event in job.events.try_iter() {
                result.receive(event);
            }
            if done {
                result.finished = true;
                result.cancelled = job.stop.load(Ordering::Relaxed);
                if job.thread.join().is_err() {
                    result
                        .messages
                        .push(("Сбой потока сканирования".into(), true));
                }
                self.comparisons[self.deep as usize].remember(result);
            } else {
                self.job = Some(job);
                ctx.request_repaint_after(Duration::from_millis(150));
            }
        }
    }
}

impl Drop for Scanner {
    fn drop(&mut self) {
        if let Some(job) = self.job.take() {
            job.stop.store(true, Ordering::Relaxed);
            let _ = job.thread.join();
        }
    }
}

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1120., 720.])
            .with_min_inner_size([880., 590.])
            .with_icon(ui::icon()),
        ..Default::default()
    };
    eframe::run_native(
        "LAN Scanner",
        options,
        Box::new(|cc| Ok(Box::new(Scanner::new(cc)))),
    )
}
