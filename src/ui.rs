use crate::{Format, Profile, Results, Scanner, Settings};
use eframe::egui::{
    self, Align, Button, Color32 as Color, Frame, Layout, Margin, RichText as Text, ScrollArea,
    Stroke, Ui, Vec2,
};
use std::sync::atomic::Ordering;

const INK: Color = Color::from_rgb(25, 45, 68);
const MUTED: Color = Color::from_rgb(84, 105, 127);
const LINE: Color = Color::from_rgb(217, 227, 236);
const BG: Color = Color::from_rgb(241, 246, 250);
const BLUE: Color = Color::from_rgb(18, 96, 198);
const RED: Color = Color::from_rgb(177, 50, 45);
const GREEN: Color = Color::from_rgb(3, 124, 96);
const WHITE: Color = Color::WHITE;

pub fn icon() -> egui::IconData {
    let mut rgba = Vec::new();
    for y in -32..32i32 {
        for x in -32..32i32 {
            let d = ((x * x + y * y) as f32).sqrt();
            let color = if d > 31. {
                Color::TRANSPARENT
            } else if d < 4.
                || (d - 14.).abs() < 1.4
                || (d - 24.).abs() < 1.4
                || (x > 0 && (x + y).abs() <= 2)
            {
                Color::from_rgb(98, 239, 205)
            } else {
                INK
            };
            rgba.extend(color.to_array());
        }
    }
    egui::IconData {
        rgba,
        width: 64,
        height: 64,
    }
}

pub fn style(ctx: &egui::Context) {
    ctx.set_visuals(egui::Visuals::light());
    ctx.style_mut(|s| {
        s.spacing.item_spacing = Vec2::new(8., 8.);
        s.spacing.interact_size.y = 28.;
        s.spacing.button_padding = Vec2::new(10., 6.);
        s.spacing.combo_width = 70.;
        s.visuals.override_text_color = Some(INK);
        s.visuals.panel_fill = BG;
        s.visuals.extreme_bg_color = WHITE;
        s.visuals.faint_bg_color = BG;
        s.visuals.selection.bg_fill = Color::from_rgb(197, 224, 255);
        s.visuals.selection.stroke = Stroke::new(1.5_f32, BLUE);
        s.visuals.widgets.inactive.weak_bg_fill = BG;
        s.visuals.widgets.inactive.bg_stroke = Stroke::new(1_f32, LINE);
        s.visuals.widgets.noninteractive.bg_stroke = Stroke::new(1_f32, LINE);
        for id in [
            egui::TextStyle::Body,
            egui::TextStyle::Button,
            egui::TextStyle::Monospace,
        ] {
            s.text_styles.get_mut(&id).unwrap().size = 15.;
        }
    });
}

fn caption(ui: &mut Ui, label: &str) {
    ui.label(Text::new(label).size(13.).color(MUTED).strong());
}

fn action(ui: &mut Ui, text: &str, color: Color, size: [f32; 2]) -> bool {
    ui.add_sized(
        size,
        Button::new(Text::new(text).color(WHITE).strong())
            .fill(color)
            .corner_radius(6),
    )
    .clicked()
}

impl Settings {
    fn controls(&mut self, ui: &mut Ui, deep: bool, enhanced: bool) {
        ui.add_space(10.);
        if deep {
            caption(ui, "IPv4-адрес");
            ui.add(
                egui::TextEdit::singleline(&mut self.address)
                    .hint_text("192.168.1.10")
                    .desired_width(f32::INFINITY)
                    .margin(Margin::symmetric(10, 8)),
            );
            ui.add_space(4.);
            ui.label(if enhanced {
                "Проверка всех 65 535 TCP-портов и определение версий сервисов."
            } else {
                "Проверка всех 65 535 TCP-портов. Версии доступны для части сервисов."
            });
            ui.label(Text::new("Лимит на хост  ·  900 с").color(MUTED).size(13.));
        } else {
            caption(ui, "Подсеть IPv4 / CIDR");
            ui.add(
                egui::TextEdit::singleline(&mut self.network)
                    .desired_width(f32::INFINITY)
                    .margin(Margin::symmetric(10, 8)),
            );
            ui.add_space(6.);
            caption(ui, "Профиль");
            ui.horizontal(|ui| {
                for (p, name) in [
                    (Profile::Fast, "FAST"),
                    (Profile::Balanced, "BALANCED"),
                    (Profile::Full, "FULL"),
                ] {
                    if ui.selectable_value(&mut self.profile, p, name).changed() {
                        self.versions = p != Profile::Fast;
                    }
                }
            });
            let desc = if !self.custom.trim().is_empty() {
                "Свои порты"
            } else {
                match self.profile {
                    Profile::Fast => {
                        if enhanced {
                            "Топ-100"
                        } else {
                            "100 портов"
                        }
                    }
                    Profile::Balanced => {
                        if enhanced {
                            "Топ-1 000"
                        } else {
                            "1 000 портов"
                        }
                    }
                    Profile::Full => "Все 65 535",
                }
            };
            ui.label(
                Text::new(format!("{desc}  ·  {} с на хост", self.profile.seconds()))
                    .size(13.)
                    .color(MUTED),
            );
            ui.add_space(6.);
            caption(ui, "Свои TCP-порты");
            ui.add(
                egui::TextEdit::singleline(&mut self.custom)
                    .hint_text("По профилю")
                    .desired_width(f32::INFINITY)
                    .margin(Margin::symmetric(10, 8)),
            )
            .on_hover_text("Заменяют порты профиля. Пример: 22,80,443,8000-8010");
            ui.add_space(4.);
            ui.horizontal(|ui| {
                ui.label("Адресов в группе");
                ui.add(egui::DragValue::new(&mut self.batch).range(1..=256));
            });
            ui.checkbox(
                &mut self.versions,
                if enhanced {
                    "Версии сервисов"
                } else {
                    "Приветствия сервисов"
                },
            );
        }
        if !enhanced {
            ui.label(Text::new("Portable работает в локальных сетях. Для определения ОС нужен расширенный режим.").size(13.).color(MUTED));
            return;
        }
        let os = if deep {
            &mut self.deep_os
        } else {
            &mut self.os
        };
        ui.add_enabled(self.privileged, egui::Checkbox::new(os, "Определение ОС"));
        if !self.privileged {
            ui.label(
                Text::new("Для определения ОС запустите приложение от администратора.")
                    .size(13.)
                    .color(MUTED),
            );
        }
    }
}

impl Scanner {
    fn components_window(&mut self, ctx: &egui::Context) {
        let mut visible = self.show_components;
        egui::Window::new("Режим сканирования")
            .open(&mut visible)
            .collapsible(false)
            .default_width(485.)
            .resizable(false)
            .vscroll(true)
            .max_height((ctx.content_rect().height() - 88.).max(200.))
            .show(ctx, |ui| self.component_details(ui));
        self.show_components = visible;
    }

    fn component_details(&mut self, ui: &mut Ui) {
        ui.set_width(485.);
        let ready = self
            .components
            .as_ref()
            .and_then(|c| c.enhanced())
            .is_some();
        ui.heading(if self.enhanced().is_some() {
            "Расширенный режим"
        } else {
            "Portable"
        });
        ui.label("Перед сканированием проверяем Nmap и Npcap. Если один из них недоступен, включается Portable.");
        ui.separator();
        if let Some(c) = &self.components {
            match &c.nmap {
                Ok((path, v)) => {
                    ui.colored_label(GREEN, format!("Nmap {v}   ·   доступен"));
                    ui.label(Text::new(path.display().to_string()).size(13.).color(MUTED));
                }
                Err(e) => {
                    ui.colored_label(RED, format!("Nmap   ·   {e}"));
                }
            }
            match &c.npcap {
                Ok(()) => {
                    ui.colored_label(GREEN, "Npcap   ·   служба запущена");
                }
                Err(e) => {
                    ui.colored_label(RED, format!("Npcap   ·   {e}"));
                }
            }
        }
        ui.separator();
        if self.portable_only && ready {
            ui.label("Чтобы включить расширенный режим, снимите флажок «Только Portable» ниже.");
        } else if !ready {
            ui.strong("Как включить расширенный режим");
            ui.label("1. Установите Nmap для Windows в стандартную папку или добавьте его в PATH. В установщике оставьте включённым Npcap.");
            ui.label("2. Если Nmap уже есть, установите или восстановите Npcap отдельно. Для установки нужны права администратора.");
            ui.label("3. Нажмите «Проверить снова». Если меняли PATH, перезапустите приложение.");
        } else {
            ui.label("Nmap уточняет сервисы и их версии. Для определения ОС запустите приложение от администратора.");
        }
        ui.horizontal(|ui| {
            ui.hyperlink_to("Скачать Nmap", "https://nmap.org/download.html");
            ui.hyperlink_to("Скачать Npcap", "https://npcap.com/#download");
        });
        ui.separator();
        ui.label("Portable использует обычные TCP-подключения. Имена сервисов предполагаются по номеру порта. Версии доступны по приветствиям отдельных сервисов.");
        ui.add_enabled_ui(self.job.is_none() && self.check.is_none(), |ui| {
            if ui
                .checkbox(
                    &mut self.portable_only,
                    "Только Portable до закрытия приложения",
                )
                .changed()
            {
                self.input_error.clear();
            }
            if ui.button("Проверить снова").clicked() {
                self.check_nmap();
            }
        });
        if self.check.is_some() {
            ui.label("Проверка компонентов…");
        }
    }

    fn header(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("header")
            .frame(
                Frame::new()
                    .fill(INK)
                    .inner_margin(Margin::symmetric(22, 12)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(32.), egui::Sense::hover());
                    let p = ui.painter();
                    let mint = Color::from_rgb(107, 238, 205);
                    for radius in [8., 14.] {
                        p.circle_stroke(r.center(), radius, Stroke::new(1.5_f32, mint));
                    }
                    p.circle_filled(r.center(), 2.6, mint);
                    p.line_segment(
                        [r.center(), r.center() + Vec2::new(11., -11.)],
                        Stroke::new(2_f32, mint),
                    );
                    ui.add_space(3.);
                    ui.label(Text::new("LAN Scanner").size(21.).strong().color(WHITE));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let enhanced = self.enhanced().is_some();
                        let status = if self.check.is_some() {
                            "Проверка компонентов…"
                        } else if enhanced {
                            "Расширенный"
                        } else {
                            "Portable"
                        };
                        let link = if enhanced {
                            "Nmap и Npcap"
                        } else {
                            "Как включить расширенный режим?"
                        };
                        if ui
                            .add(
                                Button::new(Text::new(link).color(WHITE))
                                    .fill(Color::from_rgb(46, 75, 105))
                                    .corner_radius(6),
                            )
                            .clicked()
                        {
                            self.show_components = true;
                        }
                        ui.add_space(6.);
                        ui.label(Text::new(status).color(mint));
                        let (rect, _) =
                            ui.allocate_exact_size(Vec2::splat(9.), egui::Sense::hover());
                        ui.painter().circle_filled(rect.center(), 4., mint);
                    });
                });
            });
    }

    fn sidebar(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("settings")
            .exact_width(300.)
            .resizable(false)
            .frame(Frame::new().fill(WHITE).inner_margin(20))
            .show(ctx, |ui| {
                ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let busy = self.job.is_some() || self.pending;
                        let enhanced = self.enhanced().is_some();
                        ui.label(Text::new("Сканирование").size(20.).strong());
                        ui.add_space(6.);
                        ui.add_enabled_ui(!busy, |ui| {
                            ui.horizontal(|ui| {
                                for (deep, name) in [(false, "Подсеть"), (true, "Deep Scan")]
                                {
                                    if ui
                                        .add_sized(
                                            [124., 34.],
                                            Button::new(name).selected(self.deep == deep),
                                        )
                                        .clicked()
                                    {
                                        self.deep = deep;
                                        self.input_error.clear();
                                    }
                                }
                            });
                            self.settings.controls(ui, self.deep, enhanced);
                        });
                        ui.add_space(12.);
                        if !self.input_error.is_empty() {
                            ui.colored_label(RED, &self.input_error);
                        }
                        if let Some(job) = &self.job {
                            if job.stop.load(Ordering::Relaxed) {
                                ui.label("Остановка…");
                            } else if action(ui, "Остановить", RED, [ui.available_width(), 40.])
                            {
                                job.stop.store(true, Ordering::Relaxed);
                            }
                        } else if self.pending {
                            if ui.button("Отменить запуск").clicked() {
                                self.pending = false;
                            }
                        } else {
                            ui.add_enabled_ui(self.check.is_none(), |ui| {
                                if action(
                                    ui,
                                    "Начать сканирование",
                                    BLUE,
                                    [ui.available_width(), 40.],
                                ) {
                                    if self.portable_only {
                                        self.start(ctx);
                                    } else {
                                        self.pending = true;
                                        self.check_nmap();
                                    }
                                }
                            });
                        }
                    });
            });
    }
}

impl Results {
    fn body(&mut self, ui: &mut Ui, running: bool, elapsed: u64) {
        if let Some((notice, err)) = &self.notice {
            ui.colored_label(if *err { RED } else { GREEN }, notice);
        }
        if running {
            let (fraction, stage) = match &self.progress {
                Some((stage, fraction)) => (*fraction, stage.clone()),
                None => match self.total {
                    None => (0., "Обнаружение хостов".to_owned()),
                    Some(n) => (
                        self.hosts.len() as f32 / n.max(1) as f32,
                        format!("Проверено {} из {n}", self.hosts.len()),
                    ),
                },
            };
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(format!(
                    "{stage}   ·   {}:{:02}",
                    elapsed / 60,
                    elapsed % 60
                ));
            });
            ui.add(
                egui::ProgressBar::new(fraction)
                    .desired_height(5.)
                    .fill(BLUE),
            );
        }
        if !self.messages.is_empty() {
            ScrollArea::vertical()
                .id_salt("messages")
                .max_height(90.)
                .show(ui, |ui| {
                    for (msg, err) in &self.messages {
                        ui.colored_label(
                            if *err {
                                RED
                            } else {
                                Color::from_rgb(143, 89, 6)
                            },
                            msg,
                        );
                    }
                });
        }
        ui.horizontal(|ui| {
            ui.selectable_value(
                &mut self.show_ports,
                false,
                format!("Хосты   {}", self.hosts.len()),
            );
            ui.selectable_value(
                &mut self.show_ports,
                true,
                format!("TCP-порты   {}", self.ports.len()),
            );
        });
        ui.separator();
        let count = if self.show_ports {
            self.ports.len()
        } else {
            self.hosts.len()
        };
        if count == 0 {
            ui.add_space((ui.available_height() * 0.32).max(0.));
            ui.vertical_centered(|ui| {
                let (title, hint) = if running {
                    (
                        "Ожидание результатов",
                        "Данные появятся после проверки группы адресов.",
                    )
                } else if self.target.is_empty() {
                    (
                        "Результатов пока нет",
                        "Укажите цель слева и начните сканирование.",
                    )
                } else if !self.hosts.is_empty() {
                    (
                        "Нет открытых TCP-портов",
                        "Проверьте статусы на вкладке «Хосты».",
                    )
                } else if self.cancelled {
                    ("Сканирование остановлено", "")
                } else if self.messages.iter().any(|m| m.1) {
                    ("Не удалось получить результаты", "См. сообщение выше.")
                } else {
                    ("Хосты не найдены", "Ни один адрес в подсети не ответил.")
                };
                ui.label(Text::new(title).size(19.).strong());
                ui.label(Text::new(hint).color(MUTED));
            });
            return;
        }
        let (headers, widths) = if self.show_ports {
            (
                ["IP-адрес", "Порт", "Сервис", "Продукт", "Версия"],
                [145., 65., 120., 195., 125.],
            )
        } else {
            (
                ["IP-адрес", "Имя хоста", "Устройство", "Статус", "Порты"],
                [145., 175., 165., 105., 60.],
            )
        };
        ScrollArea::horizontal()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_min_width(widths.iter().sum::<f32>() + 50.);
                ui.horizontal(|ui| {
                    for (label, width) in headers.into_iter().zip(widths) {
                        ui.add_sized(
                            [width, 20.],
                            egui::Label::new(Text::new(label).size(13.).color(MUTED))
                                .halign(Align::Min),
                        );
                    }
                });
                ScrollArea::vertical().id_salt(self.show_ports).show_rows(
                    ui,
                    32.,
                    count,
                    |ui, range| {
                        for row in range {
                            let (idx, port) = if self.show_ports {
                                let (i, j) = self.ports[row];
                                (i, Some(&self.hosts[i].ports[j]))
                            } else {
                                (row, None)
                            };
                            let host = &self.hosts[idx];
                            let ip = host.ip.to_string();
                            let n = port
                                .map_or(host.ports.len(), |p| p.port as usize)
                                .to_string();
                            let cells = match port {
                                Some(p) => [&ip[..], &n, &p.service, &p.product, &p.version],
                                None => {
                                    [&ip[..], &host.hostname, host.device_type, host.status, &n]
                                }
                            };
                            let r = ui
                                .horizontal(|ui| {
                                    for (col, (cell, width)) in
                                        cells.into_iter().zip(widths).enumerate()
                                    {
                                        let color = match col {
                                            0 => BLUE,
                                            3 if !self.show_ports => {
                                                if host.status == "ok" {
                                                    GREEN
                                                } else {
                                                    RED
                                                }
                                            }
                                            _ => INK,
                                        };
                                        let text = if cell.is_empty() { "—" } else { cell };
                                        let response = ui.add_sized(
                                            [width, 32.],
                                            egui::Label::new(Text::new(text).color(color))
                                                .truncate()
                                                .halign(Align::Min)
                                                .selectable(false),
                                        );
                                        if response.rect.width() >= width {
                                            response.on_hover_text(text);
                                        }
                                    }
                                })
                                .response;
                            let response = ui
                                .interact(
                                    r.rect,
                                    ui.id().with((self.show_ports, row)),
                                    egui::Sense::click(),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand);
                            if response.hovered() {
                                ui.painter().rect_filled(
                                    r.rect,
                                    4,
                                    Color::from_rgba_unmultiplied(25, 115, 220, 18),
                                );
                            }
                            if response.clicked() {
                                self.selected = Some(idx);
                            }
                        }
                    },
                );
            });
    }
}
impl Results {
    fn details(&mut self, ctx: &egui::Context, allow_deep: bool) -> Option<String> {
        let host = &self.hosts[*self.selected.as_ref()?];
        let mut open = true;
        let mut deep = None;
        egui::Window::new(format!("Хост  ·  {}", host.ip))
            .open(&mut open)
            .default_width(510.)
            .collapsible(false)
            .show(ctx, |ui| {
                if allow_deep && ui.button("Перейти к Deep Scan").clicked() {
                    deep = Some(host.ip.to_string());
                }
                ScrollArea::both().max_height(420.).show(ui, |ui| {
                    egui::Grid::new("host_details")
                        .num_columns(2)
                        .spacing([20., 8.])
                        .show(ui, |ui| {
                            for (label, value) in [
                                ("Имя хоста", host.hostname.as_str()),
                                ("MAC", &host.mac),
                                ("Производитель", &host.vendor),
                                ("ОС", &host.os),
                                ("Устройство", host.device_type),
                                ("Признаки", &host.evidence.join(", ")),
                                ("Статус", host.status),
                                ("Подробности", &host.detail),
                            ] {
                                caption(ui, label);
                                ui.add(
                                    egui::Label::new(if value.is_empty() { "—" } else { value })
                                        .wrap(),
                                );
                                ui.end_row();
                            }
                        });
                    ui.separator();
                    ui.strong(format!("Открытые TCP-порты  ·  {}", host.ports.len()));
                    egui::Grid::new("services").striped(true).show(ui, |ui| {
                        for p in &host.ports {
                            ui.label(p.port.to_string());
                            ui.label(&p.service);
                            ui.label(&p.product);
                            ui.label(&p.version);
                            ui.end_row();
                        }
                    });
                });
            });
        if !open || deep.is_some() {
            self.selected = None;
        }
        deep
    }
}

impl eframe::App for Scanner {
    fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        self.poll(ctx);
        self.header(ctx);
        self.sidebar(ctx);
        let busy = self.job.is_some();
        let data = &mut self.results[self.deep as usize];
        egui::CentralPanel::default()
            .frame(Frame::new().fill(BG).inner_margin(20))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(Text::new("Результаты").size(21.).strong());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.add_enabled_ui(!data.hosts.is_empty(), |ui| {
                            if action(ui, "Сохранить…", BLUE, [120., 34.]) {
                                data.save(frame, self.format, self.deep);
                            }
                        });
                        egui::ComboBox::from_id_salt("format")
                            .selected_text(self.format.extension().to_uppercase())
                            .show_ui(ui, |ui| {
                                for f in [Format::Csv, Format::Json, Format::Html] {
                                    ui.selectable_value(
                                        &mut self.format,
                                        f,
                                        f.extension().to_uppercase(),
                                    );
                                }
                            });
                    });
                });
                if !data.target.is_empty() {
                    let status = if busy {
                        "Выполняется"
                    } else if data.cancelled {
                        "Остановлено"
                    } else if data.messages.iter().any(|m| m.1)
                        || data.hosts.iter().any(|h| h.status != "ok")
                    {
                        "Завершено с замечаниями"
                    } else {
                        "Завершено"
                    };
                    ui.label(Text::new(format!("{}   ·   {status}", data.target)).color(MUTED));
                }
                ui.add_space(6.);
                Frame::new()
                    .fill(WHITE)
                    .stroke(Stroke::new(1_f32, LINE))
                    .corner_radius(10)
                    .inner_margin(16)
                    .show(ui, |ui| {
                        ui.set_min_size(ui.available_size());
                        data.body(
                            ui,
                            busy,
                            self.job.as_ref().map_or(0, |j| j.start.elapsed().as_secs()),
                        );
                    });
            });
        if let Some(ip) = data.details(ctx, !busy && !self.pending && !self.deep) {
            self.settings.address = ip;
            self.deep = true;
            self.input_error.clear();
        }
        self.components_window(ctx);
    }
}
