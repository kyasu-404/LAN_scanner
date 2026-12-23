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
    egui::IconData {
        rgba: crate::icon::render_radar_rgba(64),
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

pub fn format_host_limit(seconds: u64) -> String {
    if seconds < 60 {
        format!("До {seconds} с на хост")
    } else if seconds.is_multiple_of(60) {
        format!("До {} мин на хост", seconds / 60)
    } else if seconds.is_multiple_of(30) {
        format!("До {},5 мин на хост", seconds / 60)
    } else {
        format!("До {} мин {} с на хост", seconds / 60, seconds % 60)
    }
}

fn paint_chevron(ui: &Ui, center: egui::Pos2, color: Color) {
    let p = ui.painter();
    let stroke = Stroke::new(1.5_f32, color);
    let left = center + Vec2::new(-3.5, -1.5);
    let mid = center + Vec2::new(0., 2.0);
    let right = center + Vec2::new(3.5, -1.5);
    p.line_segment([left, mid], stroke);
    p.line_segment([mid, right], stroke);
}

fn info(ui: &mut Ui, hint: &str) {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(22.), egui::Sense::click());
    let active = response.contains_pointer()
        || response.has_focus() && !ui.input(|i| i.pointer.has_pointer());
    let (fg, bg) = if active { (WHITE, BLUE) } else { (BLUE, BG) };
    ui.painter()
        .circle(rect.center(), 9., bg, Stroke::new(1_f32, BLUE));
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        "i",
        egui::FontId::proportional(15.),
        fg,
    );
    response
        .widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, ui.is_enabled(), hint));
    if active {
        egui::Tooltip::for_widget(&response).width(310.).show(|ui| {
            ui.label(hint);
        });
    }
    response.on_hover_cursor(egui::CursorIcon::Help);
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
    fn controls(&mut self, ui: &mut Ui, deep: bool, enhanced: bool) -> bool {
        let mut subnet_selected = false;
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
            ui.label(
                Text::new(format_host_limit(Profile::Full.seconds()))
                    .color(MUTED)
                    .size(13.),
            );
        } else {
            ui.horizontal(|ui| {
                caption(ui, "Подсеть IPv4 / CIDR");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let btn = ui
                        .add(
                            Button::new(Text::new("Моя сеть").size(13.).color(BLUE).strong())
                                .fill(BG)
                                .stroke(Stroke::new(1_f32, LINE))
                                .corner_radius(6)
                                .min_size(Vec2::new(96., 24.)),
                        )
                        .on_hover_text("Выбрать подсеть из активных сетевых адаптеров");
                    paint_chevron(
                        ui,
                        egui::pos2(btn.rect.right() - 10., btn.rect.center().y),
                        BLUE,
                    );
                    if btn.clicked()
                        || (!self.adapters_loaded
                            && egui::Popup::is_id_open(
                                ui.ctx(),
                                egui::Popup::default_response_id(&btn),
                            ))
                    {
                        self.refresh_adapters();
                    }
                    egui::Popup::menu(&btn).show(|ui| {
                        ui.set_min_width(240.);
                        if self.adapters.is_empty() {
                            ui.label(
                                Text::new("Активные IPv4-сети не найдены")
                                    .size(13.)
                                    .color(MUTED),
                            );
                        } else {
                            let adapters = self.adapters.clone();
                            for adapter in adapters {
                                let label = format!("{}  ·  {}", adapter.name, adapter.cidr);
                                if ui.button(label).clicked() {
                                    self.network = adapter.cidr;
                                    subnet_selected = true;
                                    ui.close();
                                }
                            }
                        }
                        ui.separator();
                        if ui.button("Обновить список адаптеров").clicked() {
                            self.refresh_adapters();
                        }
                    });
                });
            });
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
                Text::new(format!(
                    "{desc}  ·  {}",
                    format_host_limit(self.profile.seconds())
                ))
                .size(13.)
                .color(MUTED),
            );
            ui.add_space(6.);
            let ports_hint = "Перечислите порты через запятую, диапазоны — через дефис.\nНапример, 22,80,443,8000-8010.\nДопустимы номера от 1 до 65535. Пустое поле оставляет порты профиля, свой список заменяет их.";
            ui.horizontal(|ui| {
                caption(ui, "Свои TCP-порты");
                info(ui, ports_hint);
            });
            ui.add(
                egui::TextEdit::singleline(&mut self.custom)
                    .hint_text("По профилю")
                    .desired_width(f32::INFINITY)
                    .margin(Margin::symmetric(10, 8)),
            )
            .on_hover_text(ports_hint);
            ui.add_space(4.);
            egui::CollapsingHeader::new(Text::new("Дополнительно").size(13.).color(MUTED).strong())
                .id_salt("advanced_settings")
                .default_open(false)
                .show(ui, |ui| {
                    ui.add_space(2.);
                    let hint = if enhanced {
                        "Сколько найденных устройств проверяет один запуск Nmap (1–256). Результаты появляются по группам. При значении 1 вы увидите устройства по одному, но запусков Nmap будет больше."
                    } else {
                        "Сколько найденных устройств проверять за один этап (1–256). Если найдено 4 устройства, при значении 1 они появятся по одному, при 32 — вместе. При поиске одновременно проверяется до 16 адресов."
                    };
                    ui.horizontal(|ui| {
                        ui.label("Адресов в группе").on_hover_text(hint);
                        info(ui, hint);
                        ui.add(egui::DragValue::new(&mut self.batch).range(1..=256))
                            .on_hover_text(hint);
                    });
                    ui.checkbox(
                        &mut self.versions,
                        if enhanced {
                            "Версии сервисов"
                        } else {
                            "Приветствия сервисов"
                        },
                    );
                });
        }
        if !enhanced {
            ui.label(
                Text::new(
                    "Portable работает в локальных сетях. Для определения ОС нужен расширенный режим.",
                )
                .size(13.)
                .color(MUTED),
            );
            return subnet_selected;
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
        subnet_selected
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
                    ui.label(
                        Text::new(format!("v{}", crate::APP_VERSION))
                            .size(13.)
                            .color(Color::from_rgb(168, 193, 217)),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let enhanced = self.enhanced().is_some();
                        let status = if self.check.is_some() {
                            "Проверка…"
                        } else if enhanced {
                            "Расширенный"
                        } else {
                            "Portable"
                        };
                        let mode_btn = ui
                            .add(
                                Button::new(Text::new(format!("   {status}    ")).color(WHITE))
                                    .fill(Color::from_rgb(46, 75, 105))
                                    .stroke(Stroke::new(1_f32, Color::from_rgb(70, 104, 138)))
                                    .corner_radius(6),
                            )
                            .on_hover_text("Диагностика компонентов Nmap и Npcap и выбор режима");
                        ui.painter().circle_filled(
                            egui::pos2(mode_btn.rect.left() + 12., mode_btn.rect.center().y),
                            4.,
                            mint,
                        );
                        paint_chevron(
                            ui,
                            egui::pos2(mode_btn.rect.right() - 12., mode_btn.rect.center().y),
                            mint,
                        );
                        if mode_btn.clicked() {
                            self.show_components = true;
                        }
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
                            if self.settings.controls(ui, self.deep, enhanced) {
                                self.input_error.clear();
                            }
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
    pub(crate) fn empty_message(&self, running: bool) -> (&'static str, &'static str) {
        if running {
            (
                "Ожидание результатов",
                "Данные появятся после проверки группы адресов.",
            )
        } else if self.target.is_empty() {
            (
                "Результатов пока нет",
                "Укажите цель слева и начните сканирование.",
            )
        } else if self.cancelled {
            (
                "Сканирование остановлено",
                "Сохранены только полученные результаты.",
            )
        } else if self.incomplete() {
            if self.hosts.is_empty() {
                ("Не удалось завершить проверку", "См. сообщение выше.")
            } else {
                (
                    "Данные о TCP-портах неполные",
                    "Подробности доступны на вкладке «Хосты».",
                )
            }
        } else if self.hosts.is_empty() {
            ("Хосты не найдены", "Ни один адрес в подсети не ответил.")
        } else {
            (
                "Открытые TCP-порты не найдены",
                "В пределах выбранного набора портов.",
            )
        }
    }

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
            let (mut track, _) =
                ui.allocate_exact_size(Vec2::new(ui.available_width(), 5.), egui::Sense::hover());
            ui.painter().rect_filled(track, 2, LINE);
            let filled = track.width() * fraction.clamp(0., 1.);
            if filled >= 1. {
                track.set_width(filled);
                ui.painter().rect_filled(track, 0, BLUE);
            }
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
        if self.finished && (self.incomplete_hosts() > 0 || self.missing_hosts() > 0) {
            ui.colored_label(
                RED,
                format!(
                    "Хостов с неполным результатом: {}. Без записи: {}.",
                    self.incomplete_hosts(),
                    self.missing_hosts()
                ),
            );
        }
        ui.separator();
        let count = if self.show_ports {
            self.ports.len()
        } else {
            self.hosts.len()
        };
        if count == 0 {
            ui.add_space((ui.available_height() * 0.32).max(0.));
            ui.vertical_centered(|ui| {
                let (title, hint) = self.empty_message(running);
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

impl crate::compare::Comparison {
    fn window(&mut self, ctx: &egui::Context, frame: &eframe::Frame) {
        if !self.open {
            return;
        }
        let mut open = true;
        egui::Window::new("Сравнение сканирований")
            .open(&mut open)
            .collapsible(false)
            .frame(Frame::window(&ctx.style()).fill(BG).inner_margin(16))
            .default_width(760.)
            .min_width(580.)
            .max_height((ctx.content_rect().height() - 80.).max(380.))
            .show(ctx, |ui| self.contents(ui, Some(frame)));
        self.open = open;
    }

    fn snapshot_card(
        &mut self,
        ui: &mut Ui,
        index: usize,
        title: &str,
        frame: Option<&eframe::Frame>,
    ) {
        Frame::new()
            .fill(WHITE)
            .stroke(Stroke::new(1_f32, LINE))
            .corner_radius(10)
            .inner_margin(14)
            .show(ui, |ui| {
                ui.set_min_height(148.);
                ui.horizontal(|ui| {
                    ui.label(Text::new(title).size(16.).strong());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Открыть JSON…").clicked()
                            && let Some(frame) = frame
                            && let Some(file) = rfd::FileDialog::new()
                                .set_parent(frame)
                                .set_title(format!("{title} — выберите отчёт"))
                                .add_filter("Отчёт LAN Scanner", &["json"])
                                .pick_file()
                        {
                            self.select(index, Some(&file));
                        }
                        if self.imported(index) && ui.button("Сбросить").clicked() {
                            self.select(index, None);
                        }
                    });
                });
                ui.add_space(4.);
                if let Some(summary) = self.summary(index) {
                    let source_label = if summary.file.is_empty() {
                        "Текущий сеанс"
                    } else {
                        summary.file
                    };
                    let source = ui.add(
                        egui::Label::new(Text::new(source_label).size(13.).color(MUTED)).truncate(),
                    );
                    if !summary.file.is_empty() {
                        source.on_hover_text(summary.file);
                    }
                    ui.add_space(6.);
                    let mode_text = if summary.mode.is_empty() {
                        "—".to_owned()
                    } else if summary.tcp_scope.is_empty() {
                        summary.mode.to_owned()
                    } else {
                        format!("{}  ·  {}", summary.mode, summary.tcp_scope)
                    };
                    egui::Grid::new(("cmp_card", index))
                        .num_columns(2)
                        .spacing([12., 4.])
                        .show(ui, |ui| {
                            caption(ui, "Дата");
                            ui.label(if summary.started_at.is_empty() {
                                "—"
                            } else {
                                summary.started_at
                            });
                            ui.end_row();

                            caption(ui, "Подсеть");
                            ui.label(if summary.target.is_empty() {
                                "—"
                            } else {
                                summary.target
                            });
                            ui.end_row();

                            caption(ui, "Режим");
                            ui.add(egui::Label::new(mode_text.as_str()).truncate())
                                .on_hover_text(mode_text);
                            ui.end_row();

                            caption(ui, "Статус");
                            ui.horizontal(|ui| {
                                if summary.incomplete {
                                    ui.label(Text::new("Неполный отчёт").color(RED).strong());
                                } else {
                                    ui.label(Text::new("Полный отчёт").color(GREEN).strong());
                                }
                                ui.label(
                                    Text::new(format!("·  Хостов: {}", summary.hosts))
                                        .size(13.)
                                        .color(MUTED),
                                );
                            });
                            ui.end_row();
                        });
                } else {
                    ui.add_space(14.);
                    ui.label(
                        Text::new(if index == 0 {
                            "Нет предыдущего запуска"
                        } else {
                            "Нет завершённого запуска"
                        })
                        .color(MUTED)
                        .strong(),
                    );
                    ui.label(
                        Text::new("Выполните сканирование или выберите сохранённый JSON-отчёт.")
                            .size(13.)
                            .color(MUTED),
                    );
                }
            });
    }

    fn contents(&mut self, ui: &mut Ui, frame: Option<&eframe::Frame>) {
        ui.label(
            Text::new("Два последних запуска хранятся до закрытия приложения. Для сравнения с прошлым сеансом откройте JSON-отчёт.")
                .size(13.)
                .color(MUTED),
        );
        ui.add_space(8.);
        ui.columns(2, |cols| {
            self.snapshot_card(&mut cols[0], 0, "Было", frame);
            self.snapshot_card(&mut cols[1], 1, "Стало", frame);
        });
        ui.add_space(10.);
        Frame::new()
            .fill(WHITE)
            .stroke(Stroke::new(1_f32, LINE))
            .corner_radius(10)
            .inner_margin(14)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                if let Some(error) = &self.error {
                    ui.colored_label(RED, error);
                } else if let Some(diff) = &self.diff {
                    for msg in &diff.warnings {
                        ui.colored_label(Color::from_rgb(146, 81, 4), *msg);
                    }
                    if diff.changes.is_empty() {
                        ui.strong("В полученных данных различий не найдено.");
                    } else {
                        ui.strong(format!("Различий: {}", diff.changes.len()));
                        ScrollArea::vertical()
                            .id_salt("changes")
                            .auto_shrink([false, true])
                            .max_height((ui.ctx().content_rect().height() - 420.).clamp(115., 420.))
                            .show(ui, |ui| {
                                for change in &diff.changes {
                                    ui.separator();
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(Text::new(change.title).strong().color(
                                            if change.uncertain {
                                                Color::from_rgb(146, 81, 4)
                                            } else {
                                                BLUE
                                            },
                                        ));
                                        ui.label(&change.device);
                                    });
                                    if !change.details.is_empty() {
                                        ui.label(&change.details);
                                    }
                                }
                            });
                    }
                } else {
                    ui.label(
                        Text::new("Выберите два отчёта для одной подсети или одного IPv4-адреса.")
                            .color(MUTED),
                    );
                }
            });
    }
}

impl Scanner {
    pub(crate) fn render_ui(&mut self, ctx: &egui::Context, frame: Option<&eframe::Frame>) {
        self.header(ctx);
        self.sidebar(ctx);
        let busy = self.job.is_some();
        let data = &mut self.results[self.deep as usize];
        let comparison = &mut self.comparisons[self.deep as usize];
        egui::CentralPanel::default()
            .frame(Frame::new().fill(BG).inner_margin(20))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(Text::new("Результаты").size(21.).strong());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.add_enabled_ui(!busy && !self.pending && data.can_save(), |ui| {
                            if action(ui, "Сохранить…", BLUE, [120., 34.])
                                && let Some(frame) = frame
                            {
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
                        if ui
                            .add_enabled(
                                !busy && !self.pending,
                                Button::new("Сравнить…")
                                    .fill(WHITE)
                                    .stroke(Stroke::new(1_f32, LINE)),
                            )
                            .clicked()
                        {
                            comparison.open = true;
                        }
                    });
                });
                if !data.target.is_empty() {
                    let color = if data.finished && data.incomplete() {
                        RED
                    } else {
                        MUTED
                    };
                    ui.label(
                        Text::new(format!(
                            "{}   ·   {}   ·   {}",
                            data.target,
                            data.mode,
                            data.status()
                        ))
                        .color(color),
                    );
                    if let Some((checked, planned)) = data.coverage
                        && checked < planned
                    {
                        ui.colored_label(
                            RED,
                            format!(
                                "Обнаружение прервано. Проверено адресов: {checked} из {planned}."
                            ),
                        );
                    }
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
        if let Some(frame) = frame {
            comparison.window(ctx, frame);
        }
        self.components_window(ctx);
    }
}

impl eframe::App for Scanner {
    fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        self.poll(ctx);
        self.render_ui(ctx, Some(frame));
    }
}

#[cfg(test)]
#[test]
fn zero_progress_has_a_track_without_blue_fill() {
    let ctx = egui::Context::default();
    style(&ctx);
    let mut results = Results {
        total: Some(4),
        ..Default::default()
    };
    for done in 0..=1 {
        if done == 1 {
            results
                .hosts
                .push(crate::Host::new(std::net::Ipv4Addr::LOCALHOST));
        }
        let output = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                results.body(ui, true, 11);
            });
        });
        let bars = output
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Rect(r) if r.rect.height() == 5.0 => Some((r.fill, r.rect.width())),
                _ => None,
            })
            .collect::<Vec<_>>();
        let width = bars.iter().find(|r| r.0 == LINE).unwrap().1;
        let fill = bars.iter().find(|r| r.0 == BLUE);
        if done == 0 {
            assert!(fill.is_none());
        } else {
            assert!((fill.unwrap().1 - width / 4.).abs() < 1.);
        }
    }
}

#[cfg(test)]
#[test]
fn header_displays_app_version() {
    let ctx = egui::Context::default();
    let mut app = Scanner::init(&ctx, false);
    let output = ctx.run(egui::RawInput::default(), |ctx| {
        app.render_ui(ctx, None);
    });
    let mut texts = Vec::new();
    for clipped in &output.shapes {
        collect_text(&clipped.shape, &mut texts);
    }
    let version = format!("v{}", crate::APP_VERSION);
    assert!(
        texts.iter().any(|t| t.contains("LAN Scanner")),
        "header did not render app name: {texts:?}"
    );
    assert!(
        texts.iter().any(|t| t.contains(&version)),
        "header did not render version {version}: {texts:?}"
    );
    assert!(
        texts.iter().any(|t| t.contains("Portable")),
        "header did not render compact Portable mode button: {texts:?}"
    );
    assert!(
        !texts
            .iter()
            .any(|t| t.contains("Как включить расширенный режим?")),
        "old verbose header button should be replaced by compact mode button: {texts:?}"
    );
    assert!(
        texts.iter().any(|t| t.contains("Моя сеть")),
        "sidebar did not render subnet picker button: {texts:?}"
    );
    assert!(
        texts.iter().any(|t| t.contains("До 3 мин на хост")),
        "sidebar did not render human-readable host time limit: {texts:?}"
    );
    assert!(
        texts.iter().any(|t| t.contains("Дополнительно")),
        "sidebar did not render collapsible advanced section: {texts:?}"
    );
    assert!(
        !texts.iter().any(|t| t.contains("Адресов в группе")),
        "advanced batch setting should be collapsed by default: {texts:?}"
    );
    assert!(
        !texts.iter().any(|t| t.contains("Приветствия сервисов")),
        "advanced banners setting should be collapsed by default: {texts:?}"
    );
}

#[cfg(test)]
#[test]
fn comparison_cards_render_before_and_after_metadata() {
    let ctx = egui::Context::default();
    style(&ctx);
    let mut cmp = crate::compare::Comparison::default();
    let complete = Results {
        target: "192.168.1.0/24".into(),
        mode: "Portable",
        started_at: "23.12.2026 10:15:00".into(),
        tcp_scope: "FAST".into(),
        finished: true,
        total: Some(0),
        ..Default::default()
    };
    let incomplete = Results {
        target: "192.168.1.0/24".into(),
        mode: "Portable",
        started_at: "23.12.2026 11:30:00".into(),
        tcp_scope: "BALANCED".into(),
        finished: true,
        cancelled: true,
        total: Some(1),
        ..Default::default()
    };
    cmp.remember(&complete);
    cmp.remember(&incomplete);
    cmp.open = true;

    let output = ctx.run(egui::RawInput::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            cmp.contents(ui, None);
        });
    });
    let mut texts = Vec::new();
    for clipped in &output.shapes {
        collect_text(&clipped.shape, &mut texts);
    }
    for expected in [
        "Было",
        "Стало",
        "23.12.2026 10:15:00",
        "23.12.2026 11:30:00",
        "192.168.1.0/24",
        "Полный отчёт",
        "Неполный отчёт",
    ] {
        assert!(
            texts.iter().any(|t| t.contains(expected)),
            "comparison cards missing '{expected}': {texts:?}"
        );
    }
}

#[cfg(test)]
fn collect_text(shape: &egui::Shape, out: &mut Vec<String>) {
    match shape {
        egui::Shape::Text(text) => out.push(text.galley.text().to_owned()),
        egui::Shape::Vec(shapes) => {
            for s in shapes {
                collect_text(s, out);
            }
        }
        _ => {}
    }
}
