//! Comparison uses only recorded observations. No network access or automatic files.
use crate::Results;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::Ipv4Addr,
    path::Path,
};

#[cfg(windows)]
pub fn local_time() -> String {
    use windows_sys::Win32::{Foundation::SYSTEMTIME, System::SystemInformation::GetLocalTime};
    let mut t = SYSTEMTIME::default();
    // SAFETY: the OS writes a SYSTEMTIME to the caller-owned output buffer.
    unsafe { GetLocalTime(&mut t) };
    format!(
        "{:02}.{:02}.{} {:02}:{:02}:{:02}",
        t.wDay, t.wMonth, t.wYear, t.wHour, t.wMinute, t.wSecond
    )
}

#[cfg(not(windows))]
pub fn local_time() -> String {
    String::new()
}

#[derive(Default, Deserialize)]
struct Metadata {
    target: String,
    mode: String,
    #[serde(default)]
    started_at: String,
    #[serde(default)]
    tcp_scope: String,
    incomplete: bool,
    inventory_incomplete: Option<bool>,
}

#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
struct Tcp {
    port: u16,
}

#[derive(Deserialize)]
struct Device {
    ip: Ipv4Addr,
    #[serde(default)]
    mac: String,
    #[serde(default)]
    hostname: String,
    status: String,
    ports: BTreeSet<Tcp>,
}

impl Device {
    fn mac_key(&self) -> Option<u64> {
        let hex = self.mac.replace([':', '-'], "");
        if hex.len() != 12 {
            return None;
        }
        u64::from_str_radix(&hex, 16)
            .ok()
            .filter(|v| *v != 0 && *v != 0xffff_ffff_ffff)
    }

    fn label(&self) -> String {
        let mut label = self.ip.to_string();
        for value in [&self.hostname, &self.mac] {
            if !value.is_empty() {
                label.push_str("   ·   ");
                label.push_str(value);
            }
        }
        label
    }

    fn observed(&self) -> bool {
        self.status == "ok" || !self.ports.is_empty()
    }
}

#[derive(Deserialize)]
struct Snapshot {
    scan: Metadata,
    hosts: Vec<Device>,
    #[serde(skip)]
    file: String,
}

impl Snapshot {
    fn capture(r: &Results) -> Self {
        Self {
            scan: Metadata {
                target: r.target.clone(),
                mode: r.mode.into(),
                started_at: r.started_at.clone(),
                tcp_scope: r.tcp_scope.clone(),
                incomplete: r.incomplete(),
                inventory_incomplete: Some(r.inventory_incomplete()),
            },
            hosts: r
                .hosts
                .iter()
                .map(|h| Device {
                    ip: h.ip,
                    mac: h.mac.clone(),
                    hostname: h.hostname.clone(),
                    status: h.status.into(),
                    ports: h.ports.iter().map(|p| Tcp { port: p.port }).collect(),
                })
                .collect(),
            file: String::new(),
        }
    }

    fn load(path: &Path) -> Result<Self, String> {
        let bytes = std::fs::read(path).map_err(|e| format!("Не удалось открыть отчёт: {e}"))?;
        let bytes = bytes
            .strip_prefix(b"\xef\xbb\xbf")
            .unwrap_or(&bytes)
            .trim_ascii_start();
        let mut snap: Self = if bytes.starts_with(b"[") {
            // Older exports were arrays without scan-wide metadata.
            serde_json::from_slice(bytes).map(|hosts| Self {
                scan: Metadata {
                    incomplete: true,
                    ..Default::default()
                },
                hosts,
                file: String::new(),
            })
        } else {
            serde_json::from_slice(bytes)
        }
        .map_err(|e| format!("Нужен JSON-отчёт LAN Scanner. {e}"))?;
        snap.file = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        snap.hosts.sort_by_key(|h| h.ip);
        if snap.hosts.windows(2).any(|w| w[0].ip == w[1].ip) {
            return Err("В отчёте повторяются IP-адреса.".into());
        }
        snap.scan.incomplete |= snap.hosts.iter().any(|h| h.status != "ok");
        Ok(snap)
    }

    #[cfg(test)]
    fn description(&self) -> String {
        let s = &self.scan;
        let mut parts = vec![];
        for value in [&self.file, &s.started_at, &s.target, &s.mode, &s.tcp_scope] {
            if !value.is_empty() {
                parts.push(value.to_string());
            }
        }
        parts.push(format!("Хостов: {}", self.hosts.len()));
        if s.incomplete {
            parts.push("Неполные данные".into());
        }
        parts.join("  ·  ")
    }

    fn unique_macs(&self) -> HashMap<u64, Option<usize>> {
        let mut index = HashMap::new();
        for (i, h) in self.hosts.iter().enumerate() {
            if let Some(key) = h.mac_key() {
                index
                    .entry(key)
                    .and_modify(|v| *v = None)
                    .or_insert(Some(i));
            }
        }
        index
    }
}

pub struct Change {
    pub title: &'static str,
    pub device: String,
    pub details: String,
    pub uncertain: bool,
}

#[derive(Default)]
pub struct Diff {
    pub warnings: Vec<&'static str>,
    pub changes: Vec<Change>,
}

fn numbers<'a>(ports: impl Iterator<Item = &'a Tcp>) -> String {
    ports
        .map(|p| p.port.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

fn compare(old: &Snapshot, new: &Snapshot) -> Result<Diff, String> {
    let (a, b) = (&old.scan, &new.scan);
    let known = !a.target.is_empty() && !b.target.is_empty();
    if known && a.target != b.target {
        return Err("Цели сканирования различаются. Выберите два отчёта для одной подсети или одного адреса.".into());
    }
    let mut diff = Diff::default();
    if !known {
        diff.warnings
            .push("В старом отчёте нет цели. Убедитесь, что оба запуска относятся к одной сети.");
    }
    if a.incomplete || b.incomplete {
        diff.warnings.push("Есть неполные данные. Отсутствие записи не подтверждает исчезновение устройства или закрытие порта.");
    }
    let same_scope =
        known && !a.tcp_scope.is_empty() && a.tcp_scope == b.tcp_scope && a.mode == b.mode;
    if !same_scope {
        diff.warnings.push("Режимы или наборы TCP-портов различаются либо неизвестны. Показаны только различия в наблюдениях.");
    }
    // Reserve unique MAC matches first, so an address reassigned by DHCP
    // cannot consume the old record of a device that has moved.
    let old_macs = old.unique_macs();
    let new_macs = new.unique_macs();
    let by_ip: BTreeMap<_, _> = old
        .hosts
        .iter()
        .enumerate()
        .map(|(i, h)| (h.ip, i))
        .collect();
    let mut used = vec![false; old.hosts.len()];
    let mut pairs = vec![None; new.hosts.len()];
    for (mac, index) in new_macs {
        if let (Some(j), Some(&Some(i))) = (index, old_macs.get(&mac)) {
            pairs[j] = Some(i);
            used[i] = true;
        }
    }
    for (h, pair) in new.hosts.iter().zip(pairs) {
        let prior = pair.or_else(|| by_ip.get(&h.ip).copied().filter(|&i| !used[i]));
        let Some(i) = prior else {
            let uncertain =
                !known || a.inventory_incomplete.unwrap_or(a.incomplete) || !h.observed();
            let ports = numbers(h.ports.iter());
            diff.changes.push(Change {
                title: if uncertain {
                    "Только во втором отчёте"
                } else if h.mac_key().is_some() {
                    "Новое устройство"
                } else {
                    "Новый IP-адрес"
                },
                device: h.label(),
                details: if ports.is_empty() {
                    String::new()
                } else {
                    format!("Открытые TCP-порты: {ports}")
                },
                uncertain,
            });
            continue;
        };
        used[i] = true;
        let prev = &old.hosts[i];
        if let (Some(m1), Some(m2)) = (prev.mac_key(), h.mac_key())
            && m1 != m2
        {
            diff.changes.push(Change {
                title: "Сменился MAC-адрес",
                device: h.label(),
                details: format!(
                    "Ранее {}. Возможно, по этому IP теперь другое устройство.",
                    prev.mac
                ),
                uncertain: true,
            });
            continue;
        }
        if prev.ip != h.ip {
            diff.changes.push(Change {
                title: "Изменился IP-адрес",
                device: h.label(),
                details: format!("Прежний адрес — {}", prev.ip),
                uncertain: false,
            });
        }
        let added = numbers(h.ports.difference(&prev.ports));
        let removed = numbers(prev.ports.difference(&h.ports));
        if added.is_empty() && removed.is_empty() {
            continue;
        }
        let uncertain = !same_scope || prev.status != "ok" || h.status != "ok";
        let mut lines = vec![];
        if !added.is_empty() {
            lines.push(if uncertain {
                format!("Только во втором: {added}")
            } else {
                format!("Обнаружены открытыми: {added}")
            });
        }
        if !removed.is_empty() {
            lines.push(if uncertain {
                format!("Только в первом: {removed}")
            } else {
                format!("Больше не видны открытыми: {removed}")
            });
        }
        diff.changes.push(Change {
            title: if uncertain {
                "TCP · требуется проверка"
            } else {
                "Изменились TCP-порты"
            },
            device: h.label(),
            details: lines.join("\n"),
            uncertain,
        });
    }
    for (h, matched) in old.hosts.iter().zip(used) {
        if !matched {
            let uncertain =
                !known || b.inventory_incomplete.unwrap_or(b.incomplete) || !h.observed();
            diff.changes.push(Change {
                title: if uncertain {
                    "Только в первом отчёте"
                } else {
                    "Не обнаружено повторно"
                },
                device: h.label(),
                details: String::new(),
                uncertain,
            });
        }
    }
    Ok(diff)
}

pub struct SnapshotSummary<'a> {
    pub file: &'a str,
    pub started_at: &'a str,
    pub target: &'a str,
    pub mode: &'a str,
    pub tcp_scope: &'a str,
    pub hosts: usize,
    pub incomplete: bool,
}

#[derive(Default)]
pub struct Comparison {
    pub open: bool,
    recent: [Option<Snapshot>; 2],
    files: [Option<Snapshot>; 2],
    pub error: Option<String>,
    pub diff: Option<Diff>,
}

impl Comparison {
    fn source(&self, i: usize) -> Option<&Snapshot> {
        self.files[i].as_ref().or(self.recent[i].as_ref())
    }

    fn refresh(&mut self) {
        self.error = None;
        self.diff = None;
        if let (Some(a), Some(b)) = (self.source(0), self.source(1)) {
            match compare(a, b) {
                Ok(diff) => self.diff = Some(diff),
                Err(e) => self.error = Some(e),
            }
        }
    }

    pub fn remember(&mut self, r: &Results) {
        self.recent[0] = self.recent[1].take();
        self.recent[1] = Some(Snapshot::capture(r));
        self.files = Default::default();
        self.refresh();
    }

    #[cfg(test)]
    pub fn description(&self, i: usize) -> Option<String> {
        self.source(i).map(Snapshot::description)
    }

    pub fn summary(&self, i: usize) -> Option<SnapshotSummary<'_>> {
        let snap = self.source(i)?;
        Some(SnapshotSummary {
            file: &snap.file,
            started_at: &snap.scan.started_at,
            target: &snap.scan.target,
            mode: &snap.scan.mode,
            tcp_scope: &snap.scan.tcp_scope,
            hosts: snap.hosts.len(),
            incomplete: snap.scan.incomplete,
        })
    }

    pub fn imported(&self, i: usize) -> bool {
        self.files[i].is_some()
    }

    pub fn select(&mut self, i: usize, path: Option<&Path>) {
        match path.map(Snapshot::load).transpose() {
            Ok(file) => {
                self.files[i] = file;
                self.refresh();
            }
            Err(e) => {
                self.error = Some(e);
                self.diff = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Host,
        model::Port,
        report::{self, Format},
    };
    fn device(last: u8, mac: &str, ports: &[u16]) -> Host {
        let mut h = Host::new([192, 0, 2, last].into());
        h.mac = mac.into();
        h.ports = ports
            .iter()
            .map(|&port| Port {
                port,
                service: String::new(),
                product: String::new(),
                version: String::new(),
            })
            .collect();
        h
    }

    fn result(hosts: Vec<Host>) -> Results {
        Results {
            target: "192.0.2.0/24".into(),
            mode: "Portable",
            finished: true,
            tcp_scope: "FAST".into(),
            started_at: "01.01.2026 10:11:12".into(),
            total: Some(hosts.len()),
            hosts,
            ..Default::default()
        }
    }

    #[test]
    fn mac_match_survives_reused_ip_and_reordered_reports() {
        let old = result(vec![
            device(1, "AA:00:00:00:00:01", &[80, 443]),
            device(4, "", &[53]),
        ]);
        let new = result(vec![
            device(1, "AB:00:00:00:00:02", &[123]),
            device(3, "aa-00-00-00-00-01", &[443, 22]),
        ]);
        let mut comparison = Comparison::default();
        comparison.remember(&old);
        assert!(comparison.diff.is_none());
        comparison.remember(&new);
        let changes = &comparison.diff.as_ref().unwrap().changes;
        assert_eq!(changes.len(), 4);
        assert_eq!(changes[0].title, "Новое устройство");
        assert_eq!(changes[1].title, "Изменился IP-адрес");
        assert_eq!(changes[2].title, "Изменились TCP-порты");
        assert_eq!(
            changes[2].details,
            "Обнаружены открытыми: 22\nБольше не видны открытыми: 80"
        );
        assert_eq!(changes[3].title, "Не обнаружено повторно");
        comparison.remember(&new);
        assert!(comparison.diff.unwrap().changes.is_empty());
    }

    #[test]
    fn different_mac_at_same_address_is_not_a_port_change() {
        let old = result(vec![device(2, "aa:00:00:00:00:01", &[80])]);
        let new = result(vec![device(2, "aa:00:00:00:00:02", &[443])]);
        let diff = compare(&Snapshot::capture(&old), &Snapshot::capture(&new)).unwrap();
        assert_eq!(diff.changes.len(), 1);
        assert_eq!(diff.changes[0].title, "Сменился MAC-адрес");
    }

    #[test]
    fn limited_coverage_or_different_settings_never_confirm_closure() {
        let old = Snapshot::capture(&result(vec![device(1, "", &[80]), device(2, "", &[])]));
        let mut new = result(vec![device(1, "", &[])]);
        new.hosts[0].status = "timeout";
        new.coverage = Some((10, 254));
        let diff = compare(&old, &Snapshot::capture(&new)).unwrap();
        assert_eq!(diff.changes.len(), 2);
        assert!(diff.changes.iter().all(|c| c.uncertain));
        assert_eq!(diff.changes[0].details, "Только в первом: 80");
        new.hosts[0].status = "ok";
        new.coverage = Some((254, 254));
        new.tcp_scope = "443".into();
        assert!(compare(&old, &Snapshot::capture(&new)).unwrap().changes[0].uncertain);
        new.target = "192.0.2.0/25".into();
        assert!(compare(&old, &Snapshot::capture(&new)).is_err());
    }

    #[test]
    fn compare_json_with_session_and_other_files() {
        let before = result(vec![device(7, "", &[80])]);
        let after = result(vec![device(7, "", &[80, 443])]);
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("было.json");
        let b = dir.path().join("стало.json");
        report::save(&a, Format::Json, &before).unwrap();
        report::save(&b, Format::Json, &after).unwrap();
        let mut view = Comparison::default();
        view.remember(&after);
        view.select(0, Some(&a));
        assert!(view.description(0).unwrap().contains("10:11:12"));
        assert_eq!(
            view.diff.as_ref().unwrap().changes[0].details,
            "Обнаружены открытыми: 443"
        );
        view.select(1, Some(&b));
        assert_eq!(view.diff.as_ref().unwrap().changes.len(), 1);
        std::fs::write(&a, serde_json::to_vec(&before.hosts).unwrap()).unwrap();
        view.select(0, Some(&a));
        assert!(view.diff.as_ref().unwrap().changes[0].uncertain);
        std::fs::write(&a, b"{}").unwrap();
        view.select(0, Some(&a));
        assert!(view.error.is_some() && view.diff.is_none());
        view.select(0, None);
        assert!(view.error.is_none() && !view.imported(0));
    }
}
