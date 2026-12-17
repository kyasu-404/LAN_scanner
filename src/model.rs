use serde::Serialize;
use std::{collections::BTreeMap, net::Ipv4Addr};

#[derive(Debug, Serialize)]
pub struct Port {
    pub port: u16,
    pub service: String,
    pub product: String,
    pub version: String,
}

#[derive(Debug, Serialize)]
pub struct Host {
    pub ip: Ipv4Addr,
    pub hostname: String,
    pub os: String,
    pub mac: String,
    pub vendor: String,
    pub ports: Vec<Port>,
    pub device_type: &'static str,
    pub evidence: Vec<&'static str>,
    pub status: &'static str,
    pub detail: String,
}

impl Host {
    pub fn new(ip: Ipv4Addr) -> Self {
        Self {
            ip,
            hostname: String::new(),
            os: "Unknown".into(),
            mac: String::new(),
            vendor: String::new(),
            ports: vec![],
            device_type: "Unknown",
            evidence: vec![],
            status: "ok",
            detail: String::new(),
        }
    }

    pub fn classify(&mut self) {
        let has = |number| self.ports.iter().any(|p| p.port == number);
        let products = self
            .ports
            .iter()
            .map(|p| p.product.as_str())
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase();
        let os = self.os.to_lowercase();
        let mut candidates = Vec::new();
        if os.contains("mikrotik") || products.contains("mikrotik") {
            candidates.push(("MikroTik", "MikroTik в отпечатке ОС или названии сервиса"));
        }
        if ["synology", "qnap", "diskstation"]
            .iter()
            .any(|s| products.contains(s))
        {
            candidates.push(("NAS", "Продукт Synology, QNAP или DiskStation"));
        }
        if products.contains("ip camera") || products.contains("network camera") {
            candidates.push(("IP Camera", "Сервис идентифицирован как IP-камера"));
        }
        if [515, 631, 9100].into_iter().filter(|&p| has(p)).count() >= 2 {
            candidates.push(("Printer / Print server", "Открыто несколько портов печати"));
        }
        if os.contains("windows") {
            candidates.push(("Windows host", "Windows в отпечатке ОС"));
        } else if has(445) && has(3389) && self.os == "Unknown" {
            candidates.push(("Windows host", "Открыты TCP 445 и 3389"));
        }
        self.device_type = if candidates.len() == 1 {
            candidates[0].0
        } else {
            "Unknown"
        };
        self.evidence = candidates.into_iter().map(|(_, reason)| reason).collect();
    }
}

#[derive(Default, Debug)]
pub struct Run {
    pub hosts: BTreeMap<Ipv4Addr, Host>,
    pub addresses_scanned: Option<usize>,
    pub error: String,
    pub warnings: String,
    pub timed_out: bool,
}

impl Run {
    pub fn collect(mut self, targets: Vec<Host>) -> Vec<Host> {
        targets
            .into_iter()
            .map(|mut original| {
                let Some(mut scanned) = self.hosts.remove(&original.ip) else {
                    if self.error.is_empty() {
                        original.status = "no_response";
                        original.detail = "Nmap не вернул результат по адресу.".into();
                    } else {
                        original.status = if self.timed_out { "timeout" } else { "error" };
                        original.detail.clone_from(&self.error);
                    }
                    return original;
                };
                if scanned.hostname.is_empty() {
                    scanned.hostname = original.hostname;
                }
                if scanned.mac.is_empty() {
                    scanned.mac.clone_from(&original.mac);
                }
                if scanned.mac == original.mac && scanned.vendor.is_empty() {
                    scanned.vendor = original.vendor;
                }
                if !self.error.is_empty() && scanned.status == "ok" {
                    scanned.status = "partial";
                    scanned.detail.clone_from(&self.error);
                }
                scanned.classify();
                scanned
            })
            .collect()
    }
}
