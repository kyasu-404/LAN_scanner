use crate::{Results, model::Host};
use serde::Serialize;
use std::{
    io::{self, BufWriter, Write},
    path::Path,
};
use tempfile::NamedTempFile;

const COLUMNS: [&str; 13] = [
    "IP", "Hostname", "MAC", "Vendor", "OS", "Device", "Evidence", "Status", "Detail", "TCP Port",
    "Service", "Product", "Version",
];

const SCAN_COLUMNS: [&str; 10] = [
    "Target",
    "Mode",
    "Scan status",
    "Incomplete",
    "Addresses checked",
    "Addresses planned",
    "Hosts found",
    "Host records",
    "Incomplete hosts",
    "Messages",
];

#[derive(Serialize)]
struct Summary<'a> {
    target: &'a str,
    mode: &'a str,
    started_at: &'a str,
    tcp_scope: &'a str,
    status: &'static str,
    incomplete: bool,
    inventory_incomplete: bool,
    cancelled: bool,
    addresses_checked: Option<usize>,
    addresses_planned: Option<usize>,
    hosts_found: Option<usize>,
    host_records: usize,
    incomplete_hosts: usize,
    messages: Vec<String>,
}

impl<'a> From<&'a Results> for Summary<'a> {
    fn from(r: &'a Results) -> Self {
        Self {
            target: &r.target,
            mode: r.mode,
            started_at: &r.started_at,
            tcp_scope: &r.tcp_scope,
            status: r.status(),
            incomplete: r.incomplete(),
            inventory_incomplete: r.inventory_incomplete(),
            cancelled: r.cancelled,
            addresses_checked: r.coverage.map(|v| v.0),
            addresses_planned: r.coverage.map(|v| v.1),
            hosts_found: r.total,
            host_records: r.hosts.len(),
            incomplete_hosts: r.incomplete_hosts(),
            messages: r
                .messages
                .iter()
                .map(|(text, error)| {
                    format!(
                        "{}: {text}",
                        if *error {
                            "Ошибка"
                        } else {
                            "Предупреждение"
                        }
                    )
                })
                .collect(),
        }
    }
}

#[derive(Serialize)]
struct Report<'a> {
    scan: Summary<'a>,
    hosts: &'a [Host],
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Csv,
    Json,
    Html,
}
impl Format {
    pub fn extension(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Json => "json",
            Self::Html => "html",
        }
    }
}

fn rows(hosts: &[Host], mut write: impl FnMut(&[&str]) -> io::Result<()>) -> io::Result<()> {
    for h in hosts {
        let ip = h.ip.to_string();
        let evidence = h.evidence.join(", ");
        for i in 0..h.ports.len().max(1) {
            let p = h.ports.get(i);
            let number = p.map(|p| p.port.to_string()).unwrap_or_default();
            write(&[
                &ip,
                &h.hostname,
                &h.mac,
                &h.vendor,
                &h.os,
                h.device_type,
                &evidence,
                h.status,
                &h.detail,
                &number,
                p.map_or("", |p| &p.service),
                p.map_or("", |p| &p.product),
                p.map_or("", |p| &p.version),
            ])?;
        }
    }
    Ok(())
}

fn spreadsheet(value: &&str) -> String {
    if value.starts_with(['\t', '\r', '\n']) || value.trim_start().starts_with(['=', '+', '-', '@'])
    {
        format!("'{value}")
    } else {
        value.to_string()
    }
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

fn html(mut out: impl Write, report: &Report<'_>) -> io::Result<()> {
    writeln!(
        out,
        r#"<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><title>LAN Scanner</title>
<style>body{{margin:2rem;color:#1b334d;font:14px "Segoe UI",sans-serif}}table{{border-collapse:collapse;width:100%}}td,th{{padding:10px;text-align:left;border-bottom:1px solid #dfe6ee}}th{{background:#163450;color:white;position:sticky;top:0}}tr:nth-child(even){{background:#f1f6fa}}</style>
</head><body><h1>LAN Scanner</h1>"#
    )?;
    let s = &report.scan;
    let color = if s.incomplete { "#ac3023" } else { "#126354" };
    writeln!(
        out,
        "<h2 style=\"color:{color}\">{}</h2><p>{} · {}</p>",
        s.status,
        escape(s.target),
        escape(s.mode)
    )?;
    if let (Some(done), Some(total)) = (s.addresses_checked, s.addresses_planned) {
        writeln!(out, "<p>Проверено адресов: {done} из {total}</p>")?;
    }
    writeln!(
        out,
        "<p>Записей хостов: {} из {}. Из них с неполным результатом: {}.</p>",
        s.host_records,
        s.hosts_found.map_or_else(|| "—".into(), |v| v.to_string()),
        s.incomplete_hosts
    )?;
    for msg in &s.messages {
        writeln!(out, "<p>{}</p>", escape(msg))?;
    }
    writeln!(out, "<table><thead><tr>")?;
    for column in COLUMNS {
        write!(out, "<th>{column}</th>")?;
    }
    writeln!(out, "</tr></thead><tbody>")?;
    rows(report.hosts, |row| {
        write!(out, "<tr>")?;
        for cell in row {
            let text = escape(cell);
            write!(out, "<td>{text}</td>")?;
        }
        writeln!(out, "</tr>")
    })?;
    writeln!(out, "</tbody></table></body></html>")
}

pub fn save(path: &Path, format: Format, results: &Results) -> io::Result<()> {
    if !results.can_save() {
        return Err(io::Error::other("Дождитесь завершения сканирования."));
    }
    let report = Report {
        scan: results.into(),
        hosts: &results.hosts,
    };
    let mut temporary = NamedTempFile::new_in(path.parent().unwrap_or(Path::new(".")))?;
    {
        let mut out = BufWriter::new(temporary.as_file_mut());
        match format {
            Format::Csv => {
                out.write_all(b"\xef\xbb\xbf")?;
                let mut csv = csv::WriterBuilder::new()
                    .terminator(csv::Terminator::CRLF)
                    .from_writer(&mut out);
                csv.write_record(COLUMNS.into_iter().chain(SCAN_COLUMNS))?;
                let s = &report.scan;
                let count = |n: Option<usize>| n.map(|v| v.to_string()).unwrap_or_default();
                let extra = [
                    s.target.to_owned(),
                    s.mode.to_owned(),
                    s.status.into(),
                    s.incomplete.to_string(),
                    count(s.addresses_checked),
                    count(s.addresses_planned),
                    count(s.hosts_found),
                    s.host_records.to_string(),
                    s.incomplete_hosts.to_string(),
                    s.messages.join("\n"),
                ];
                let meta = extra.each_ref().map(String::as_str);
                let mut record = |row: &[&str]| -> io::Result<()> {
                    Ok(csv.write_record(row.iter().chain(meta.iter()).map(spreadsheet))?)
                };
                if report.hosts.is_empty() {
                    record(&[""; COLUMNS.len()])?;
                } else {
                    rows(report.hosts, record)?;
                }
                csv.flush()?;
            }
            Format::Json => {
                serde_json::to_writer_pretty(&mut out, &report)?;
                writeln!(out)?;
            }
            Format::Html => html(&mut out, &report)?,
        }
        out.flush()?;
    }
    temporary.persist(path)?;
    Ok(())
}
