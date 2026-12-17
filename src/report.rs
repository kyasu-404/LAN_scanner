use crate::model::Host;
use std::{
    io::{self, BufWriter, Write},
    path::Path,
};
use tempfile::NamedTempFile;

const COLUMNS: [&str; 13] = [
    "IP", "Hostname", "MAC", "Vendor", "OS", "Device", "Evidence", "Status", "Detail", "TCP Port",
    "Service", "Product", "Version",
];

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

fn html(mut out: impl Write, hosts: &[Host]) -> io::Result<()> {
    writeln!(
        out,
        r#"<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><title>LAN Scanner</title>
<style>body{{margin:2rem;color:#1b334d;font:14px "Segoe UI",sans-serif}}table{{border-collapse:collapse;width:100%}}td,th{{padding:10px;text-align:left;border-bottom:1px solid #dfe6ee}}th{{background:#163450;color:white;position:sticky;top:0}}tr:nth-child(even){{background:#f1f6fa}}</style>
</head><body><h1>LAN Scanner</h1><table><thead><tr>"#
    )?;
    for column in COLUMNS {
        write!(out, "<th>{column}</th>")?;
    }
    writeln!(out, "</tr></thead><tbody>")?;
    rows(hosts, |row| {
        write!(out, "<tr>")?;
        for cell in row {
            let text = cell
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&quot;")
                .replace('\'', "&#x27;");
            write!(out, "<td>{text}</td>")?;
        }
        writeln!(out, "</tr>")
    })?;
    writeln!(out, "</tbody></table></body></html>")
}

pub fn save(path: &Path, format: Format, hosts: &[Host]) -> io::Result<()> {
    let mut temporary = NamedTempFile::new_in(path.parent().unwrap_or(Path::new(".")))?;
    {
        let mut out = BufWriter::new(temporary.as_file_mut());
        match format {
            Format::Csv => {
                out.write_all(b"\xef\xbb\xbf")?;
                let mut csv = csv::WriterBuilder::new()
                    .terminator(csv::Terminator::CRLF)
                    .from_writer(&mut out);
                csv.write_record(COLUMNS)?;
                rows(hosts, |row| {
                    Ok(csv.write_record(row.iter().map(spreadsheet))?)
                })?;
                csv.flush()?;
            }
            Format::Json => {
                serde_json::to_writer_pretty(&mut out, hosts)?;
                writeln!(out)?;
            }
            Format::Html => html(&mut out, hosts)?,
        }
        out.flush()?;
    }
    temporary.persist(path)?;
    Ok(())
}
