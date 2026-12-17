use crate::model::{Host, Port, Run};
use quick_xml::{Reader, events::Event};
use roxmltree::{Document, Node};
use std::error::Error;

fn child<'a, 'b>(node: Node<'a, 'b>, name: &str) -> Option<Node<'a, 'b>> {
    node.children().find(|n| n.has_tag_name(name))
}

fn parse_host(root: Node<'_, '_>) -> Result<Option<Host>, Box<dyn Error>> {
    let address = |kind| {
        root.children()
            .find(|n| n.has_tag_name("address") && n.attribute("addrtype") == Some(kind))
    };
    let Some(ip) = address("ipv4") else {
        return Ok(None);
    };
    let mut host = Host::new(ip.attribute("addr").ok_or("Нет IPv4")?.parse()?);
    if let Some(name) = child(root, "hostnames").and_then(|n| child(n, "hostname")) {
        host.hostname = name.attribute("name").unwrap_or_default().into();
    }
    if let Some(mac) = address("mac") {
        host.mac = mac.attribute("addr").unwrap_or_default().into();
        host.vendor = mac.attribute("vendor").unwrap_or_default().into();
    }
    if let Some(os) = child(root, "os").and_then(|n| child(n, "osmatch")) {
        host.os = os.attribute("name").unwrap_or("Unknown").into();
    }
    if let Some(ports) = child(root, "ports") {
        for p in ports
            .children()
            .filter(|n| n.has_tag_name("port") && n.attribute("protocol") == Some("tcp"))
        {
            if child(p, "state").and_then(|n| n.attribute("state")) != Some("open") {
                continue;
            }
            let service = child(p, "service");
            let field = |key: &str| {
                service
                    .and_then(|s| s.attribute(key))
                    .unwrap_or_default()
                    .to_owned()
            };
            host.ports.push(Port {
                port: p.attribute("portid").ok_or("Нет номера порта")?.parse()?,
                service: field("name"),
                product: field("product"),
                version: field("version"),
            });
        }
        host.ports.sort_by_key(|p| p.port);
    }
    if root.attribute("timedout") == Some("true") {
        host.status = "timeout";
        host.detail = "Nmap превысил лимит времени для хоста.".into();
    } else if child(root, "status").and_then(|s| s.attribute("state")) != Some("up") {
        host.status = "no_response";
        host.detail = "Хост не подтвердил доступность.".into();
    }
    Ok(Some(host))
}

// Read complete records independently, even if a timeout cut the XML stream short.
fn records(bytes: &[u8], run: &mut Run) -> Result<(), Box<dyn Error>> {
    let mut reader = Reader::from_reader(bytes);
    let mut finished = false;
    let mut depth = 0usize;
    loop {
        let start = reader.buffer_position() as usize;
        let event = reader.read_event()?;
        match &event {
            Event::Start(tag) | Event::Empty(tag)
                if matches!(tag.name().as_ref(), b"host" | b"finished" | b"hosts") =>
            {
                if matches!(event, Event::Start(_)) {
                    reader.read_to_end(tag.name())?;
                }
                let fragment =
                    std::str::from_utf8(&bytes[start..reader.buffer_position() as usize])?;
                let doc = Document::parse(fragment)?;
                let root = doc.root_element();
                if root.has_tag_name("hosts") {
                    run.addresses_scanned = root.attribute("total").and_then(|v| v.parse().ok());
                } else if root.has_tag_name("finished") {
                    finished = true;
                    if root.attribute("exit") == Some("error") {
                        run.error = root
                            .attribute("errormsg")
                            .filter(|s| !s.is_empty())
                            .unwrap_or("Nmap сообщил об ошибке.")
                            .into();
                    }
                } else if let Some(host) = parse_host(root)? {
                    run.hosts.insert(host.ip, host);
                }
            }
            Event::Start(_) => depth += 1,
            Event::End(_) => depth = depth.checked_sub(1).ok_or("Лишний закрывающий тег")?,
            Event::Eof => break,
            _ => {}
        }
    }
    if depth != 0 {
        return Err("Документ оборван".into());
    }
    if !finished {
        run.error = "В XML Nmap отсутствует итог сканирования.".into();
    }
    Ok(())
}

pub fn parse(bytes: &[u8]) -> Run {
    let mut run = Run::default();
    if let Err(e) = records(bytes, &mut run)
        && run.error.is_empty()
    {
        run.error = format!("Некорректный или неполный XML Nmap: {e}");
    }
    run
}
