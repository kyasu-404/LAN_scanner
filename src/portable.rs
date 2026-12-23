use crate::{
    model::{Host, Port},
    names::Names,
    scan::{Event, Plan, Profile, Target},
    windows_net,
};
use std::{
    collections::{BTreeSet, HashMap},
    io::{self, Read},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    sync::{
        LazyLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

static VENDORS: LazyLock<HashMap<&str, &str>> = LazyLock::new(|| {
    include_str!("../assets/oui.tsv")
        .lines()
        .filter_map(|s| s.split_once('\t'))
        .collect()
});
static SERVICES: LazyLock<HashMap<u16, &str>> = LazyLock::new(|| {
    include_str!("../assets/tcp.tsv")
        .lines()
        .filter_map(|s| {
            let (port, name) = s.split_once('\t')?;
            Some((port.parse().ok()?, name))
        })
        .collect()
});

const WORKERS: usize = 32;
const CONNECT_MS: usize = 300;

// Local inventory presets are independent of Nmap's frequency database.
const FAST: [u16; 100] = [
    7, 9, 13, 20, 21, 22, 23, 25, 37, 53, 79, 80, 81, 88, 110, 111, 113, 119, 135, 139, 143, 161,
    179, 194, 389, 427, 443, 445, 465, 500, 512, 513, 514, 515, 548, 554, 587, 631, 636, 873, 902,
    989, 990, 993, 995, 1025, 1080, 1194, 1433, 1521, 1720, 1723, 1883, 1900, 2000, 2049, 2222,
    2375, 3000, 3128, 3268, 3269, 3306, 3389, 3690, 4000, 4443, 5000, 5001, 5060, 5222, 5357, 5432,
    5672, 5900, 5985, 5986, 6000, 6379, 7000, 8000, 8008, 8080, 8081, 8088, 8090, 8443, 8554, 8883,
    8888, 9000, 9001, 9090, 9100, 9200, 9418, 10000, 11211, 27017, 49152,
];

pub fn port_list(plan: &Plan) -> Vec<u16> {
    if let Some(list) = &plan.custom {
        // Plan has already validated and normalized every range.
        let mut selected = BTreeSet::new();
        for part in list.split(',') {
            let (a, b) = part.split_once('-').unwrap_or((part, part));
            selected.extend(a.parse::<u16>().unwrap()..=b.parse::<u16>().unwrap());
        }
        return selected.into_iter().collect();
    }
    match plan.profile {
        Profile::Fast => FAST.to_vec(),
        Profile::Balanced => {
            let mut list = BTreeSet::from(FAST);
            for p in 1..=u16::MAX {
                if list.len() == 1000 {
                    break;
                }
                if SERVICES.contains_key(&p) {
                    list.insert(p);
                }
            }
            list.into_iter().collect()
        }
        Profile::Full => (1..=u16::MAX).collect(),
    }
}

pub fn validate(target: &Target) -> Result<(), String> {
    let valid = match target {
        Target::Single(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
        Target::Network(net) => {
            if net.prefix_len() < 16 {
                return Err("Для Portable укажите подсеть /16 или меньше по числу адресов.".into());
            }
            let ip = net.network();
            ip.is_private() || ip.is_loopback() || ip.is_link_local()
        }
    };
    if valid {
        Ok(())
    } else {
        Err("Portable предназначен для локальных адресов IPv4 (частная сеть, link-local или localhost).".into())
    }
}

pub(crate) fn verify_embedded_tables() -> Result<(), String> {
    if VENDORS.is_empty() {
        return Err("Встроенный справочник OUI пуст.".into());
    }
    if SERVICES.is_empty() || !SERVICES.contains_key(&80) {
        return Err("Встроенный справочник TCP-сервисов некорректен.".into());
    }
    Ok(())
}

fn identify(host: &mut Host, mac: [u8; 6]) {
    host.mac = mac.map(|n| format!("{n:02X}")).join(":");
    if mac[0] & 2 == 0 {
        let prefix = format!("{:02X}{:02X}{:02X}", mac[0], mac[1], mac[2]);
        host.vendor = VENDORS
            .get(prefix.as_str())
            .copied()
            .unwrap_or_default()
            .into();
    }
}

// One bounded set of workers, shared across the addresses in a group.
fn work<T: Send>(
    count: usize,
    limit: usize,
    stop: &AtomicBool,
    deadline: Instant,
    check: impl Fn(usize) -> T + Sync,
    mut receive: impl FnMut(usize, T),
) {
    let next = AtomicUsize::new(0);
    thread::scope(|scope| {
        let (tx, rx) = mpsc::channel();
        for _ in 0..limit.min(count) {
            let (tx, next, check) = (tx.clone(), &next, &check);
            scope.spawn(move || {
                while !stop.load(Ordering::Relaxed) && Instant::now() < deadline {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= count || tx.send((i, check(i))).is_err() {
                        break;
                    }
                }
            });
        }
        drop(tx);
        for (i, value) in rx {
            receive(i, value);
        }
    });
}

fn discover(plan: &Plan, stop: &AtomicBool, send: &mut impl FnMut(Event)) -> Vec<Host> {
    let (ips, single) = match plan.target {
        Target::Network(net) => (net.hosts().collect::<Vec<_>>(), net.prefix_len() == 32),
        Target::Single(ip) => (vec![ip], true),
    };
    let mut replies = vec![None; ips.len()];
    let mut done = 0;
    work(
        ips.len(),
        plan.batch.min(16),
        stop,
        Instant::now() + Duration::from_secs(120),
        |i| windows_net::ping(ips[i]),
        |i, up| {
            replies[i] = Some(up);
            done += 1;
            if done % 16 == 0 || done == ips.len() {
                send(Event::Progress(
                    format!("Проверено адресов: {done} из {}", ips.len()),
                    done as f32 / ips.len() as f32,
                ));
            }
        },
    );
    send(Event::Coverage {
        checked: done,
        planned: ips.len(),
    });
    if done < ips.len() && !stop.load(Ordering::Relaxed) {
        send(Event::Message(
            format!(
                "Лимит обнаружения 120 с. Проверено {done} из {} адресов. Уточните подсеть.",
                ips.len()
            ),
            true,
        ));
    }
    let table = windows_net::neighbors();
    let mut hosts = vec![];
    for (ip, up) in ips.into_iter().zip(replies) {
        let Some(up) = up else {
            continue;
        };
        let mac = table.get(&ip);
        if !single && !up && mac.is_none() {
            continue;
        }
        let mut h = Host::new(ip);
        if let Some(&mac) = mac {
            identify(&mut h, mac);
        }
        if !up && mac.is_none() {
            h.status = "no_response";
        }
        hosts.push(h);
    }
    hosts
}

fn connection(ip: Ipv4Addr, number: u16, versions: bool) -> io::Result<Port> {
    let addr = SocketAddr::from((ip, number));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(CONNECT_MS as u64))?;
    let mut port = Port {
        port: number,
        service: SERVICES.get(&number).copied().unwrap_or_default().into(),
        product: String::new(),
        version: String::new(),
    };
    // Only read greetings sent by the service itself. No protocol commands.
    if versions
        && stream
            .set_read_timeout(Some(Duration::from_millis(250)))
            .is_ok()
    {
        let mut bytes = [0; 512];
        if let Ok(n) = stream.read(&mut bytes)
            && let Ok(text) = std::str::from_utf8(&bytes[..n])
        {
            greeting(&mut port, text.lines().next().unwrap_or_default());
        }
    }
    Ok(port)
}

fn greeting(port: &mut Port, line: &str) {
    if line.chars().any(char::is_control) {
        return;
    }
    if let Some(ssh) = line
        .strip_prefix("SSH-")
        .and_then(|s| s.split_once('-'))
        .map(|(_, s)| s)
    {
        port.service = "ssh".into();
        let software = ssh.split_whitespace().next().unwrap_or_default();
        let (name, version) = software.split_once('_').unwrap_or((software, ""));
        port.product = name.into();
        port.version = version.into();
    } else if let Some(s) = line.strip_prefix("220 ")
        && matches!(port.port, 21 | 25 | 587)
    {
        port.product = s.chars().take(128).collect();
    }
}

pub fn execute(plan: Plan, stop: &AtomicBool, mut send: impl FnMut(Event)) {
    if let Err(e) = validate(&plan.target) {
        send(Event::Message(e, true));
        return;
    }
    let hosts = discover(&plan, stop, &mut send);
    let total = hosts.len();
    send(Event::Found(total));
    if total == 0 || stop.load(Ordering::Relaxed) {
        return;
    }
    let ports = port_list(&plan);
    // Keep a full pass within the profile deadline even when connections time out.
    let capacity =
        (plan.profile.seconds() as usize * 900 * WORKERS / (CONNECT_MS * ports.len())).max(1);
    let batch = plan.batch.min(capacity);
    let mut iter = hosts.into_iter();
    let mut finished = 0;
    let mut names = Names::new();
    while iter.len() > 0 && !stop.load(Ordering::Relaxed) {
        let mut group: Vec<_> = iter.by_ref().take(batch).collect();
        let ips: Vec<_> = group.iter().map(|h| h.ip).collect();
        let width = group.len();
        let mut checked = vec![0usize; width];
        let mut errors = vec![0usize; width];
        let mut timeouts = vec![0usize; width];
        let mut done = 0;
        let mut progress = Instant::now();
        let deadline = Instant::now() + Duration::from_secs(plan.profile.seconds());
        work(
            width * ports.len(),
            WORKERS,
            stop,
            deadline,
            |i| connection(ips[i % width], ports[i / width], plan.versions),
            |i, result| {
                let index = i % width;
                let h = &mut group[index];
                match result {
                    Ok(port) => {
                        h.ports.push(port);
                        h.status = "ok";
                    }
                    Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => h.status = "ok",
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                        ) =>
                    {
                        timeouts[index] += 1
                    }
                    Err(error) => {
                        if errors[index] == 0 {
                            h.detail = format!("TCP {} — {error}", ports[i / width]);
                        }
                        errors[index] += 1;
                    }
                }
                checked[index] += 1;
                done += 1;
                if progress.elapsed() >= Duration::from_millis(250) {
                    names.drain(&mut send);
                    let completed = finished * ports.len() + done;
                    let all = total * ports.len();
                    send(Event::Progress(
                        format!("TCP-проверки: {completed} из {all}"),
                        completed as f32 / all as f32,
                    ));
                    progress = Instant::now();
                }
            },
        );
        for (i, h) in group.iter_mut().enumerate() {
            if checked[i] < ports.len() {
                h.status = if checked[i] > 0 { "partial" } else { "timeout" };
                let reason = if stop.load(Ordering::Relaxed) {
                    "Остановлено"
                } else {
                    "Истёк лимит времени"
                };
                h.detail = format!(
                    "{reason}. Проверено {} из {} портов.",
                    checked[i],
                    ports.len()
                );
            } else if errors[i] > 0 {
                h.status = if errors[i] == checked[i] {
                    "error"
                } else {
                    "partial"
                };
                h.detail = format!("Ошибок подключения: {}. {}", errors[i], h.detail);
            } else if h.status == "no_response" {
                h.detail = "Нет ответа на ICMP или TCP.".into();
            }
            if timeouts[i] > 0 {
                if h.status == "ok" {
                    h.status = if timeouts[i] == ports.len() {
                        "timeout"
                    } else {
                        "partial"
                    };
                }
                if !h.detail.is_empty() {
                    h.detail.push(' ');
                }
                h.detail.push_str(&format!(
                    "Без ответа за {CONNECT_MS} мс: {} TCP-портов.",
                    timeouts[i]
                ));
            }
            h.ports.sort_by_key(|p| p.port);
            h.classify();
        }
        send(Event::Batch(group));
        if !stop.load(Ordering::Relaxed) {
            names.enqueue(finished, &ips);
        }
        finished += width;
    }
    names.finish(stop, &mut send);
}

#[cfg(test)]
#[test]
fn embedded_registries() {
    let mut host = Host::new(Ipv4Addr::LOCALHOST);
    identify(&mut host, [0, 0, 12, 10, 11, 12]);
    assert_eq!(host.mac, "00:00:0C:0A:0B:0C");
    assert!(host.vendor.contains("Cisco"));
    assert_eq!(SERVICES.get(&443), Some(&"https"));
    assert!(VENDORS.len() > 30000);
}
