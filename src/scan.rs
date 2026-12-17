use crate::{
    model::{Host, Run},
    xml,
};
use ipnet::Ipv4Net;
use std::{
    env,
    io::{self, Read},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

pub fn ports(input: &str) -> Result<String, String> {
    fn number(s: &str) -> Result<u16, String> {
        let s = s.trim();
        if s.len() <= 5
            && s.bytes().all(|c| c.is_ascii_digit())
            && let Ok(n @ 1..) = s.parse::<u16>()
        {
            return Ok(n);
        }
        Err("Введите TCP-порты от 1 до 65535 через запятую, например 22,80,8000-8010.".into())
    }
    input
        .split(',')
        .map(|part| {
            let (a, b) = part.split_once('-').unwrap_or((part, part));
            let (a, b) = (number(a)?, number(b)?);
            if a > b {
                return Err("Укажите диапазон портов по возрастанию.".into());
            }
            Ok(if a == b {
                a.to_string()
            } else {
                format!("{a}-{b}")
            })
        })
        .collect::<Result<Vec<_>, String>>()
        .map(|p| p.join(","))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Fast,
    Balanced,
    Full,
}

impl Profile {
    pub fn seconds(self) -> u64 {
        match self {
            Self::Fast => 90,
            Self::Balanced => 180,
            Self::Full => 900,
        }
    }
}

pub enum Target {
    Network(Ipv4Net),
    Single(Ipv4Addr),
}

pub struct Plan {
    pub target: Target,
    pub batch: usize,
    pub profile: Profile,
    pub custom: Option<String>,
    #[cfg(windows)]
    pub versions: bool,
    pub args: Vec<String>,
    pub timeout: u64,
}

impl Plan {
    pub fn tcp_scope(&self) -> String {
        self.custom.clone().unwrap_or_else(|| {
            match self.profile {
                Profile::Fast => "FAST",
                Profile::Balanced => "BALANCED",
                Profile::Full => "FULL",
            }
            .into()
        })
    }

    pub fn network(
        input: &str,
        profile: Profile,
        custom: &str,
        versions: bool,
        os: bool,
        batch: usize,
    ) -> Result<Self, String> {
        let net =
            network(input.trim()).ok_or("Укажите подсеть IPv4 в CIDR, например 192.168.1.0/24.")?;
        if !(1..=256).contains(&batch) {
            return Err("Размер группы должен быть от 1 до 256.".into());
        }
        Self::new(
            Target::Network(net.trunc()),
            profile,
            custom,
            versions,
            os,
            batch,
        )
    }

    pub fn deep(input: &str, os: bool) -> Result<Self, String> {
        let ip = input
            .trim()
            .parse()
            .map_err(|_| "Укажите один IPv4-адрес, например 192.168.1.10.")?;
        Self::new(Target::Single(ip), Profile::Full, "", true, os, 1)
    }

    fn new(
        target: Target,
        profile: Profile,
        custom: &str,
        versions: bool,
        os: bool,
        batch: usize,
    ) -> Result<Self, String> {
        let mut args = vec!["--host-timeout".into(), format!("{}s", profile.seconds())];
        let custom = (!custom.trim().is_empty())
            .then(|| ports(custom))
            .transpose()?;
        if let Some(list) = &custom {
            args.extend(["-p".into(), list.clone()]);
        } else {
            match profile {
                Profile::Fast => args.push("-F".into()),
                Profile::Balanced => args.extend(["--top-ports".into(), "1000".into()]),
                Profile::Full => args.push("-p-".into()),
            }
        }
        if versions {
            args.push("-sV".into());
        }
        if os {
            args.push("-O".into());
        }
        Ok(Self {
            target,
            batch,
            profile,
            custom,
            #[cfg(windows)]
            versions,
            args,
            timeout: profile.seconds() * 2 + 30,
        })
    }
}

fn network(value: &str) -> Option<Ipv4Net> {
    if let Ok(net) = value.parse() {
        return Some(net);
    }
    // Python's IPv4Network also accepted dotted netmasks and inverse masks.
    let (addr, mask) = value.split_once('/')?;
    let addr = addr.parse().ok()?;
    let mask: Ipv4Addr = mask.parse().ok()?;
    Ipv4Net::with_netmask(addr, mask)
        .or_else(|_| Ipv4Net::with_netmask(addr, !mask))
        .ok()
}

pub fn can_detect_os() -> bool {
    if env::var_os("NMAP_UNPRIVILEGED").is_some() {
        return false;
    }
    if env::var_os("NMAP_PRIVILEGED").is_some() {
        return true;
    }
    // SAFETY: Both system calls take no pointers and only query the current user.
    #[cfg(windows)]
    unsafe {
        windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0
    }
    #[cfg(unix)]
    unsafe {
        libc::geteuid() == 0
    }
}

pub fn find_nmap() -> Option<PathBuf> {
    let exe = if cfg!(windows) { "nmap.exe" } else { "nmap" };
    let mut paths = Vec::new();
    #[cfg(windows)]
    for key in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Some(base) = env::var_os(key) {
            paths.push(PathBuf::from(base).join("Nmap"));
        }
    }
    if let Some(path) = env::var_os("PATH") {
        paths.extend(env::split_paths(&path).filter(|p| p.is_absolute()));
    }
    paths
        .into_iter()
        .map(|dir| dir.join(exe))
        .find(|p| p.is_file())
}

fn read_pipe(mut stream: impl Read) -> io::Result<Vec<u8>> {
    let mut buf = vec![];
    stream.read_to_end(&mut buf)?;
    Ok(buf)
}

struct Captured {
    output: Output,
    timed_out: bool,
    cancelled: bool,
}

fn capture(path: &Path, args: &[String], timeout: u64, stop: &AtomicBool) -> io::Result<Captured> {
    let mut cmd = Command::new(path);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
    }
    let mut child = cmd
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    // Drain both pipes while waiting so large XML reports cannot block Nmap.
    let out = thread::spawn(move || read_pipe(stdout));
    let err = thread::spawn(move || read_pipe(stderr));
    let started = Instant::now();
    let (status, timed_out, cancelled) = loop {
        match child.try_wait() {
            Ok(Some(status)) => break (status, false, false),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
            Ok(None) => {}
        }
        let cancel = stop.load(Ordering::Relaxed);
        if cancel || started.elapsed() >= Duration::from_secs(timeout) {
            let _ = child.kill();
            break (child.wait()?, !cancel, cancel);
        }
        thread::sleep(Duration::from_millis(60));
    };
    let output = Output {
        status,
        stdout: out.join().unwrap()?,
        stderr: err.join().unwrap()?,
    };
    Ok(Captured {
        output,
        timed_out,
        cancelled,
    })
}

pub fn version(path: &Path, stop: &AtomicBool) -> Result<String, String> {
    let result = capture(path, &["--version".into()], 5, stop)
        .map_err(|e| format!("Не удалось запустить Nmap: {e}"))?;
    let output = result.output;
    if result.timed_out {
        return Err("Nmap не ответил за 5 секунд.".into());
    }
    if !output.status.success() || !output.stdout.starts_with(b"Nmap version ") {
        return Err(format!(
            "Ошибка проверки Nmap ({}). {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .nth(2)
        .unwrap_or_default()
        .into())
}

pub fn run_nmap(
    path: &Path,
    args: &[String],
    targets: &[String],
    timeout: u64,
    stop: &AtomicBool,
) -> Run {
    let mut command = vec!["-oX".into(), "-".into()];
    command.extend_from_slice(args);
    command.extend_from_slice(targets);
    let result = match capture(path, &command, timeout, stop) {
        Ok(r) => r,
        Err(e) => {
            return Run {
                error: format!("Не удалось запустить Nmap: {e}"),
                ..Run::default()
            };
        }
    };
    let mut run = xml::parse(&result.output.stdout);
    run.warnings = String::from_utf8_lossy(&result.output.stderr)
        .trim()
        .to_owned();
    if result.cancelled {
        run.error = "Остановлено пользователем.".into();
    } else if result.timed_out {
        run.timed_out = true;
        run.error = format!("Nmap превысил лимит времени запуска ({timeout} с).");
    } else if !result.output.status.success() {
        if !run.warnings.is_empty() {
            run.error = std::mem::take(&mut run.warnings);
        } else if run.error.is_empty() {
            run.error = format!("Nmap завершился с ошибкой ({}).", result.output.status);
        }
    }
    run
}

pub enum Event {
    Coverage {
        checked: usize,
        planned: usize,
    },
    #[cfg(windows)]
    Name(usize, String),
    #[cfg(windows)]
    Progress(String, f32),
    Found(usize),
    Batch(Vec<Host>),
    Message(String, bool),
}

pub fn execute(
    mut plan: Plan,
    stop: &AtomicBool,
    mut run: impl FnMut(&[String], &[String], u64) -> Run,
    mut send: impl FnMut(Event),
) {
    let targets = match plan.target {
        Target::Single(ip) => vec![Host::new(ip)],
        Target::Network(net) => {
            let discovery = run(&["-sn".into()], &[net.to_string()], 120);
            messages("Обнаружение", &discovery, &mut send);
            if let Some(checked) = discovery.addresses_scanned {
                let planned = 1usize
                    .checked_shl(32 - u32::from(net.prefix_len()))
                    .unwrap_or(usize::MAX);
                send(Event::Coverage { checked, planned });
            }
            plan.args.push("-Pn".into());
            discovery
                .hosts
                .into_values()
                .filter(|h| h.status == "ok" && net.contains(&h.ip))
                .collect()
        }
    };
    send(Event::Found(targets.len()));
    let mut iter = targets.into_iter();
    let mut group = 0;
    while iter.len() > 0 && !stop.load(Ordering::Relaxed) {
        group += 1;
        let batch: Vec<_> = iter.by_ref().take(plan.batch).collect();
        let addresses: Vec<_> = batch.iter().map(|h| h.ip.to_string()).collect();
        let result = run(&plan.args, &addresses, plan.timeout);
        messages(&format!("Группа {group}"), &result, &mut send);
        send(Event::Batch(result.collect(batch)));
    }
}

fn messages(stage: &str, run: &Run, send: &mut impl FnMut(Event)) {
    for (msg, error) in [(&run.error, true), (&run.warnings, false)] {
        if !msg.is_empty() {
            send(Event::Message(format!("{stage} — {msg}"), error));
        }
    }
}
