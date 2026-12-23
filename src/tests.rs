use super::*;
use model::{Port, Run};
use std::fs;

const HOST: &str = r#"<host>
<status state="up"/>
<address addr="192.0.2.10" addrtype="ipv4"/>
<address addr="00:11:22:33:44:55" addrtype="mac" vendor="HP Inc."/>
<hostnames><hostname name="lab &amp; office"/></hostnames>
<ports>
<port protocol="tcp" portid="3389"><state state="open"/></port>
<port protocol="tcp" portid="445"><state state="open"/>
<service name="microsoft-ds" product="SMB" version="3"/></port>
<port protocol="tcp" portid="22"><state state="filtered"/></port>
<port protocol="udp" portid="53"><state state="open"/></port>
</ports></host>"#;

fn parse(hosts: &str) -> Run {
    xml::parse(format!(r#"<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun>{hosts}<runstats><finished exit="success"/></runstats></nmaprun>"#).as_bytes())
}

fn host(n: u8) -> Host {
    Host::new([192, 0, 2, n].into())
}

#[test]
fn ports_validate_and_normalize() {
    assert_eq!(
        scan::ports("022, 443, 8000 - 8005,65535-65535").unwrap(),
        "22,443,8000-8005,65535"
    );
    for value in [
        "0", "65536", "81-80", "80,", "http", "80 81", "1-2-3", "+80", "-1", "000001", "--help", "",
    ] {
        assert!(scan::ports(value).is_err(), "{value}");
    }
}

#[test]
fn target_and_profile_limits() {
    for mask in ["255.255.255.0", "0.0.0.255"] {
        let plan = Plan::network(
            &format!("192.0.2.10/{mask}"),
            Profile::Fast,
            "",
            false,
            false,
            1,
        )
        .unwrap();
        assert!(matches!(plan.target, Target::Network(n) if n.to_string()=="192.0.2.0/24"));
    }
    for ip in ["2001:db8::/64", "foo", "127.0.0.1", "1.2.3.4/33"] {
        assert!(Plan::network(ip, Profile::Fast, "", false, false, 32).is_err());
    }
    for n in [0, 257] {
        assert!(Plan::network("192.0.2.0/24", Profile::Fast, "", false, false, n).is_err());
    }
    let net = |p, ports: &str, v, o| Plan::network("192.0.2.10/24", p, ports, v, o, 32).unwrap();
    let fast = net(Profile::Fast, "", false, false);
    assert_eq!(fast.args, ["--host-timeout", "90s", "-F"]);
    assert_eq!(fast.timeout, 210);
    assert!(matches!(fast.target,Target::Network(n) if n.to_string()=="192.0.2.0/24"));
    assert_eq!(
        net(Profile::Fast, "443", true, true).args[2..],
        ["-p", "443", "-sV", "-O"]
    );
    let balanced = net(Profile::Balanced, "", true, false);
    assert_eq!(
        balanced.args,
        ["--host-timeout", "180s", "--top-ports", "1000", "-sV"]
    );
    assert_eq!(balanced.timeout, 390);
    assert!(Plan::deep("192.0.2.1/24", false).is_err());
    let deep = Plan::deep("192.0.2.1", true).unwrap();
    assert_eq!(deep.args, net(Profile::Full, "", true, true).args);
    assert_eq!(deep.timeout, 1830);
}

#[test]
fn parse_classify_and_handle_conflicting_evidence() {
    let run = parse(HOST);
    assert!(run.error.is_empty(), "{}", run.error);
    let mut h = run.collect(vec![host(10)]).remove(0);
    assert_eq!(h.device_type, "Windows host");
    assert_eq!(h.hostname, "lab & office");
    assert_eq!(h.vendor, "HP Inc.");
    assert_eq!(
        h.ports.iter().map(|p| p.port).collect::<Vec<_>>(),
        [445, 3389]
    );
    assert_eq!(h.ports[0].version, "3");
    for port in [9100, 631] {
        h.ports.push(Port {
            port,
            product: String::new(),
            service: String::new(),
            version: String::new(),
        });
    }
    h.classify();
    assert_eq!(h.device_type, "Unknown");
    assert_eq!(h.evidence.len(), 2);
}

#[test]
fn truncated_xml_keeps_complete_hosts() {
    let mut run = xml::parse(format!("<nmaprun>{HOST}<host>").as_bytes());
    assert!(!run.error.is_empty());
    run.timed_out = true;
    let mut missing = host(11);
    missing.vendor = "Vendor".into();
    let results = run.collect(vec![host(10), missing]);
    assert_eq!(results[0].status, "partial");
    assert_eq!(results[0].ports[0].service, "microsoft-ds");
    assert_eq!(results[1].status, "timeout");
    assert_eq!(results[1].vendor, "Vendor");
}

#[test]
fn missing_metadata_and_changed_mac() {
    let original = || parse(HOST).hosts.into_values().next().unwrap();
    let mut bare = Run::default();
    bare.hosts.insert(host(10).ip, host(10));
    let first = bare.collect(vec![original()]).remove(0);
    assert_eq!(first.hostname, "lab & office");
    assert_eq!(first.vendor, "HP Inc.");
    let mut changed = Run::default();
    let mut next = host(10);
    next.mac = "00:11:22:33:44:77".into();
    changed.hosts.insert(next.ip, next);
    assert!(changed.collect(vec![original()])[0].vendor.is_empty());
    assert_eq!(parse("").collect(vec![host(10)])[0].status, "no_response");
}

#[test]
fn batches_filter_sort_and_keep_other_results() {
    let second = HOST.replace("192.0.2.10", "192.0.2.11");
    let group = format!("{HOST}{second}");
    let third = HOST.replace("192.0.2.10", "192.0.2.12");
    let other = HOST.replace("192.0.2.10", "198.51.100.8");
    let mut calls = Vec::new();
    let mut results = Results::default();
    let plan = Plan::network("192.0.2.0/24", Profile::Fast, "", false, false, 2).unwrap();
    scan::execute(
        plan,
        &AtomicBool::new(false),
        |args, targets, timeout| {
            calls.push(targets.to_vec());
            match calls.len() {
                1 => {
                    assert_eq!(args, ["-sn"]);
                    assert_eq!(timeout, 120);
                    parse(&format!("{third}{other}{group}"))
                }
                2 => {
                    assert_eq!(args.last().unwrap(), "-Pn");
                    parse(&group)
                }
                _ => Run {
                    error: "failure".into(),
                    ..Default::default()
                },
            }
        },
        |ev| results.receive(ev),
    );
    assert_eq!(
        calls,
        [
            vec!["192.0.2.0/24"],
            vec!["192.0.2.10", "192.0.2.11"],
            vec!["192.0.2.12"]
        ]
    );
    assert_eq!(results.total, Some(3));
    assert_eq!(
        results.hosts.iter().map(|h| h.status).collect::<Vec<_>>(),
        ["ok", "ok", "error"]
    );
    assert_eq!(results.messages.len(), 1);
}

#[test]
fn cancellation_prevents_next_batch() {
    let stop = AtomicBool::new(false);
    let mut count = 0;
    let plan = Plan::network("192.0.2.0/24", Profile::Fast, "", false, false, 1).unwrap();
    scan::execute(
        plan,
        &stop,
        |_, _, _| {
            count += 1;
            if count == 2 {
                stop.store(true, Ordering::Relaxed);
            }
            parse(&format!(
                "{HOST}{}",
                HOST.replace("192.0.2.10", "192.0.2.11")
            ))
        },
        |_| {},
    );
    assert_eq!(count, 2);
}

#[test]
fn native_timeout_and_failed_discovery() {
    let timeout = parse(&HOST.replace("<host>", r#"<host timedout="true">"#));
    assert_eq!(timeout.hosts[&host(10).ip].status, "timeout");
    let plan = Plan::network("192.0.2.0/24", Profile::Fast, "", false, false, 32).unwrap();
    let mut results = Results::default();
    scan::execute(
        plan,
        &AtomicBool::new(false),
        |args, _, _| {
            assert_eq!(args, ["-sn"]);
            xml::parse(br#"<nmaprun><runstats><finished exit="error" errormsg="permission denied"/></runstats></nmaprun>"#)
        },
        |ev| results.receive(ev),
    );
    assert_eq!(results.total, Some(0));
    assert!(results.messages[0].0.contains("permission denied"));
    assert!(results.messages[0].1);
}

#[test]
fn deep_has_no_discovery_stage() {
    let plan = Plan::deep("192.0.2.10", false).unwrap();
    let mut results = Results::default();
    scan::execute(
        plan,
        &AtomicBool::new(false),
        |args, targets, timeout| {
            assert_eq!(args, ["--host-timeout", "900s", "-p-", "-sV"]);
            assert_eq!(targets, ["192.0.2.10"]);
            assert_eq!(timeout, 1830);
            parse(HOST)
        },
        |ev| results.receive(ev),
    );
    assert_eq!(results.hosts.len(), 1);
    assert_eq!(results.ports, [(0, 0), (0, 1)]);
}

#[test]
fn exports_keep_empty_hosts_and_escape_untrusted_text() {
    let mut hosts = parse(HOST).collect(vec![host(10), host(11)]);
    hosts[0].hostname = "<lab & office>".into();
    hosts[0].vendor = "  =1+1".into();
    hosts[1].status = "timeout";
    let results = Results {
        hosts,
        target: "192.0.2.0/24".into(),
        mode: "Расширенный",
        total: Some(2),
        finished: true,
        ..Default::default()
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("отчёт");
    report::save(&path, Format::Html, &results).unwrap();
    let html = fs::read_to_string(&path).unwrap();
    assert!(html.contains("&lt;lab &amp; office&gt;"));
    assert!(html.contains("<td>3</td>"));
    report::save(&path, Format::Json, &results).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(json["hosts"][0]["ip"], "192.0.2.10");
    assert_eq!(json["hosts"][0]["ports"][0]["port"], 445);
    assert_eq!(json["hosts"][1]["status"], "timeout");
    assert_eq!(json["scan"]["incomplete_hosts"], 1);
    report::save(&path, Format::Csv, &results).unwrap();
    assert!(fs::read(&path).unwrap().starts_with(b"\xef\xbb\xbf"));
    let mut csv = csv::Reader::from_path(&path).unwrap();
    assert_eq!(csv.headers().unwrap().len(), 23);
    let records = csv.records().collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(records.len(), 3);
    assert_eq!(&records[0][3], "'  =1+1");
    assert_eq!(&records[0][9], "445");
    assert_eq!(&records[0][10], "microsoft-ds");
    assert_eq!(&records[2][9], "");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn automatic_mode_needs_both_components() {
    for nmap in [false, true] {
        for npcap in [false, true] {
            let state = engine::Components {
                nmap: if nmap {
                    Ok((PathBuf::from("nmap.exe"), "7".to_owned()))
                } else {
                    Err("missing".into())
                },
                npcap: if npcap { Ok(()) } else { Err("stopped".into()) },
            };
            assert_eq!(state.enhanced().is_some(), nmap && npcap);
        }
    }
}

#[cfg(windows)]
#[test]
fn portable_profiles_and_scope() {
    for (profile, len) in [
        (Profile::Fast, 100),
        (Profile::Balanced, 1000),
        (Profile::Full, 65535),
    ] {
        let plan = Plan::network("192.168.10.0/24", profile, "", false, false, 32).unwrap();
        portable::validate(&plan.target).unwrap();
        let ports = portable::port_list(&plan);
        assert_eq!(ports.len(), len);
        assert!(ports.contains(&443));
        assert!(ports.windows(2).all(|p| p[0] < p[1]));
    }
    let plan = Plan::network("10.0.0.0/24", Profile::Fast, "1-3,002,80", false, false, 2).unwrap();
    assert_eq!(portable::port_list(&plan), [1, 2, 3, 80]);
    assert!(portable::validate(&Plan::deep("192.0.2.1", false).unwrap().target).is_err());
    let large = Plan::network("10.0.0.0/8", Profile::Fast, "", false, false, 2).unwrap();
    assert!(portable::validate(&large.target).is_err());
}

#[cfg(windows)]
#[test]
fn portable_loopback_without_external_programs() {
    use std::{
        io::Write,
        net::{Ipv4Addr, TcpListener},
    };
    assert!(windows_net::ping(Ipv4Addr::LOCALHOST));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let server = thread::spawn(move || {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(3) {
            if let Ok((mut client, _)) = listener.accept() {
                client.write_all(b"SSH-2.0-Example_1.2\r\n").unwrap();
                return;
            }
            thread::sleep(Duration::from_millis(5));
        }
        panic!("no connection to the test listener");
    });
    let plan = Plan::network(
        "127.0.0.1/32",
        Profile::Fast,
        &port.to_string(),
        true,
        false,
        1,
    )
    .unwrap();
    let mut results = Results::default();
    portable::execute(plan, &AtomicBool::new(false), |ev| {
        if matches!(ev, Event::Name(..)) {
            assert_eq!(results.hosts.len(), 1);
        }
        results.receive(ev);
    });
    server.join().unwrap();
    let h = &results.hosts[0];
    assert_eq!(h.status, "ok");
    assert_eq!(h.hostname, "localhost");
    assert_eq!(h.ports[0].port, port);
    assert_eq!(h.ports[0].product, "Example");
    assert_eq!(h.ports[0].version, "1.2");
    let dir = tempfile::tempdir().unwrap();
    results.finished = true;
    results.target = "127.0.0.1/32".into();
    results.mode = "Portable";
    assert_eq!(results.coverage, Some((1, 1)));
    report::save(&dir.path().join("отчёт.json"), Format::Json, &results).unwrap();
}

#[cfg(windows)]
#[test]
fn portable_cancel_before_start() {
    let plan = Plan::deep("127.0.0.1", false).unwrap();
    let mut results = Results::default();
    portable::execute(plan, &AtomicBool::new(true), |ev| results.receive(ev));
    assert!(results.hosts.is_empty());
}

#[cfg(windows)]
#[test]
#[ignore = "manual smoke test on this computer's loopback interface"]
fn portable_local_smoke() {
    let plan = Plan::network("127.0.0.1/32", Profile::Fast, "", false, false, 32).unwrap();
    let mut results = Results::default();
    portable::execute(plan, &AtomicBool::new(false), |ev| results.receive(ev));
    assert_eq!(results.hosts.len(), 1);
    let host = &results.hosts[0];
    println!("Status {}. {}", host.status, host.detail);
    assert_eq!(host.hostname, "localhost");
}

#[cfg(windows)]
#[test]
fn unavailable_components_start_portable_job_automatically() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut app = Scanner {
        settings: Settings {
            network: "127.0.0.1/32".into(),
            custom: listener.local_addr().unwrap().port().to_string(),
            versions: false,
            ..Settings::new()
        },
        deep: false,
        results: Default::default(),
        comparisons: Default::default(),
        format: Format::Json,
        job: None,
        components: None,
        show_components: false,
        portable_only: false,
        pending: true,
        input_error: String::new(),
        check: Some(thread::spawn(|| engine::Components {
            nmap: Err("missing".into()),
            npcap: Err("missing".into()),
        })),
    };
    let ctx = egui::Context::default();
    let now = Instant::now();
    while app.pending || app.job.is_some() {
        app.poll(&ctx);
        assert!(now.elapsed() < Duration::from_secs(5));
        thread::sleep(Duration::from_millis(5));
    }
    assert!(app.input_error.is_empty());
    assert_eq!(app.results[0].mode, "Portable");
    assert_eq!(app.results[0].hosts[0].status, "ok");
    assert_eq!(app.results[0].ports.len(), 1);
}

fn ready_results() -> Results {
    Results {
        target: "192.168.0.0/16".into(),
        mode: "Portable",
        finished: true,
        total: Some(1),
        hosts: vec![host(10)],
        ..Default::default()
    }
}

#[test]
fn export_is_locked_until_worker_finishes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("existing");
    fs::write(&path, "keep").unwrap();
    let mut r = ready_results();
    r.finished = false;
    assert!(!r.can_save());
    for format in [Format::Csv, Format::Json, Format::Html] {
        assert!(report::save(&path, format, &r).is_err());
    }
    assert_eq!(fs::read_to_string(path).unwrap(), "keep");
    r.finished = true;
    assert!(r.can_save());
    assert!(!r.incomplete());
}

#[test]
fn discovery_cutoff_marks_all_formats_even_when_hosts_are_ok() {
    let mut r = ready_results();
    r.receive(Event::Coverage {
        checked: 4800,
        planned: 65534,
    });
    assert!(r.incomplete());
    r.receive(Event::Message("Лимит <120> & проверка".into(), true));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("report");
    report::save(&path, Format::Json, &r).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(json["scan"]["incomplete"], true);
    assert_eq!(json["scan"]["addresses_checked"], 4800);
    assert_eq!(json["scan"]["addresses_planned"], 65534);
    assert_eq!(json["scan"]["target"], "192.168.0.0/16");
    assert_eq!(json["scan"]["incomplete_hosts"], 0);
    assert!(
        json["scan"]["messages"][0]
            .as_str()
            .unwrap()
            .contains("Лимит")
    );
    report::save(&path, Format::Html, &r).unwrap();
    let html = fs::read_to_string(&path).unwrap();
    assert!(html.contains("неполный отчёт"));
    assert!(html.contains("4800 из 65534"));
    assert!(html.contains("Лимит &lt;120&gt; &amp; проверка"));
    report::save(&path, Format::Csv, &r).unwrap();
    let mut csv = csv::Reader::from_path(&path).unwrap();
    let row = csv
        .deserialize::<std::collections::HashMap<String, String>>()
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(row["Incomplete"], "true");
    assert_eq!(row["Addresses checked"], "4800");
    assert_eq!(row["Addresses planned"], "65534");
    assert_eq!(row["Mode"], "Portable");
    assert!(row["Messages"].contains("Лимит"));
}

#[test]
fn cancelled_before_first_batch_still_exports_summary() {
    let mut r = ready_results();
    r.cancelled = true;
    r.hosts.clear();
    assert!(r.can_save());
    assert_eq!(r.missing_hosts(), 1);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("report");
    report::save(&path, Format::Csv, &r).unwrap();
    let rows = csv::Reader::from_path(&path)
        .unwrap()
        .records()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(&rows[0][0], "");
    assert!(rows[0][15].contains("Остановлено"));
    report::save(&path, Format::Json, &r).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(json["scan"]["cancelled"], true);
    assert_eq!(json["scan"]["incomplete"], true);
    assert_eq!(json["hosts"], serde_json::json!([]));
}

#[test]
fn empty_ports_do_not_imply_a_successful_scan() {
    let mut r = ready_results();
    assert_eq!(r.empty_message(false).0, "Открытые TCP-порты не найдены");
    for status in ["timeout", "error", "partial", "no_response"] {
        r.hosts[0].status = status;
        assert_eq!(r.incomplete_hosts(), 1);
        assert!(r.empty_message(false).0.contains("неполные"));
    }
    r.hosts[0].status = "ok";
    r.total = Some(3);
    assert_eq!(r.missing_hosts(), 2);
    assert!(r.empty_message(false).0.contains("неполные"));
    r.cancelled = true;
    assert!(r.empty_message(false).0.contains("остановлено"));
    assert!(r.empty_message(true).0.contains("Ожидание"));
}

#[test]
fn nmap_coverage_comes_from_run_statistics() {
    let mut r = Results {
        target: "192.0.2.0/24".into(),
        mode: "Расширенный",
        finished: true,
        ..Default::default()
    };
    let plan = Plan::network("192.0.2.0/24", Profile::Fast, "", false, false, 32).unwrap();
    scan::execute(
        plan,
        &AtomicBool::new(false),
        |_, _, _| {
            xml::parse(br#"<nmaprun><runstats><finished exit="success"/><hosts up="0" down="50" total="50"/></runstats></nmaprun>"#)
        },
        |ev| r.receive(ev),
    );
    assert_eq!(r.coverage, Some((50, 256)));
    assert!(r.incomplete());
    assert!(r.empty_message(false).0.contains("завершить"));
}

#[test]
fn app_version_and_title_use_cargo_pkg_version() {
    assert_eq!(APP_VERSION, env!("CARGO_PKG_VERSION"));
    assert!(is_valid_semver(APP_VERSION));
    assert!(is_valid_semver("0.1.2"));
    assert!(is_valid_semver("10.20.30"));
    for bad in [
        "",
        "1.0",
        "1.0.0.0",
        "01.0.0",
        "+1.0.0",
        "1.0.0-rc1",
        "v1.0.0",
    ] {
        assert!(!is_valid_semver(bad), "{bad}");
    }
    assert_eq!(app_title(), format!("LAN Scanner v{APP_VERSION}"));
}

#[test]
fn smoke_test_arg_detection() {
    assert!(is_smoke_test_args(["LAN-Scanner.exe", "--smoke-test"]));
    assert!(!is_smoke_test_args(["LAN-Scanner.exe"]));
    assert!(!is_smoke_test_args(["LAN-Scanner.exe", "--version"]));
    assert!(!is_smoke_test_args(["LAN-Scanner.exe", "--SMOKE-TEST"]));
    assert!(!is_smoke_test_args(["LAN-Scanner.exe", "--smoke-test=1"]));
    assert!(!is_smoke_test_args([
        "LAN-Scanner.exe",
        "--smoke-test",
        "--extra"
    ]));
}

#[test]
fn radar_icon_renders_expected_colors_and_sizes() {
    for size in [16u32, 32, 64, 256] {
        let rgba = icon::render_radar_rgba(size);
        assert_eq!(rgba.len(), (size * size * 4) as usize);
        // Top-left corner is outside the radar circle -> transparent.
        assert_eq!(&rgba[0..4], &[0, 0, 0, 0]);
        // Center pixel is the mint radar hub.
        let mid = size / 2;
        let center_offset = ((mid * size + mid) * 4) as usize;
        assert_eq!(&rgba[center_offset..center_offset + 4], &icon::ICON_MINT);
    }
}

#[test]
fn smoke_test_initializes_without_network_or_nmap() {
    run_smoke_test().expect("headless smoke test should succeed without network or Nmap");
}

#[test]
fn host_limit_formats_in_human_readable_russian() {
    assert_eq!(ui::format_host_limit(45), "До 45 с на хост");
    assert_eq!(ui::format_host_limit(90), "До 1,5 мин на хост");
    assert_eq!(ui::format_host_limit(180), "До 3 мин на хост");
    assert_eq!(ui::format_host_limit(900), "До 15 мин на хост");
    assert_eq!(ui::format_host_limit(125), "До 2 мин 5 с на хост");
}

#[cfg(windows)]
#[test]
fn adapter_subnet_normalization_filters_non_scannable_addresses() {
    assert_eq!(
        windows_net::normalize_adapter_subnet([192, 168, 10, 42].into(), 24),
        Some("192.168.10.0/24".into())
    );
    assert_eq!(
        windows_net::normalize_adapter_subnet([10, 8, 0, 5].into(), 16),
        Some("10.8.0.0/16".into())
    );
    // Loopback, unspecified, link-local APIPA, and invalid prefix lengths are excluded.
    assert_eq!(
        windows_net::normalize_adapter_subnet([127, 0, 0, 1].into(), 8),
        None
    );
    assert_eq!(
        windows_net::normalize_adapter_subnet([0, 0, 0, 0].into(), 24),
        None
    );
    assert_eq!(
        windows_net::normalize_adapter_subnet([169, 254, 12, 34].into(), 16),
        None
    );
    assert_eq!(
        windows_net::normalize_adapter_subnet([192, 168, 1, 1].into(), 0),
        None
    );
    assert_eq!(
        windows_net::normalize_adapter_subnet([192, 168, 1, 1].into(), 33),
        None
    );
}

#[test]
fn comparison_summary_exposes_structured_card_metadata() {
    let mut cmp = compare::Comparison::default();
    assert!(cmp.summary(0).is_none());
    assert!(cmp.summary(1).is_none());

    let mut first = ready_results();
    first.started_at = "01.01.2026 10:00:00".into();
    first.tcp_scope = "FAST".into();
    cmp.remember(&first);

    let mut second = ready_results();
    second.started_at = "01.01.2026 11:00:00".into();
    second.tcp_scope = "BALANCED".into();
    second.cancelled = true;
    cmp.remember(&second);

    let old = cmp.summary(0).expect("old snapshot summary");
    assert_eq!(old.started_at, "01.01.2026 10:00:00");
    assert_eq!(old.target, "192.168.0.0/16");
    assert_eq!(old.mode, "Portable");
    assert_eq!(old.tcp_scope, "FAST");
    assert_eq!(old.hosts, 1);
    assert!(!old.incomplete);

    let new = cmp.summary(1).expect("new snapshot summary");
    assert_eq!(new.started_at, "01.01.2026 11:00:00");
    assert_eq!(new.mode, "Portable");
    assert!(new.incomplete);
}
