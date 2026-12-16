// AegisK (aegisk-engine) CLI and JSON scan orchestrator.
use clap::{Arg, ArgAction, Command};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::process;
use std::sync::{Arc, Mutex};
use std::thread;

mod convert_hn_ip;
mod scan;

use scan::PortInfo;

#[derive(Debug, Clone)]
struct TargetScanResult {
    target: String,
    hostname: Option<String>,
    host_up: bool,
    ports: Vec<PortInfo>,
}

fn main() {
    let matches = Command::new("aegisk-engine")
        .version("1.0")
        .author("AegisK")
        .about("AegisK (aegisk-engine): Dual-engine TCP port & service discovery scanner (Nmap + native TCP connect fallback)")
        .arg(
            Arg::new("IP")
                .long("ip")
                .value_name("IP")
                .help("Sets the IP address to scan"),
        )
        .arg(
            Arg::new("HOSTNAME")
                .long("hostname")
                .value_name("HOSTNAME")
                .help("Sets the hostname to scan"),
        )
        .arg(
            Arg::new("PORT_RANGE")
                .short('p')
                .long("ports")
                .value_name("PORT_RANGE")
                .help("Sets the range of ports to scan (e.g., 20-80, 443, or 22,80,443)")
                .required(true),
        )
        .arg(
            Arg::new("JSON")
                .long("json")
                .action(ArgAction::SetTrue)
                .help("Outputs scan results as JSON"),
        )
        .get_matches();

    let ip_opt = matches.get_one::<String>("IP").map(|s| s.to_string());
    let hostname_opt = matches.get_one::<String>("HOSTNAME").map(|s| s.to_string());
    let port_range = matches
        .get_one::<String>("PORT_RANGE")
        .expect("Port range is required")
        .to_string();
    let json_mode = matches.get_flag("JSON");

    if ip_opt.is_none() && hostname_opt.is_none() {
        eprintln!("You must provide either an IP address, a hostname, or both.");
        process::exit(1);
    }

    let ports = match scan::parse_port_range(&port_range) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Invalid port range '{}': {}", port_range, e);
            process::exit(1);
        }
    };

    let mut targets: Vec<(String, Option<String>)> = Vec::new();
    if let Some(ip) = ip_opt {
        targets.push((ip, None));
    }

    if let Some(hostname) = hostname_opt {
        match convert_hn_ip::resolve_hostname(&hostname) {
            Ok(ip_addrs) => {
                for ip in ip_addrs {
                    targets.push((ip.to_string(), Some(hostname.clone())));
                }
            }
            Err(e) => {
                eprintln!("{}", e);
                process::exit(1);
            }
        }
    }

    if !json_mode {
        println!("=== AegisK (aegisk-engine) ===");
    }

    let mut all_results = Vec::with_capacity(targets.len());
    for (target, hostname) in targets {
        match scan_target(&target, hostname, &ports) {
            Ok(res) => {
                if !json_mode {
                    print_target_results(&res);
                }
                all_results.push(res);
            }
            Err(e) => {
                eprintln!("Scan error for {}: {}", target, e);
                process::exit(1);
            }
        }
    }

    if json_mode {
        println!("{}", render_json(&all_results));
    }
}

fn run_port_pool<F>(
    target: &str,
    ports: &[u16],
    probe: F,
) -> Result<(Vec<PortInfo>, Option<String>), String>
where
    F: Fn(&str, u16) -> Result<Option<PortInfo>, String> + Send + Sync + 'static,
{
    let target_arc = Arc::new(target.to_string());
    let probe_arc = Arc::new(probe);
    let results = Arc::new(Mutex::new(Vec::new()));
    let first_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

    let max_threads = 32;
    let thread_count = ports.len().clamp(1, max_threads);
    let chunk_size = ports.len().div_ceil(thread_count);

    let mut handles = Vec::new();
    for chunk in ports.chunks(chunk_size) {
        let target = Arc::clone(&target_arc);
        let probe = Arc::clone(&probe_arc);
        let results = Arc::clone(&results);
        let first_error = Arc::clone(&first_error);
        let chunk = chunk.to_vec();

        let handle = thread::spawn(move || {
            for port in chunk {
                if first_error.lock().unwrap().is_some() {
                    break;
                }
                match probe(&target, port) {
                    Ok(Some(info)) => {
                        results.lock().unwrap().push(info);
                    }
                    Ok(None) => {}
                    Err(e) => {
                        let mut err_guard = first_error.lock().unwrap();
                        if err_guard.is_none() {
                            *err_guard = Some(e);
                        }
                        break;
                    }
                }
            }
        });
        handles.push(handle);
    }

    for handle in handles {
        handle.join().map_err(|_| "Worker thread panicked".to_string())?;
    }

    let collected = results.lock().unwrap().clone();
    let err = first_error.lock().unwrap().take();
    Ok((collected, err))
}

fn scan_target(
    target: &str,
    hostname: Option<String>,
    ports: &[u16],
) -> Result<TargetScanResult, String> {
    scan_target_with_engines(
        target,
        hostname,
        ports,
        scan::check_host,
        scan::scan_port_with_nmap,
        scan::tcp_connect_probe,
    )
}

fn scan_target_with_engines<H, N, T>(
    target: &str,
    hostname: Option<String>,
    ports: &[u16],
    host_check: H,
    nmap_probe: N,
    tcp_probe: T,
) -> Result<TargetScanResult, String>
where
    H: FnOnce(&str) -> Result<bool, String>,
    N: Fn(&str, u16) -> Result<Option<PortInfo>, String> + Send + Sync + 'static,
    T: Fn(&str, u16) -> Result<Option<PortInfo>, String> + Send + Sync + 'static,
{
    let nmap_host_up = host_check(target).unwrap_or(false);
    let (nmap_results, nmap_err) = run_port_pool(target, ports, nmap_probe)?;

    let mut merged: BTreeMap<u16, PortInfo> = BTreeMap::new();
    for info in nmap_results {
        merged.insert(info.port, info);
    }

    let has_open_from_nmap = merged.values().any(|p| p.state == "open");
    if nmap_err.is_some() || !has_open_from_nmap {
        let (fallback_results, fallback_err) = run_port_pool(target, ports, tcp_probe)?;
        if let Some(err) = fallback_err {
            if merged.is_empty() {
                return Err(err);
            }
        }
        for info in fallback_results {
            merged.insert(info.port, info);
        }
    }

    let collected: Vec<PortInfo> = merged.into_values().collect();
    let host_up = nmap_host_up || !collected.is_empty();

    Ok(TargetScanResult {
        target: target.to_string(),
        hostname,
        host_up,
        ports: collected,
    })
}

fn print_target_results(res: &TargetScanResult) {
    if res.host_up {
        println!("Host {} is up", res.target);
        println!("======================================");
        print_results(&res.ports);
    } else {
        println!("Host {} is down or unreachable.", res.target);
    }
}

fn print_results(results: &[PortInfo]) {
    println!("\n+--------+---------------+------------------------------------+");
    println!("|  PORT  |  STATE        | SERVICE                            |");
    println!("+--------+---------------+------------------------------------+");
    for info in results {
        println!(
            "| {:<6} | {:<13} | {:<34} |",
            format!("{}/{}", info.port, info.protocol),
            info.state,
            info.display_service()
        );
    }
    println!("+--------+---------------+------------------------------------+");
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn render_json(results: &[TargetScanResult]) -> String {
    let mut out = String::from("{\"targets\":[");
    for (i, target_res) in results.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let hostname_json = match &target_res.hostname {
            Some(h) => json_escape(h),
            None => "null".to_string(),
        };
        let _ = write!(
            out,
            "{{\"target\":{},\"hostname\":{},\"host_up\":{},\"ports\":[",
            json_escape(&target_res.target),
            hostname_json,
            target_res.host_up
        );
        for (j, port_info) in target_res.ports.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"port\":{},\"protocol\":{},\"state\":{},\"service\":{},\"version\":{}}}",
                port_info.port,
                json_escape(&port_info.protocol),
                json_escape(&port_info.state),
                json_escape(&port_info.service),
                json_escape(&port_info.version)
            );
        }
        out.push_str("]}");
    }
    out.push_str("]}");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_json_structure() {
        let sample = vec![TargetScanResult {
            target: "127.0.0.1".to_string(),
            hostname: Some("localhost".to_string()),
            host_up: true,
            ports: vec![PortInfo {
                port: 22,
                protocol: "tcp".to_string(),
                state: "open".to_string(),
                service: "ssh".to_string(),
                version: "OpenSSH \"9.0\"".to_string(),
            }],
        }];
        let json = render_json(&sample);
        assert!(json.contains("\"target\":\"127.0.0.1\""));
        assert!(json.contains("\"hostname\":\"localhost\""));
        assert!(json.contains("\"host_up\":true"));
        assert!(json.contains("\"port\":22"));
        assert!(json.contains("\"version\":\"OpenSSH \\\"9.0\\\"\""));
    }

    #[test]
    fn scan_target_falls_back_to_native_tcp_connect() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            if let Ok((mut conn, _)) = listener.accept() {
                let mut buf = [0u8; 256];
                let _ = conn.read(&mut buf);
                let _ = conn.write_all(b"HTTP/1.0 200 OK\r\nServer: FallbackTest\r\n\r\n");
                let _ = conn.flush();
                let _ = conn.shutdown(std::net::Shutdown::Write);
            }
        });

        let res = scan_target_with_engines(
            "127.0.0.1",
            None,
            &[port],
            |_| Err("nmap blocked".to_string()),
            |_, _| Err("nmap blocked".to_string()),
            scan::tcp_connect_probe,
        )
        .unwrap();
        assert!(res.host_up);
        assert_eq!(res.ports.len(), 1);
        assert_eq!(res.ports[0].port, port);
        assert_eq!(res.ports[0].state, "open");
        assert_eq!(res.ports[0].service, "http");
        assert_eq!(res.ports[0].version, "FallbackTest");

        handle.join().unwrap();
    }

    #[test]
    fn scan_target_merges_open_fallback_over_filtered_nmap() {
        let res = scan_target_with_engines(
            "127.0.0.1",
            None,
            &[80, 443],
            |_| Ok(false),
            |_, port| {
                Ok(Some(PortInfo {
                    port,
                    protocol: "tcp".to_string(),
                    state: "filtered".to_string(),
                    service: "unknown".to_string(),
                    version: String::new(),
                }))
            },
            |_, port| {
                if port == 80 {
                    Ok(Some(PortInfo {
                        port: 80,
                        protocol: "tcp".to_string(),
                        state: "open".to_string(),
                        service: "http".to_string(),
                        version: "nginx".to_string(),
                    }))
                } else {
                    Ok(None)
                }
            },
        )
        .unwrap();

        assert!(res.host_up);
        assert_eq!(res.ports.len(), 2);
        assert_eq!(res.ports[0].port, 80);
        assert_eq!(res.ports[0].state, "open");
        assert_eq!(res.ports[1].port, 443);
        assert_eq!(res.ports[1].state, "filtered");
    }
}
