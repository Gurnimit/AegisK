//! AegisK (aegisk-engine) dual-engine port discovery: unprivileged Nmap (-sT -Pn -sV --version-light, -6 for IPv6)
//! with native Rust TcpStream::connect_timeout + banner/HTTP HEAD fallback.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::process::Command;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortInfo {
    pub port: u16,
    pub protocol: String,
    pub state: String,
    pub service: String,
    pub version: String,
}

impl PortInfo {
    pub fn display_service(&self) -> String {
        if self.version.is_empty() {
            self.service.clone()
        } else {
            format!("{} {}", self.service, self.version)
        }
    }
}

pub fn is_ipv6(target: &str) -> bool {
    target
        .trim()
        .parse::<IpAddr>()
        .map(|addr| addr.is_ipv6())
        .unwrap_or(false)
}

pub fn check_host(target: &str) -> Result<bool, String> {
    let mut cmd = Command::new("nmap");
    if is_ipv6(target) {
        cmd.arg("-6");
    }
    let output = cmd
        .arg("-sn")
        .arg(target)
        .output()
        .map_err(|e| format!("Failed to execute nmap: {}", e))?;

    if !output.status.success() && output.stdout.is_empty() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("nmap host check failed: {}", stderr.trim()));
    }

    let output_str = String::from_utf8_lossy(&output.stdout);
    Ok(output_str.contains("Host is up"))
}

pub fn parse_port_range(range: &str) -> Result<Vec<u16>, &'static str> {
    let trimmed = range.trim();
    if trimmed.is_empty() {
        return Err("Port specification cannot be empty");
    }

    let mut ports = Vec::new();
    for segment in trimmed.split(',') {
        let seg = segment.trim();
        if seg.is_empty() {
            return Err("Invalid port range format");
        }
        if let Some((start_str, end_str)) = seg.split_once('-') {
            let start: u16 = start_str.trim().parse().map_err(|_| "Invalid start port")?;
            let end: u16 = end_str.trim().parse().map_err(|_| "Invalid end port")?;
            if start == 0 || end == 0 {
                return Err("Port numbers must be between 1 and 65535");
            }
            if start > end {
                return Err("Start port must be less than or equal to end port");
            }
            ports.extend(start..=end);
        } else {
            let port: u16 = seg.parse().map_err(|_| "Invalid port number")?;
            if port == 0 {
                return Err("Port numbers must be between 1 and 65535");
            }
            ports.push(port);
        }
    }

    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

pub fn parse_nmap_output(output_str: &str, expected_port: u16) -> Option<PortInfo> {
    for line in output_str.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3
            && parts[0].ends_with("/tcp")
            && matches!(parts[1], "open" | "filtered" | "open|filtered")
        {
            let port_part = parts[0].trim_end_matches("/tcp");
            if let Ok(parsed_port) = port_part.parse::<u16>() {
                if parsed_port != expected_port {
                    continue;
                }
            } else {
                continue;
            }
            let state = parts[1].to_string();
            let service = parts[2].to_string();
            let version = if parts.len() > 3 {
                parts[3..].join(" ")
            } else {
                String::new()
            };
            return Some(PortInfo {
                port: expected_port,
                protocol: "tcp".to_string(),
                state,
                service,
                version,
            });
        }
    }
    None
}

pub fn scan_port_with_nmap(ip: &str, port: u16) -> Result<Option<PortInfo>, String> {
    let mut cmd = Command::new("nmap");
    if is_ipv6(ip) {
        cmd.arg("-6");
    }
    let output = cmd
        .args(["-sT", "-Pn", "-sV", "--version-light", "-p"])
        .arg(port.to_string())
        .arg(ip)
        .output()
        .map_err(|e| format!("Failed to execute nmap: {}", e))?;

    if !output.status.success() && output.stdout.is_empty() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("nmap port scan failed: {}", stderr.trim()));
    }

    let output_str = String::from_utf8_lossy(&output.stdout);
    Ok(parse_nmap_output(&output_str, port))
}

pub fn tcp_connect_probe(ip: &str, port: u16) -> Result<Option<PortInfo>, String> {
    let addr: IpAddr = ip
        .trim()
        .parse()
        .map_err(|e| format!("Invalid target IP '{}': {}", ip, e))?;
    let sock_addr = SocketAddr::new(addr, port);

    let mut stream = match TcpStream::connect_timeout(&sock_addr, Duration::from_millis(1200)) {
        Ok(s) => s,
        Err(_) => return Ok(None),
    };

    let _ = stream.set_read_timeout(Some(Duration::from_millis(600)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(600)));

    let (detected_service, version) = probe_service_banner(&mut stream, addr, port);
    let service = detected_service.unwrap_or_else(|| default_service_name(port).to_string());

    Ok(Some(PortInfo {
        port,
        protocol: "tcp".to_string(),
        state: "open".to_string(),
        service,
        version,
    }))
}

fn probe_service_banner(stream: &mut TcpStream, addr: IpAddr, port: u16) -> (Option<String>, String) {
    let mut buf = [0u8; 512];

    if is_banner_first_port(port) {
        if let Ok(n) = stream.read(&mut buf) {
            if n > 0 {
                let text = sanitize_banner(&buf[..n]);
                if !text.is_empty() {
                    return (None, text);
                }
            }
        }
    }

    if !matches!(port, 443 | 8443) {
        let host_hdr = match addr {
            IpAddr::V6(v6) => format!("[{}]", v6),
            IpAddr::V4(v4) => v4.to_string(),
        };
        let req = format!(
            "HEAD / HTTP/1.0\r\nHost: {}\r\nConnection: close\r\n\r\n",
            host_hdr
        );
        if stream.write_all(req.as_bytes()).is_ok() {
            if let Ok(n) = stream.read(&mut buf) {
                if n > 0 {
                    let raw = String::from_utf8_lossy(&buf[..n]);
                    if raw.starts_with("HTTP/") {
                        let server = extract_http_server(&raw);
                        return (Some("http".to_string()), server);
                    }
                    let text = sanitize_banner(&buf[..n]);
                    if !text.is_empty() {
                        return (None, text);
                    }
                }
            }
        }
    }

    (None, String::new())
}

fn is_banner_first_port(port: u16) -> bool {
    matches!(port, 21 | 22 | 23 | 25 | 110 | 143 | 587 | 3306 | 6379)
}

fn extract_http_server(raw_http: &str) -> String {
    for line in raw_http.lines() {
        if let Some((key, val)) = line.split_once(':') {
            if key.trim().eq_ignore_ascii_case("server") {
                return val.trim().chars().take(60).collect();
            }
        }
    }
    raw_http
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .chars()
        .take(60)
        .collect()
}

fn sanitize_banner(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    text.lines()
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(60)
        .collect::<String>()
        .trim()
        .to_string()
}

fn default_service_name(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "domain",
        69 => "tftp",
        80 => "http",
        110 => "pop3",
        135 => "msrpc",
        137 => "netbios-ns",
        139 => "netbios-ssn",
        143 => "imap",
        443 => "https",
        445 => "microsoft-ds",
        1433 => "ms-sql-s",
        1521 => "oracle",
        2049 => "nfs",
        2375 => "docker",
        3306 => "mysql",
        3389 => "ms-wbt-rdp",
        5432 => "postgresql",
        5900 => "vnc",
        5901 => "vnc-1",
        6379 => "redis",
        8000 => "http-alt",
        8080 => "http-proxy",
        8443 => "https-alt",
        27017 => "mongodb",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn detects_ipv6_addresses() {
        assert!(is_ipv6("::1"));
        assert!(is_ipv6("2001:db8::1"));
        assert!(!is_ipv6("127.0.0.1"));
    }

    #[test]
    fn parses_range_and_single_ports() {
        assert_eq!(parse_port_range("20-22").unwrap(), vec![20, 21, 22]);
        assert_eq!(parse_port_range("80").unwrap(), vec![80]);
        assert_eq!(parse_port_range("443,22,80-81").unwrap(), vec![22, 80, 81, 443]);
        assert!(parse_port_range("80-20").is_err());
        assert!(parse_port_range("0-10").is_err());
    }

    #[test]
    fn parses_nmap_open_filtered_and_open_filtered() {
        let with_ver = "22/tcp open  ssh     OpenSSH 8.9p1 Ubuntu\n";
        let info = parse_nmap_output(with_ver, 22).unwrap();
        assert_eq!(info.state, "open");
        assert_eq!(info.service, "ssh");
        assert_eq!(info.version, "OpenSSH 8.9p1 Ubuntu");

        let no_ver = "80/tcp open  http\n";
        let info2 = parse_nmap_output(no_ver, 80).unwrap();
        assert_eq!(info2.state, "open");
        assert_eq!(info2.service, "http");
        assert_eq!(info2.version, "");

        let filtered = "443/tcp filtered https\n";
        let info3 = parse_nmap_output(filtered, 443).unwrap();
        assert_eq!(info3.state, "filtered");
        assert_eq!(info3.service, "https");

        let open_filtered = "8080/tcp open|filtered http-proxy\n";
        let info4 = parse_nmap_output(open_filtered, 8080).unwrap();
        assert_eq!(info4.state, "open|filtered");
        assert_eq!(info4.service, "http-proxy");

        let closed = "23/tcp closed telnet\n";
        assert!(parse_nmap_output(closed, 23).is_none());
    }

    #[test]
    fn native_tcp_connect_probe_reads_http_server_header() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = thread::spawn(move || {
            if let Ok((mut conn, _)) = listener.accept() {
                let mut req = [0u8; 256];
                let _ = conn.read(&mut req);
                let _ = conn.write_all(b"HTTP/1.0 200 OK\r\nServer: TestHttpd/1.2\r\n\r\n");
            }
        });

        let result = tcp_connect_probe("127.0.0.1", port).unwrap().unwrap();
        assert_eq!(result.port, port);
        assert_eq!(result.state, "open");
        assert_eq!(result.service, "http");
        assert_eq!(result.version, "TestHttpd/1.2");

        server.join().unwrap();
    }
}
