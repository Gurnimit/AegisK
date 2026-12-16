# AegisK — Network Security & Risk Auditing Suite

AegisK is a dual-engine network port discovery and risk-auditing suite that pairs a high-concurrency Rust scanning core (`aegisk-engine`) with a Python security orchestration, risk-scoring, and reporting layer (`main.py`).

## Overview & Architecture

```text
+-----------------------------------------------------------------------------+
|                        main.py (Python Orchestrator)                        |
|  1. Safety Check (SAFE_MODE private/localhost guardrail or -Apli override)  |
|  2. Data Ingestion (invokes `aegisk-engine --json` or reads `--input`)      |
|  3. Analysis & Risk Scoring (port, service & state severity rules, 0-100)   |
|  4. Rich Terminal Dashboard (rich tables or built-in ANSI fallback)         |
|  5. Standalone HTML Export (self-contained styled security report)          |
+--------------------------------------+--------------------------------------+
                                       | JSON over stdout
                                       v
+-----------------------------------------------------------------------------+
|                        aegisk-engine (Rust Core)                            |
|  - Hostname resolution (src/convert_hn_ip.rs) & port range parsing          |
|  - Primary Engine: `nmap -sT -Pn -sV --version-light` (+ `-6` for IPv6)     |
|  - Fallback Engine: native `TcpStream::connect_timeout` + HTTP HEAD/banner  |
|  - Captures `open`, `filtered`, and `open|filtered` port states             |
+-----------------------------------------------------------------------------+
```

## Key Features

- **Default `SAFE_MODE` Guardrail vs. `-Apli` External Override**:
  - `SAFE_MODE` is enabled by default, restricting targets (direct `--ip`, resolved `--hostname`, and `--input` JSON) to RFC1918 private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), IPv6 ULA (`fc00::/7`), and localhost (`127.0.0.0/8`, `::1`).
  - Passing `-Apli` (or `--apli`) disables the restriction for authorized external/public assessments, prints a warning banner, and requires `Y` confirmation (or `-y` / `--yes` for non-interactive runs).
- **Dual-Engine Port Discovery**:
  - Runs unprivileged Nmap TCP connect scans (`-sT -Pn -sV --version-light`) without requiring raw-socket privileges or failing ICMP host discovery.
  - Automatically falls back to native Rust `std::net::TcpStream::connect_timeout` with service banner grabbing and `HEAD / HTTP/1.0` server header probing if `nmap` errors, is restricted by local firewall/Npcap rules, or reports zero `open` ports.
- **Full IPv4 & IPv6 Support**: Automatically passes `-6` to `nmap` for IPv6 targets and supports IPv6 `SocketAddr` connections and `[addr]` HTTP `Host` headers in the Rust fallback.
- **Firewall & NAT Filtered-Port Diagnostics**: Preserves `filtered` and `open|filtered` states and surfaces actionable diagnostics explaining upstream packet filtering vs. closed ports (TCP `RST`).
- **Rich Terminal & Standalone HTML Dashboards**: Outputs color-coded terminal tables (using `rich` when installed, with a zero-dependency ANSI fallback) and exports a styled, self-contained HTML report (`--html`).

## Installation & Build

### Prerequisites

- **Rust & Cargo** (edition 2021+)
- **Python 3.10+**
- **Nmap** (recommended for primary `-sV` service fingerprinting; native Rust TCP connect fallback operates even if `nmap` is unavailable)
- **rich** (optional Python package for enhanced terminal tables: `pip install rich`)

### Windows (PowerShell)

```powershell
# Build and test the Rust engine (run inside a VS Developer prompt or with MSVC link.exe in PATH)
cargo test --offline
cargo build --release --offline   # or `cargo build --offline` for debug build

# Optional: install rich for enhanced terminal UI
pip install rich
```

Compiled binary locations checked automatically by `main.py`:
- `target\release\aegisk-engine.exe`
- `target\debug\aegisk-engine.exe`

### Linux / macOS (Bash)

```bash
# Build and test the Rust engine
cargo test
cargo build --release   # or `cargo build` for debug build

# Optional: install rich for enhanced terminal UI
python3 -m pip install rich
```

Compiled binary locations checked automatically by `main.py`:
- `target/release/aegisk-engine`
- `target/debug/aegisk-engine`

## Usage Examples

### 1. Localhost & Private Lab / VM Scans (`SAFE_MODE` active)

```bash
# Scan localhost common ports and export report.html
python main.py --hostname localhost --ports 1-1024

# Scan a private VM IP on specific ports and write a custom HTML report
python main.py --ip 192.168.56.101 -p 22,80,443,3306,8080 --html vm_audit.html

# Scan an IPv6 loopback target
python main.py --ip ::1 -p 22,80,443
```

### 2. Authorized External Scans (`-Apli` / `--apli`)

```bash
# Interactive external hostname scan (prompts for Y confirmation)
python main.py -Apli --hostname example.com -p 80,443 --html external_audit.html

# Non-interactive external IP scan using -y / --yes
python main.py --apli -y --ip 93.184.216.34 -p 80,443 --html external_ip.html
```

### 3. Direct Rust Engine & JSON Ingestion

```bash
# Run aegisk-engine directly for raw JSON output
./target/debug/aegisk-engine --ip 127.0.0.1 -p 22,80,443 --json

# Ingest previously captured JSON in main.py (terminal output only)
./target/debug/aegisk-engine --ip 127.0.0.1 -p 1-1024 --json > scan.json
python main.py --input scan.json --no-html
```
