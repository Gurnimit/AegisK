#!/usr/bin/env python3
"""AegisK — Network Security & Risk Auditing Suite."""

from __future__ import annotations

import argparse
import html
import ipaddress
import json
import os
import shutil
import socket
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SAFE_MODE = True

PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("::1/128"),
)

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

SEVERITY_WEIGHTS = {
    "CRITICAL": 40,
    "HIGH": 25,
    "MEDIUM": 12,
    "LOW": 4,
    "INFO": 1,
}

# (severity, base_score, reason, recommendation)
PORT_RISK_RULES: dict[int, tuple[str, int, str, str]] = {
    21: ("HIGH", 75, "FTP transmits credentials and data in cleartext.", "Replace with SFTP or FTPS."),
    22: ("LOW", 20, "SSH administrative interface exposed.", "Enforce key-based authentication and disable root login."),
    23: ("CRITICAL", 95, "Telnet transmits all traffic, including credentials, unencrypted.", "Disable Telnet and migrate to SSH."),
    25: ("MEDIUM", 50, "SMTP service exposed; risk of relay abuse or user enumeration.", "Restrict relay permissions and require TLS."),
    53: ("MEDIUM", 45, "DNS service exposed; potential zone transfer or amplification risk.", "Disable recursion on untrusted interfaces."),
    69: ("HIGH", 80, "TFTP provides unauthenticated, unencrypted file transfer.", "Disable TFTP unless strictly isolated."),
    80: ("MEDIUM", 45, "Unencrypted HTTP service exposed.", "Redirect traffic to HTTPS with TLS."),
    110: ("HIGH", 70, "POP3 transmits mail credentials in cleartext.", "Enforce POP3S (995) or disable."),
    135: ("HIGH", 75, "Microsoft RPC endpoint mapper exposed.", "Block port 135 from untrusted hosts."),
    137: ("HIGH", 70, "NetBIOS Name Service exposed.", "Disable NetBIOS over TCP/IP where unnecessary."),
    139: ("HIGH", 75, "NetBIOS Session Service exposed.", "Restrict access to trusted internal hosts."),
    143: ("HIGH", 70, "IMAP transmits credentials in cleartext without STARTTLS.", "Migrate to IMAPS (993)."),
    443: ("LOW", 15, "HTTPS service exposed.", "Verify modern TLS versions and valid certificates."),
    445: ("CRITICAL", 95, "SMB exposed; high risk of lateral movement and ransomware.", "Restrict SMB via host firewall and enforce SMBv3 signing."),
    1433: ("HIGH", 80, "Microsoft SQL Server exposed directly on network.", "Bind to private management VLAN and require TLS."),
    1521: ("HIGH", 80, "Oracle Database listener exposed.", "Restrict access via firewall allowlists."),
    2049: ("HIGH", 80, "NFS share service exposed.", "Restrict exports by IP and enforce Kerberos."),
    2375: ("CRITICAL", 100, "Unencrypted Docker API socket exposed; grants root-equivalent access.", "Disable TCP 2375 or enforce mTLS on 2376."),
    3306: ("HIGH", 80, "MySQL database port exposed.", "Bind to localhost or restrict to application servers."),
    3389: ("CRITICAL", 90, "RDP exposed; frequent brute-force and exploit target.", "Place behind VPN and require Network Level Authentication."),
    5432: ("HIGH", 80, "PostgreSQL database port exposed.", "Restrict pg_hba.conf and bind to internal interface."),
    5900: ("CRITICAL", 90, "VNC remote desktop exposed with weak or unencrypted auth.", "Tunnel VNC over SSH or disable."),
    5901: ("CRITICAL", 90, "VNC display :1 exposed with weak or unencrypted auth.", "Tunnel VNC over SSH or disable."),
    6379: ("CRITICAL", 95, "Redis exposed; often lacks authentication by default.", "Bind to 127.0.0.1 and enable ACL/AUTH."),
    8000: ("MEDIUM", 45, "Alternative HTTP/dev server port exposed.", "Ensure debug mode is off and use TLS."),
    8080: ("MEDIUM", 50, "HTTP proxy or alternate web service exposed.", "Verify authentication and enforce HTTPS."),
    8443: ("LOW", 20, "Alternate HTTPS administrative interface exposed.", "Restrict admin access and verify TLS."),
    27017: ("CRITICAL", 95, "MongoDB port exposed; risk of unauthenticated data access.", "Enable authentication and restrict network binding."),
}

CLEARTEXT_KEYWORDS = ("telnet", "ftp", "rsh", "rlogin", "rexec", "vnc", "tftp")


class SafetyError(ValueError):
    """Raised when a target violates the private/localhost safety policy."""


class IngestionError(RuntimeError):
    """Raised when the Rust scanner fails or produces invalid JSON."""


@dataclass(frozen=True)
class PortFinding:
    port: int
    protocol: str
    state: str
    service: str
    version: str
    severity: str
    score: int
    reason: str
    recommendation: str


@dataclass
class TargetAnalysis:
    target: str
    hostname: str | None
    host_up: bool
    findings: list[PortFinding] = field(default_factory=list)
    risk_score: int = 0
    risk_level: str = "CLEAN"


@dataclass
class ScanReport:
    generated_at: str
    targets: list[TargetAnalysis]
    overall_score: int
    overall_level: str
    severity_counts: dict[str, int]


# ---------------------------------------------------------------------------
# Step 1: Safety Check
# ---------------------------------------------------------------------------

def is_valid_ip(ip_str: str) -> bool:
    """Return True if ip_str is a syntactically valid unicast IP address."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return not (addr.is_multicast or addr.is_unspecified)


def is_allowed_ip(ip_str: str) -> bool:
    """Return True only if ip_str is a loopback or private RFC1918/ULA address."""
    if not is_valid_ip(ip_str):
        return False
    addr = ipaddress.ip_address(ip_str.strip())
    return any(addr in net for net in PRIVATE_NETWORKS)


def validate_hostname(hostname: str) -> list[str]:
    """Validate hostname syntax and resolve it to target IP addresses."""
    cleaned = hostname.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned) or cleaned.startswith("-"):
        raise SafetyError(f"Invalid hostname '{hostname}'.")

    if cleaned.lower() == "localhost":
        return ["127.0.0.1"]

    try:
        addr_info = socket.getaddrinfo(cleaned, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SafetyError(f"Could not resolve hostname '{cleaned}': {exc}") from exc

    resolved = sorted({entry[4][0].split("%")[0] for entry in addr_info})
    if not resolved:
        raise SafetyError(f"No IP addresses resolved for hostname '{cleaned}'.")
    return resolved


def validate_target_safety(
    ip: str | None = None,
    hostname: str | None = None,
    safe_mode: bool = SAFE_MODE,
) -> list[str]:
    """Validate targets; enforce private/localhost restriction when safe_mode is enabled."""
    if not ip and not hostname:
        raise SafetyError("At least one target (--ip or --hostname) must be specified.")

    validated_ips: list[str] = []

    if ip:
        cleaned_ip = ip.strip()
        if not is_valid_ip(cleaned_ip):
            raise SafetyError(f"Invalid or unsupported target IP '{ip}'.")
        if safe_mode and not is_allowed_ip(cleaned_ip):
            raise SafetyError(
                f"Safety check blocked target IP '{cleaned_ip}': only private RFC1918/ULA ranges or localhost are permitted (use -Apli to override)."
            )
        validated_ips.append(cleaned_ip)

    if hostname:
        resolved = validate_hostname(hostname)
        for resolved_ip in resolved:
            if not is_valid_ip(resolved_ip):
                raise SafetyError(
                    f"Blocked hostname '{hostname}' (resolved to invalid IP '{resolved_ip}')."
                )
            if safe_mode and not is_allowed_ip(resolved_ip):
                raise SafetyError(
                    f"Safety check blocked hostname '{hostname}' (resolved to non-private IP '{resolved_ip}'; use -Apli to override)."
                )
        validated_ips.extend(resolved)

    return validated_ips


def validate_ingested_targets(raw_data: dict[str, Any], safe_mode: bool = SAFE_MODE) -> None:
    """Validate target entries parsed from JSON output and enforce safe_mode policy."""
    targets = raw_data.get("targets")
    if not isinstance(targets, list) or not targets:
        raise IngestionError("JSON payload must contain a non-empty 'targets' list.")

    for entry in targets:
        if not isinstance(entry, dict):
            raise IngestionError("Each target entry in JSON must be an object.")
        target_ip = entry.get("target")
        if not isinstance(target_ip, str) or not is_valid_ip(target_ip):
            raise SafetyError(f"Invalid target IP '{target_ip}' in JSON payload.")
        if safe_mode and not is_allowed_ip(target_ip):
            raise SafetyError(
                f"Safety check blocked target '{target_ip}' in JSON: only private IPs or localhost are permitted (use -Apli to override)."
            )


def confirm_external_scan(auto_yes: bool = False) -> None:
    """Display an external-scan warning banner and require Y confirmation unless auto_yes is set."""
    _enable_windows_ansi()
    warn = "\033[93;1m"
    red = "\033[91;1m"
    reset = "\033[0m"
    banner = "=" * 78
    print(f"\n{red}{banner}{reset}")
    print(f"{red} AegisK — Network Security & Risk Auditing Suite | EXTERNAL SCAN (-Apli){reset}")
    print(f"{warn} SAFE_MODE is disabled. External/public network scanning is enabled.{reset}")
    print(f"{warn} Ensure you have explicit authorization before scanning external targets.{reset}")
    print(f"{red}{banner}{reset}")

    if auto_yes:
        print("Auto-confirmation enabled (-y/--yes); proceeding with external scan.")
        return

    try:
        answer = input("Proceed with scanning external/public targets? [y/N]: ")
    except (EOFError, KeyboardInterrupt) as exc:
        raise SafetyError("External scan cancelled: confirmation not provided.") from exc

    if answer.strip().upper() not in ("Y", "YES"):
        raise SafetyError("External scan aborted: 'Y' confirmation required.")


# ---------------------------------------------------------------------------
# Step 2: Data Ingestion
# ---------------------------------------------------------------------------

def locate_rust_scanner(explicit_path: str | None = None) -> list[str]:
    """Locate the compiled aegisk-engine binary or fall back to `cargo run`."""
    if explicit_path:
        path = Path(explicit_path)
        if not path.is_file():
            raise IngestionError(f"Specified aegisk-engine binary not found: {explicit_path}")
        return [str(path)]

    project_root = Path(__file__).resolve().parent
    exe_suffix = ".exe" if os.name == "nt" else ""
    candidates = [
        project_root / "target" / "release" / f"aegisk-engine{exe_suffix}",
        project_root / "target" / "debug" / f"aegisk-engine{exe_suffix}",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return [str(candidate)]

    cargo_bin = shutil.which("cargo")
    if cargo_bin:
        return [cargo_bin, "run", "--quiet", "--"]

    raise IngestionError(
        "Could not locate compiled aegisk-engine binary or 'cargo' in PATH. Run `cargo build` first."
    )


def run_rust_scanner(
    ip: str | None,
    hostname: str | None,
    ports: str,
    scanner_bin: str | None = None,
) -> dict[str, Any]:
    """Execute the Rust scanner in --json mode and parse its JSON output."""
    cmd = locate_rust_scanner(scanner_bin)
    if ip and ip.strip():
        cmd.extend(["--ip", ip.strip()])
    if hostname and hostname.strip():
        cmd.extend(["--hostname", hostname.strip()])
    cmd.extend(["--ports", ports, "--json"])

    proc = subprocess.run(
        cmd,
        cwd=Path(__file__).resolve().parent,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        err_detail = proc.stderr.strip() or proc.stdout.strip() or f"exit code {proc.returncode}"
        raise IngestionError(f"Rust scanner execution failed: {err_detail}")

    return parse_json_payload(proc.stdout)


def load_json_input(input_path: str) -> dict[str, Any]:
    """Read JSON from a file path or '-' for stdin."""
    try:
        if input_path == "-":
            raw_text = sys.stdin.read()
        else:
            raw_text = Path(input_path).read_text(encoding="utf-8")
    except OSError as exc:
        raise IngestionError(f"Failed to read input '{input_path}': {exc}") from exc

    return parse_json_payload(raw_text)


def parse_json_payload(raw_text: str) -> dict[str, Any]:
    """Parse and validate the top-level JSON output produced by the Rust tool."""
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise IngestionError(f"Invalid JSON from Rust scanner: {exc}") from exc

    if not isinstance(data, dict) or "targets" not in data or not isinstance(data["targets"], list):
        raise IngestionError("Unexpected JSON schema: expected top-level object with 'targets' array.")
    return data


# ---------------------------------------------------------------------------
# Step 3: Analysis & Risk Scoring
# ---------------------------------------------------------------------------

def score_to_level(score: int) -> str:
    if score >= 85:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 35:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "CLEAN"


def evaluate_port(port_entry: dict[str, Any]) -> PortFinding:
    """Apply port, state, and service rules to score a discovered port."""
    port = int(port_entry.get("port", 0))
    protocol = str(port_entry.get("protocol", "tcp"))
    state = str(port_entry.get("state", "unknown")).lower()
    service = str(port_entry.get("service", "unknown"))
    version = str(port_entry.get("version", ""))

    if state == "filtered":
        return PortFinding(
            port=port,
            protocol=protocol,
            state=state,
            service=service,
            version=version,
            severity="INFO",
            score=0,
            reason="Port probe filtered (no SYN-ACK or TCP RST received).",
            recommendation=(
                "An upstream firewall, NAT gateway, or host packet filter is dropping probes "
                "(unlike closed ports, which reply with TCP RST). Verify firewall rules or scan internally."
            ),
        )

    if state == "open|filtered":
        return PortFinding(
            port=port,
            protocol=protocol,
            state=state,
            service=service,
            version=version,
            severity="LOW",
            score=15,
            reason="Port state ambiguous (open|filtered): probe received no response.",
            recommendation=(
                "Upstream firewall/NAT filtering or packet loss prevented state confirmation "
                "(closed ports reply with TCP RST). Verify service exposure from a trusted segment."
            ),
        )

    if port in PORT_RISK_RULES:
        severity, score, reason, recommendation = PORT_RISK_RULES[port]
    else:
        service_lower = service.lower()
        if any(kw in service_lower for kw in CLEARTEXT_KEYWORDS):
            severity = "HIGH"
            score = 75
            reason = f"Cleartext or legacy remote service '{service}' detected on non-standard port."
            recommendation = "Disable service or wrap inside an encrypted tunnel."
        else:
            severity = "INFO"
            score = 10
            reason = f"Unclassified open service '{service}' detected."
            recommendation = "Confirm business necessity and restrict access to trusted hosts."

    return PortFinding(
        port=port,
        protocol=protocol,
        state=state,
        service=service,
        version=version,
        severity=severity,
        score=score,
        reason=reason,
        recommendation=recommendation,
    )


def analyze_scan(raw_data: dict[str, Any]) -> ScanReport:
    """Analyze all targets and compute per-target and overall risk scores."""
    severity_counts = {level: 0 for level in SEVERITY_ORDER}
    target_analyses: list[TargetAnalysis] = []

    for entry in raw_data.get("targets", []):
        target_ip = str(entry.get("target", ""))
        hostname = entry.get("hostname")
        host_up = bool(entry.get("host_up", False))
        raw_ports = entry.get("ports", [])

        findings = [evaluate_port(p) for p in raw_ports if isinstance(p, dict)]
        findings.sort(key=lambda f: (-f.score, f.state != "open", f.port))

        for finding in findings:
            severity_counts[finding.severity] = severity_counts.get(finding.severity, 0) + 1

        scored_findings = [f for f in findings if f.score > 0]
        if scored_findings:
            max_port_score = max(f.score for f in scored_findings)
            aggregate_weight = sum(SEVERITY_WEIGHTS[f.severity] for f in scored_findings)
            target_score = min(100, max(max_port_score, aggregate_weight))
        else:
            target_score = 0

        target_analyses.append(
            TargetAnalysis(
                target=target_ip,
                hostname=str(hostname) if hostname is not None else None,
                host_up=host_up,
                findings=findings,
                risk_score=target_score,
                risk_level=score_to_level(target_score),
            )
        )

    overall_score = max((t.risk_score for t in target_analyses), default=0)
    return ScanReport(
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        targets=target_analyses,
        overall_score=overall_score,
        overall_level=score_to_level(overall_score),
        severity_counts=severity_counts,
    )


def summarize_states(targets: list[TargetAnalysis]) -> tuple[int, int]:
    """Return (open_count, filtered_count) across the provided targets."""
    open_count = sum(1 for t in targets for f in t.findings if f.state == "open")
    filtered_count = sum(1 for t in targets for f in t.findings if f.state in ("filtered", "open|filtered"))
    return open_count, filtered_count


# ---------------------------------------------------------------------------
# Step 4: Rich Reporting
# ---------------------------------------------------------------------------

def render_terminal_dashboard(report: ScanReport) -> None:
    """Print a color-coded terminal dashboard using rich if available, else ANSI."""
    try:
        _render_with_rich(report)
    except ImportError:
        _render_with_ansi(report)


def _render_with_rich(report: ScanReport) -> None:
    from rich import box
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table

    styles = {
        "CRITICAL": "bold white on red",
        "HIGH": "bold red",
        "MEDIUM": "bold yellow",
        "LOW": "bold cyan",
        "INFO": "bold blue",
        "CLEAN": "bold green",
    }

    console = Console()
    open_count, filtered_count = summarize_states(report.targets)
    hosts_up = sum(1 for t in report.targets if t.host_up)

    summary_lines = (
        f"[bold]Generated:[/bold] {report.generated_at}   "
        f"[bold]Targets:[/bold] {len(report.targets)} ({hosts_up} up)   "
        f"[bold]Open:[/bold] {open_count}   "
        f"[bold]Filtered:[/bold] {filtered_count}\n"
        f"[bold]Overall Risk:[/bold] [{styles[report.overall_level]}]{report.overall_level}[/] "
        f"({report.overall_score}/100)   "
        + "  ".join(f"[{styles[lvl]}]{lvl}: {report.severity_counts[lvl]}[/]" for lvl in SEVERITY_ORDER)
    )
    console.print(
        Panel(
            summary_lines,
            title="AegisK — Network Security & Risk Auditing Suite",
            border_style="bright_blue",
        )
    )

    for target in report.targets:
        host_label = f"{target.target}" + (f" ({target.hostname})" if target.hostname else "")
        status_text = "[green]UP[/green]" if target.host_up else "[red]DOWN[/red]"
        console.print(
            f"\n[bold]Target:[/bold] {host_label}  |  "
            f"[bold]Status:[/bold] {status_text}  |  "
            f"[bold]Risk:[/bold] [{styles[target.risk_level]}]{target.risk_level} ({target.risk_score}/100)[/]"
        )

        if not target.findings:
            console.print("  [dim]No open or filtered ports detected (ports appear closed or host unreachable).[/dim]")
            continue

        t_open, t_filtered = summarize_states([target])
        if t_filtered > 0:
            console.print(
                f"  [yellow]Diagnostic:[/yellow] {t_filtered} filtered/blocked port(s) detected "
                "(probes dropped by upstream firewall or NAT, unlike closed ports which return TCP RST)."
            )

        table = Table(box=box.ROUNDED, show_lines=False)
        table.add_column("Port", style="bold", width=10)
        table.add_column("State", width=14)
        table.add_column("Service", width=14)
        table.add_column("Version", width=24)
        table.add_column("Risk", width=10)
        table.add_column("Score", justify="right", width=6)
        table.add_column("Assessment & Recommendation")

        for f in target.findings:
            sev_badge = f"[{styles[f.severity]}]{f.severity}[/]"
            state_style = "green" if f.state == "open" else "bold yellow"
            table.add_row(
                f"{f.port}/{f.protocol}",
                f"[{state_style}]{f.state}[/]",
                f.service,
                f.version or "-",
                sev_badge,
                str(f.score),
                f"{f.reason} {f.recommendation}",
            )
        console.print(table)
        if t_open == 0 and t_filtered > 0:
            console.print("  [dim]Summary: 0 open ports reachable; firewall/NAT filtering observed.[/dim]")


def _enable_windows_ansi() -> None:
    if os.name == "nt":
        os.system("")


def _render_with_ansi(report: ScanReport) -> None:
    _enable_windows_ansi()
    reset = "\033[0m"
    bold = "\033[1m"
    dim = "\033[2m"
    colors = {
        "CRITICAL": "\033[41;97;1m",
        "HIGH": "\033[91;1m",
        "MEDIUM": "\033[93;1m",
        "LOW": "\033[96;1m",
        "INFO": "\033[94;1m",
        "CLEAN": "\033[92;1m",
    }

    open_count, filtered_count = summarize_states(report.targets)
    hosts_up = sum(1 for t in report.targets if t.host_up)
    border = "=" * 94

    print(f"\n{bold}\033[94m{border}{reset}")
    print(f"{bold} AegisK — Network Security & Risk Auditing Suite{reset}  |  {report.generated_at}")
    print(f"{bold}\033[94m{border}{reset}")
    print(
        f" Targets: {len(report.targets)} ({hosts_up} up)  |  Open: {open_count}  |  "
        f"Filtered: {filtered_count}  |  "
        f"Overall Risk: {colors[report.overall_level]} {report.overall_level} {reset} ({report.overall_score}/100)"
    )
    counts = "  ".join(f"{colors[lvl]}{lvl}:{report.severity_counts[lvl]}{reset}" for lvl in SEVERITY_ORDER)
    print(f" Breakdown: {counts}")
    print(f"\033[94m{'-' * 94}{reset}")

    for target in report.targets:
        host_label = f"{target.target}" + (f" ({target.hostname})" if target.hostname else "")
        status = "\033[92mUP\033[0m" if target.host_up else "\033[91mDOWN\033[0m"
        print(
            f"\n{bold}Target:{reset} {host_label}  |  Status: {status}  |  "
            f"Risk: {colors[target.risk_level]}{target.risk_level}{reset} ({target.risk_score}/100)"
        )
        if not target.findings:
            print(f"  {dim}No open or filtered ports detected (ports appear closed or host unreachable).{reset}")
            continue

        _, t_filtered = summarize_states([target])
        if t_filtered > 0:
            print(
                f"  \033[93;1mDiagnostic:{reset} {t_filtered} filtered/blocked port(s) "
                "(probes dropped by upstream firewall/NAT, unlike closed ports which reply with TCP RST)."
            )

        header = f"  {'PORT':<10} {'STATE':<13} {'SERVICE':<14} {'RISK':<10} {'SCORE':>5}  ASSESSMENT"
        print(f"{bold}{header}{reset}")
        print(f"  {'-' * 90}")
        for f in target.findings:
            badge = f"{colors[f.severity]}{f.severity:<8}{reset}"
            state_color = "\033[92m" if f.state == "open" else "\033[93;1m"
            state_cell = f"{state_color}{f.state:<13}{reset}"
            ver = f" ({f.version})" if f.version else ""
            print(
                f"  {f'{f.port}/{f.protocol}':<10} {state_cell} {f.service:<14} "
                f"{badge}   {f.score:>5}  {f.reason}{ver} -> {f.recommendation}"
            )
    print()


# ---------------------------------------------------------------------------
# Step 5: HTML Export
# ---------------------------------------------------------------------------

def export_html_report(report: ScanReport, output_path: str) -> Path:
    """Render and write a styled, self-contained HTML summary report."""
    dest = Path(output_path)
    open_count, filtered_count = summarize_states(report.targets)
    hosts_up = sum(1 for t in report.targets if t.host_up)

    severity_cards = "\n".join(
        f'<div class="stat-card sev-{lvl.lower()}"><div class="stat-label">{lvl}</div>'
        f'<div class="stat-value">{report.severity_counts[lvl]}</div></div>'
        for lvl in SEVERITY_ORDER
    )

    target_sections: list[str] = []
    for target in report.targets:
        host_title = html.escape(target.target)
        if target.hostname:
            host_title += f" <span class='muted'>({html.escape(target.hostname)})</span>"
        status_pill = (
            "<span class='pill up'>UP</span>" if target.host_up else "<span class='pill down'>DOWN</span>"
        )
        risk_pill = f"<span class='pill sev-{target.risk_level.lower()}'>{target.risk_level} ({target.risk_score}/100)</span>"

        _, t_filtered = summarize_states([target])
        diag_html = ""
        if t_filtered > 0:
            diag_html = (
                "<div class='diag-banner'>"
                f"<strong>Filtering Diagnostic:</strong> {t_filtered} port(s) reported as <code>filtered</code> or "
                "<code>open|filtered</code>. Probes were dropped by an upstream firewall, NAT gateway, or packet filter "
                "(unlike <code>closed</code> ports, which respond with TCP <code>RST</code>)."
                "</div>"
            )

        if target.findings:
            rows = []
            for f in target.findings:
                state_class = "state-open" if f.state == "open" else "state-filtered"
                rows.append(
                    "<tr>"
                    f"<td><code>{f.port}/{html.escape(f.protocol)}</code></td>"
                    f"<td><span class='pill {state_class}'>{html.escape(f.state)}</span></td>"
                    f"<td>{html.escape(f.service)}</td>"
                    f"<td>{html.escape(f.version) if f.version else '-'}</td>"
                    f"<td><span class='pill sev-{f.severity.lower()}'>{f.severity}</span></td>"
                    f"<td>{f.score}</td>"
                    f"<td><strong>{html.escape(f.reason)}</strong><br><span class='muted'>{html.escape(f.recommendation)}</span></td>"
                    "</tr>"
                )
            table_html = (
                "<table><thead><tr>"
                "<th>Port</th><th>State</th><th>Service</th><th>Version</th>"
                "<th>Risk</th><th>Score</th><th>Assessment &amp; Recommendation</th>"
                "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>"
            )
        else:
            table_html = "<p class='empty'>No open or filtered ports detected (ports appear closed or host unreachable).</p>"

        target_sections.append(
            "<section class='target-card'>"
            f"<div class='target-header'><h2>{host_title}</h2><div class='badges'>{status_pill}{risk_pill}</div></div>"
            f"{diag_html}"
            f"{table_html}"
            "</section>"
        )

    document = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AegisK — Network Security &amp; Risk Auditing Suite</title>
<style>
  :root {{
    --bg: #0f172a; --panel: #1e293b; --border: #334155;
    --text: #e2e8f0; --muted: #94a3b8;
    --critical: #ef4444; --high: #f97316; --medium: #eab308;
    --low: #06b6d4; --info: #3b82f6; --clean: #22c55e;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 32px 20px; background: var(--bg); color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    line-height: 1.5;
  }}
  .container {{ max-width: 1120px; margin: 0 auto; }}
  header {{
    background: var(--panel); border: 1px solid var(--border); border-radius: 12px;
    padding: 24px; margin-bottom: 24px;
  }}
  h1 {{ margin: 0 0 8px; font-size: 1.6rem; }}
  h2 {{ margin: 0; font-size: 1.15rem; }}
  .meta {{ color: var(--muted); font-size: 0.9rem; display: flex; flex-wrap: wrap; gap: 18px; }}
  .stats-grid {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
    gap: 12px; margin-bottom: 24px;
  }}
  .stat-card {{
    background: var(--panel); border: 1px solid var(--border); border-radius: 10px;
    padding: 14px 16px; border-top: 3px solid var(--border);
  }}
  .stat-card.sev-critical {{ border-top-color: var(--critical); }}
  .stat-card.sev-high {{ border-top-color: var(--high); }}
  .stat-card.sev-medium {{ border-top-color: var(--medium); }}
  .stat-card.sev-low {{ border-top-color: var(--low); }}
  .stat-card.sev-info {{ border-top-color: var(--info); }}
  .stat-label {{ font-size: 0.75rem; color: var(--muted); letter-spacing: 0.06em; }}
  .stat-value {{ font-size: 1.6rem; font-weight: 700; margin-top: 4px; }}
  .target-card {{
    background: var(--panel); border: 1px solid var(--border); border-radius: 12px;
    padding: 20px; margin-bottom: 20px; overflow-x: auto;
  }}
  .target-header {{
    display: flex; justify-content: space-between; align-items: center;
    flex-wrap: wrap; gap: 12px; margin-bottom: 14px;
  }}
  .badges {{ display: flex; gap: 8px; align-items: center; }}
  .pill {{
    display: inline-block; padding: 3px 10px; border-radius: 999px;
    font-size: 0.75rem; font-weight: 700; letter-spacing: 0.04em;
  }}
  .pill.up {{ background: rgba(34,197,94,0.18); color: #86efac; }}
  .pill.down {{ background: rgba(239,68,68,0.18); color: #fca5a5; }}
  .pill.sev-critical {{ background: rgba(239,68,68,0.22); color: #fca5a5; }}
  .pill.sev-high {{ background: rgba(249,115,22,0.22); color: #fdba74; }}
  .pill.sev-medium {{ background: rgba(234,179,8,0.22); color: #fde047; }}
  .pill.sev-low {{ background: rgba(6,182,212,0.22); color: #67e8f9; }}
  .pill.sev-info {{ background: rgba(59,130,246,0.22); color: #93c5fd; }}
  .pill.sev-clean {{ background: rgba(34,197,94,0.22); color: #86efac; }}
  .pill.state-open {{ background: rgba(34,197,94,0.18); color: #86efac; }}
  .pill.state-filtered {{ background: rgba(234,179,8,0.2); color: #fde047; }}
  .diag-banner {{
    background: rgba(234,179,8,0.1); border: 1px solid rgba(234,179,8,0.4);
    border-radius: 8px; padding: 10px 14px; margin-bottom: 14px; font-size: 0.88rem; color: #fef08a;
  }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--muted); font-weight: 600; font-size: 0.8rem; text-transform: uppercase; }}
  code {{ background: #0f172a; padding: 2px 6px; border-radius: 4px; color: #7dd3fc; }}
  .muted {{ color: var(--muted); font-size: 0.85rem; }}
  .empty {{ color: var(--muted); margin: 6px 0 0; }}
  .report-footer {{
    text-align: center; color: var(--muted); font-size: 0.82rem;
    padding: 16px 0 4px; border-top: 1px solid var(--border); margin-top: 8px;
  }}
</style>
</head>
<body>
  <div class="container">
    <header>
      <h1>AegisK — Network Security &amp; Risk Auditing Suite</h1>
      <div class="meta">
        <span>Generated: {html.escape(report.generated_at)}</span>
        <span>Targets: {len(report.targets)} ({hosts_up} up)</span>
        <span>Open Ports: {open_count}</span>
        <span>Filtered Ports: {filtered_count}</span>
        <span>Overall Risk: <span class="pill sev-{report.overall_level.lower()}">{report.overall_level} ({report.overall_score}/100)</span></span>
      </div>
    </header>
    <div class="stats-grid">
      {severity_cards}
    </div>
    {"".join(target_sections)}
    <footer class="report-footer">
      AegisK — Network Security &amp; Risk Auditing Suite &bull; Engine: <code>aegisk-engine</code>
    </footer>
  </div>
</body>
</html>
"""
    dest.write_text(document, encoding="utf-8")
    return dest


# ---------------------------------------------------------------------------
# CLI Orchestration
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="AegisK — Network Security & Risk Auditing Suite: run safe scans via aegisk-engine, score port risks, and export dashboards."
    )
    parser.add_argument("--ip", help="Target IP address (restricted to private/localhost unless -Apli is passed).")
    parser.add_argument("--hostname", help="Target hostname (forwarded to aegisk-engine; private/localhost unless -Apli is passed).")
    parser.add_argument("-p", "--ports", default="1-1024", help="Port range or list (default: 1-1024).")
    parser.add_argument(
        "-Apli",
        "--apli",
        dest="apli",
        action="store_true",
        help="Disable default private/localhost restriction to allow external/public scanning.",
    )
    parser.add_argument(
        "-y",
        "--yes",
        dest="yes",
        action="store_true",
        help="Automatically confirm external/public scanning when -Apli is enabled.",
    )
    parser.add_argument(
        "--input",
        help="Read existing JSON output from aegisk-engine instead of executing a live scan ('-' for stdin).",
    )
    parser.add_argument("--scanner-bin", help="Optional path to the compiled aegisk-engine binary.")
    parser.add_argument("--html", default="report.html", help="Output path for styled HTML report (default: report.html).")
    parser.add_argument("--no-html", action="store_true", help="Skip writing the HTML report.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    safe_mode = SAFE_MODE and not args.apli

    try:
        if args.input:
            raw_data = load_json_input(args.input)
            validate_ingested_targets(raw_data, safe_mode=safe_mode)
        else:
            validate_target_safety(ip=args.ip, hostname=args.hostname, safe_mode=safe_mode)
            if not safe_mode:
                confirm_external_scan(auto_yes=args.yes)
            raw_data = run_rust_scanner(
                ip=args.ip,
                hostname=args.hostname,
                ports=args.ports,
                scanner_bin=args.scanner_bin,
            )
            validate_ingested_targets(raw_data, safe_mode=safe_mode)

        report = analyze_scan(raw_data)
        render_terminal_dashboard(report)

        if not args.no_html:
            saved_path = export_html_report(report, args.html)
            print(f"HTML report saved to: {saved_path.resolve()}")
        return 0
    except (SafetyError, IngestionError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
