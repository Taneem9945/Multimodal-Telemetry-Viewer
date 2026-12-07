"""SANN-inspired heuristic annotations for normalized events."""

from __future__ import annotations

import re
from typing import Any


PHASE_RULES = (
    (r"nmap|masscan|ping|arp-scan|netdiscover|fping|unicornscan", "reconnaissance", "TA0043", "T1046"),
    (r"whois|host|dig|nslookup|theHarvester|amass|subfinder|dnsrecon", "reconnaissance", "TA0043", "T1018"),
    (r"nikto|dirbuster|gobuster|dirb|ffuf|wfuzz|feroxbuster", "reconnaissance", "TA0043", "T1595"),
    (r"sqlmap|sqli|sql.*injection", "initial_access", "TA0001", "T1190"),
    (r"hydra|medusa|john|hashcat|cupp|bruteforce|brute.?force|password.*spray", "initial_access", "TA0001", "T1110"),
    (r"exploit|msf|msfconsole|msfvenom|metasploit|CVE-", "initial_access", "TA0001", "T1203"),
    (r"ssh\s|sshpass|ssh -i|ssh -o", "lateral_movement", "TA0008", "T1021.004"),
    (r"wget|curl.*download|scp |sftp |rsync", "lateral_movement", "TA0008", "T1570"),
    (r"nc |netcat|ncat|socat|reverse.?shell|bind.?shell", "command_and_control", "TA0011", "T1059"),
    (r"whoami|id\b|uname|hostname|ifconfig|ip addr|ip route|cat /etc/passwd", "discovery", "TA0007", "T1033"),
    (r"ps aux|ps -ef|top\b|pstree|lsof|netstat|ss -", "discovery", "TA0007", "T1057"),
    (r"ls -la|find /|locate\b|which\b|cat /etc|cat /proc", "discovery", "TA0007", "T1083"),
    (r"sudo\s|su\s|su -|sudo -i|sudo su|pkexec", "privilege_escalation", "TA0004", "T1548.003"),
    (r"chmod\s|chown\s|setuid|SUID|capabilities", "privilege_escalation", "TA0004", "T1548"),
    (r"crontab|cron\b|/etc/cron|systemctl enable|at\s\d", "persistence", "TA0003", "T1053"),
    (r"rootkit|insmod|modprobe|/proc/modules|lsmod", "persistence", "TA0003", "T1547"),
    (r"useradd|adduser|usermod|passwd\s|/etc/shadow", "persistence", "TA0003", "T1136"),
    (r"tar czf|zip\s|gzip\s|encrypt|openssl.*-e|gpg -c", "exfiltration", "TA0010", "T1560"),
    (r"curl.*PUT|curl.*POST|wget.*post|nc.*\d{1,3}\.\d{1,3}|ftp\s", "exfiltration", "TA0010", "T1048"),
    (r"rm -rf|shred|wipe|dd.*if=/dev/zero|history -c|unset HISTFILE", "defense_evasion", "TA0005", "T1070"),
    (r"iptables|ufw\s|firewall|setenforce\s0|apparmor", "defense_evasion", "TA0005", "T1562"),
    (r"docker\s|kubectl\s|podman\s", "execution", "TA0002", "T1610"),
    (r"python\s|python3\s|perl\s|ruby\s|php\s|bash\s|sh\s", "execution", "TA0002", "T1059"),
)

ACTION_PHASES = {
    "sudo_execution": ("privilege_escalation", "TA0004", "T1548"),
    "sudo_session": ("privilege_escalation", "TA0004", "T1548"),
    "user_created": ("persistence", "TA0003", "T1136"),
    "password_changed": ("credential_access", "TA0006", "T1098"),
    "python_execution": ("execution", "TA0002", "T1059"),
    "tool_accessed": ("execution", "TA0002", "T1204"),
    "terminal_command": ("reconnaissance", "TA0043", "T1595"),
    "ui_activity": ("discovery", "TA0007", "T1046"),
    "file_detected": ("collection", "TA0009", "T1005"),
    "ids_notice": ("discovery", "TA0007", "T1046"),
    "capture_loss": ("defense_evasion", "TA0005", "T1562"),
    "suricata_anomaly": ("defense_evasion", "TA0005", "T1562"),
    "attack_status": ("command_and_control", "TA0011", "T1071"),
    "triggered_query": ("command_and_control", "TA0011", "T1071"),
    "ssh_intercept": ("command_and_control", "TA0011", "T1071"),
    "cron_job": ("persistence", "TA0003", "T1053"),
}

TACTIC_FALLBACKS = {
    "rootkit": ("persistence", "TA0003", "T1547"),
    "honeypot": ("initial_access", "TA0001", "T1190"),
    "login": ("initial_access", "TA0001", "T1078"),
    "auth": ("initial_access", "TA0001", "T1078"),
    "network": ("reconnaissance", "TA0043", "T1046"),
    "flow": ("reconnaissance", "TA0043", "T1046"),
    "docker": ("execution", "TA0002", "T1610"),
}


def classify_phase(command: str, action_name: str, tool: str, raw_data: str) -> tuple[str, str, str]:
    """Return the heuristic (attack phase, MITRE tactic ID, technique ID)."""
    text = f"{command} {action_name} {tool}".lower()
    raw = raw_data.lower()

    if action_name in ACTION_PHASES:
        return ACTION_PHASES[action_name]
    if action_name == "session":
        for marker, result in (
            ("sshd", ("lateral_movement", "TA0008", "T1021")),
            ("cron", ("persistence", "TA0003", "T1053")),
            ("sudo", ("privilege_escalation", "TA0004", "T1548")),
        ):
            if marker in raw:
                return result
    if action_name == "ids_alert":
        return ("lateral_movement", "TA0008", "T1021") if "ssh" in raw else (
            "discovery", "TA0007", "T1046"
        )
    if action_name == "http_traffic":
        return ("execution", "TA0002", "T1190") if any(
            marker in raw for marker in ("tomcatwar", "cmd=", "webshell")
        ) else ("initial_access", "TA0001", "T1190")
    if action_name == "sensor_packet":
        if any(marker in raw_data for marker in ("122.10.11.101", "122.10.11.102", "114.0.194.2", "114.231.10.3")):
            return "command_and_control", "TA0011", "T1071"
        if "sec-workstation" in raw:
            return "discovery", "TA0007", "T1046"
        if "payload" in raw and ("username" in raw or "password" in raw):
            return "credential_access", "TA0006", "T1110"
        if "rtriggerd_query" in raw or "attack_status" in raw:
            return "command_and_control", "TA0011", "T1071"
    if action_name == "kernel_event":
        if "rootkit" in raw:
            return "persistence", "TA0003", "T1547"
        if "promiscuous" in raw:
            return "collection", "TA0009", "T1040"
    if action_name == "syslog_event" and "runevents" in raw:
        return "command_and_control", "TA0011", "T1071"

    for pattern, phase, tactic, technique in PHASE_RULES:
        if re.search(pattern, text, re.IGNORECASE):
            return phase, tactic, technique
    for keyword, result in TACTIC_FALLBACKS.items():
        if keyword in text:
            return result
    return "unknown", "", ""


def availability_code(event_count: int, generated_count: int = 0) -> int:
    """Return 0 absent, 1 raw present, or 2 generated/mixed present."""
    if int(event_count or 0) <= 0:
        return 0
    return 2 if int(generated_count or 0) > 0 else 1


def _action_name_for_row(row: dict[str, Any]) -> str:
    if row.get("action_name"):
        return str(row["action_name"])
    event_type = str(row.get("event_type") or "")
    source_type = str(row.get("source_type") or "")
    if source_type == "zeek_suricata":
        event_type = str(row.get("suricata_event_type") or row.get("zeek_event_type") or event_type)
        source_type = "suricata_event" if row.get("suricata_event_type") else "zeek_" + event_type
    if source_type.startswith("suricata"):
        return {
            "alert": "ids_alert", "http": "http_traffic", "ssh": "suricata_ssh",
            "dns": "dns_query", "mdns": "dns_query", "fileinfo": "file_detected",
            "files": "file_detected", "flow": "flow", "stats": "ids_stats",
            "anomaly": "suricata_anomaly",
        }.get(event_type, f"suricata_{event_type}" if event_type else "suricata_event")
    if source_type.startswith("zeek_"):
        family = source_type.removeprefix("zeek_")
        return {
            "conn": "flow", "http": "http_request", "ssh": "ssh_session",
            "dns": "dns_query", "files": "file_detected", "notice": "ids_notice",
            "capture_loss": "capture_loss", "weird": "network_anomaly",
            "stats": "ids_stats", "telemetry": "system_telemetry",
        }.get(family, event_type or family)
    if source_type == "terminal_recording" and event_type == "terminal_command":
        return "terminal_command"
    if source_type == "uat" and event_type in {"ui_activity", "terminal_input"}:
        return "ui_activity" if event_type == "ui_activity" else "terminal_input"
    if source_type == "sensor_packet":
        return "sensor_packet"
    summary = " ".join(str(row.get(k) or "") for k in (
        "event_summary", "host_auth_message", "host_syslog_message", "terminal_text"
    )).lower()
    if source_type == "host_auth":
        if "command=" in summary and "sudo" in summary:
            return "sudo_execution"
        if "session opened" in summary or "session closed" in summary:
            return "session"
        if "failed" in summary and "sshd" in summary:
            return "failed_login"
        if "accepted" in summary and "sshd" in summary:
            return "login"
        if "useradd" in summary:
            return "user_created"
        if "password changed" in summary:
            return "password_changed"
        if "cron" in summary:
            return "cron_job"
    if source_type == "host_syslog" and "runevents" in summary:
        return "syslog_event"
    return event_type


def enrich_csv_row(row: dict[str, Any]) -> dict[str, Any]:
    """Apply heuristic labels only where source-supplied labels are empty."""
    if row.get("source_type") == "host_crontab":
        for key in ("attack_phase", "mitre_tactic", "mitre_technique"):
            if not row.get(key):
                row[key] = "unknown" if key == "attack_phase" else ""
        return row

    action_name = _action_name_for_row(row)
    source_type = str(row.get("source_type") or "")
    tool = str(row.get("tool") or (
        "suricata" if source_type.startswith("suricata") else
        "zeek" if source_type.startswith("zeek_") else
        "terminal" if source_type == "terminal_recording" else ""
    ))
    command = str(row.get("command") or row.get("typed_text") or "")
    raw_data = " ".join(str(row.get(key) or "") for key in (
        "event_summary", "terminal_text", "suricata_alert_signature",
        "suricata_alert_category", "zeek_notice_note", "zeek_notice_msg",
        "host_auth_message", "host_syslog_message", "sensor_packet_payload",
    ))
    inferred = classify_phase(command, action_name, tool, raw_data)
    for key, value in zip(("attack_phase", "mitre_tactic", "mitre_technique"), inferred):
        if not row.get(key):
            row[key] = value
    return row
