"""MITRE ATT&CK technique mapping.

Each :class:`AttackPattern` is a small piece of metadata plus a list
of regex patterns that, if matched against the alert title, command
line, process, or file hash, indicate the technique was used.

Mapping is deterministic; an LLM may later refine it but cannot
introduce new techniques.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable


@dataclass(frozen=True)
class AttackPattern:
    technique_id: str
    name: str
    tactic: str
    patterns: tuple[str, ...]

    def to_dict(self) -> dict:
        return {"technique_id": self.technique_id, "name": self.name,
                "tactic": self.tactic}


# Curated subset of ATT&CK Enterprise.
ATTACK_LIBRARY: tuple[AttackPattern, ...] = (
    AttackPattern("T1059.001", "PowerShell", "Execution", (
        r"\bpowershell(\.exe)?\b",
        r"-enc(odedcommand)?\b",
        r"\bIEX\b", r"\bInvoke-Expression\b")),
    AttackPattern("T1059.003", "Windows Command Shell", "Execution", (
        r"\bcmd\.exe\b", r"\bconhost\.exe\b",
        r"\bcmd\.exe\s+/c\b")),
    AttackPattern("T1218.011", "Rundll32", "Defense Evasion", (
        r"\brundll32(\.exe)?\b",)),
    AttackPattern("T1218.005", "Mshta", "Defense Evasion", (
        r"\bmshta(\.exe)?\b",)),
    AttackPattern("T1003.001", "LSASS Memory Dump",
                  "Credential Access", (
        r"\blsass\.exe\b", r"\bprocdump\b",
        r"comsvcs\.dll,?\s*MiniDump", r"\bsekurlsa::logonpasswords\b")),
    AttackPattern("T1110", "Brute Force", "Credential Access", (
        r"\bfailed (logon|login|authentication)\b",
        r"\bmany failed\b", r"\bpassword spray\b")),
    AttackPattern("T1021.001", "Remote Desktop Protocol",
                  "Lateral Movement", (
        r"\bRDP\b", r"\b3389\b",
        r"\bRemote Desktop\b", r"\bmstsc\.exe\b")),
    AttackPattern("T1021.002", "SMB/Windows Admin Shares",
                  "Lateral Movement", (
        r"\\\\[A-Za-z0-9_.\-]+\\(C\$|ADMIN\$|IPC\$)",
        r"\bnet use\b", r"\bpsexec\b")),
    AttackPattern("T1486", "Data Encrypted for Impact", "Impact", (
        r"\bransom(ware)?\b", r"\b\.encrypted\b", r"\b\.locky\b",
        r"\b\.wannacry\b", r"\bvssadmin\s+delete\s+shadows\b")),
    AttackPattern("T1190", "Exploit Public-Facing Application",
                  "Initial Access", (
        r"\b(SQLi|XSS|CSRF|SSRF)\b",
        r"\b(?:exploit|cve)-?\d+", r"\b/wp-admin\b",
        r"\bjndi:ldap://")),
    AttackPattern("T1055", "Process Injection", "Defense Evasion", (
        r"\bCreateRemoteThread\b", r"\bSetWindowsHookEx\b",
        r"\bWriteProcessMemory\b")),
    AttackPattern("T1547.001",
                  "Registry Run Keys / Startup Folder",
                  "Persistence", (
        r"HKCU\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion"
        r"\\\\Run",
        r"HKLM\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion"
        r"\\\\Run",
        r"\\Startup\\")),
    AttackPattern("T1071.001", "Web Protocols", "Command and Control", (
        r"\b(http|https)://[^\s]+\.(top|xyz|click|tk|ml|ga|cf)\b",
        r"\bUser-Agent:\s*Mozilla/4\.\d\b")),
    AttackPattern("T1568.002", "DGA Domain", "Command and Control", (
        r"\b[a-z]{12,}\.(com|net|org)\b",)),
    AttackPattern("T1105", "Ingress Tool Transfer",
                  "Command and Control", (
        r"\bcertutil(\.exe)?\s+-urlcache\b",
        r"\bbitsadmin\b", r"\bcurl\s+-O\b", r"\bwget\s+http\b")),
    AttackPattern("T1078", "Valid Accounts", "Defense Evasion", (
        r"\bsuccessful login from\b",
        r"\bimpossible travel\b")),
)


@dataclass
class AttackMapper:
    library: tuple[AttackPattern, ...] = field(
        default_factory=lambda: ATTACK_LIBRARY)

    def __post_init__(self):
        self._compiled = [
            (p, [re.compile(rx, re.IGNORECASE) for rx in p.patterns])
            for p in self.library
        ]

    def map_text(self, text: str) -> list[AttackPattern]:
        if not text:
            return []
        out: list[AttackPattern] = []
        for pat, rxs in self._compiled:
            for rx in rxs:
                if rx.search(text):
                    out.append(pat)
                    break
        return out

    def map_alert(self, alert) -> list[AttackPattern]:
        text = " ".join(filter(None, (
            alert.title, alert.process, alert.command_line,
            alert.domain)))
        return self.map_text(text)

    def map_incident(self, incident) -> list[str]:
        seen = []
        for a in incident.alerts:
            for pat in self.map_alert(a):
                if pat.technique_id not in seen:
                    seen.append(pat.technique_id)
        incident.techniques = seen
        return seen
