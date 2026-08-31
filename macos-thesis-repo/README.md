# Cross-Platform Adversary Emulation: A Comparative MITRE ATT&CK Analysis of macOS and Windows Security

**Bachelor of Science — Cyber Security (FS-BACSE)**  
**IU International University of Applied Sciences | Submitted: March 2026 | Grade: 86% (Merit)**  
**Supervisor: Prof. Dr. Alexander Lawall**

---

## Overview

This thesis evaluates the effectiveness of macOS native security controls against realistic adversary
techniques and compares the results against a Windows baseline using the MITRE ATT&CK
framework as a shared behavioural reference.

The core finding: **macOS is not inherently resistant to common adversary techniques.** Ten of
twelve ATT&CK techniques achieved full or partial execution under default macOS configurations.
The gap between macOS and Windows security posture in enterprise environments is not primarily
architectural — it is a detection and telemetry investment gap that organisations can close if they
choose to.

---

## Problem Statement

Mixed Windows and macOS enterprise environments are increasingly common, yet empirical
evaluation of macOS security controls against realistic adversary behaviour remains limited.
Security teams often assume macOS requires less monitoring investment. This study tests that
assumption directly.

Four specific gaps informed the research:
- Whether common adversary techniques are feasible on default macOS configurations
- How effective SIP, Gatekeeper, and TCC are in practice
- What adversary activity looks like in macOS telemetry, and whether organisations can detect it
- How macOS defensive behaviour compares to Windows under equivalent conditions

---

## Methodology

**Design:** Comparative case study via adversary emulation — not penetration testing. The goal
was to execute predefined, threat-intelligence-derived techniques and observe what happens:
does the technique succeed, does a native control interfere, and does the activity leave
attributable telemetry?

**Threat actor anchor:** APT29 (Cozy Bear) — chosen for its extensively documented tradecraft,
cross-platform ATT&CK mappings, and alignment with realistic enterprise intrusion patterns.

**Evaluation dimensions (per technique):**
| Dimension | Scale |
|---|---|
| Execution Feasibility | 0 (Fail) / 1 (Partial) / 2 (Full) |
| Defensive Interference | None / Medium / High |
| Telemetry Visibility | Low / Medium / High |

**Lab environment:**

| Component | Configuration |
|---|---|
| Host | Apple MacBook Air (Apple Silicon ARM64) |
| Hypervisor | UTM 4.7.5 (Apple Virtualization Framework) |
| Target OS | macOS Tahoe 26.2 |
| Attacker OS | Kali Linux 2025.4 (ARM64) |
| Network | Host-only isolated lab — no external connectivity |
| Reset method | Clean baseline snapshot before each technique execution |

---

## ATT&CK Technique Set (Core 12)

| Tactic | Technique | Result (macOS) |
|---|---|---|
| Initial Access | T1566.001 — Phishing | ✅ Full |
| Execution | T1204.002 — User Execution | ✅ Full |
| Execution | T1059.004 — Unix Shell | ✅ Full |
| Persistence | T1543.001 — LaunchAgent | ⚠️ Partial |
| Privilege Escalation | T1548.003 — Sudo Caching | ✅ Full |
| Defence Evasion | T1553.005 — Subvert Trust Controls | ✅ Full |
| Defence Evasion | T1562.001 — Impair Defences | ❌ Blocked by SIP |
| Credential Access | T1555.003 — Browser Credentials | ❌ Blocked by TCC |
| Discovery | T1082 — System Information | ✅ Full |
| Discovery | T1057 — Process Discovery | ✅ Full |
| Collection | T1005 — Data from Local System | ✅ Full |
| Exfiltration | T1048.003 — Alternative Protocol | ✅ Full |

---

## Key Findings

### What macOS blocked
- **Defensive impairment (T1562.001):** SIP enforced at the kernel level — blocked outright,
  regardless of privilege level. Root access does not bypass SIP from a running session.
- **Browser credential access (T1555.003):** TCC enforced a privacy boundary that
  user-level and root-level access could not cross — produced clear denial artefacts in Unified
  Logging under `com.apple.TCC`.

### What succeeded
- **Phishing and user-executed delivery** worked with no defensive interference. Gatekeeper
  generates a warning, not a block — quarantine attribute removal via `xattr -cr` suppressed
  the dialog with a single command.
- **Privilege escalation** succeeded without exploiting any vulnerability. Default sudo timestamp
  caching (5-minute window) enabled root access through session timing alone.
- **Persistence via LaunchAgent** registered successfully. Execution failed due to launchd's
  minimal service context — an operational constraint, not a security control blocking it.
- **Discovery, collection, and exfiltration** produced zero defensive interference on both
  platforms. Neither macOS nor Windows can distinguish an attacker from an administrator
  running the same commands.

### The central finding
> macOS generated attributable local telemetry for every technique in this study — including
> both blocked attempts. The detection gap between macOS and Windows in most enterprises
> is not a logging capability gap. It is an **investment gap**: macOS Unified Logging is rich
> but not centralised by default. Organisations running mixed-platform environments without
> macOS SIEM ingestion have created a monitoring blind spot, not an architectural one.

---

## Cross-Platform Comparison Summary

| Area | macOS | Windows |
|---|---|---|
| Initial access | User-mediated; Gatekeeper friction | Automated scanning (Defender) earlier in chain |
| Post-exploitation | SIP/TCC create hard architectural limits | Prevention depends on configuration (Credential Guard, tamper protection) |
| Credential access | PBKDF2 hashes; more steps to weaponise | LSASS memory; pass-the-hash viable under baseline config |
| Persistence reliability | LaunchAgent context dependency | Windows service persistence more reliable |
| Telemetry maturity | Rich but local and query-driven | Standardised schemas; SIEM-ready by default |
| Detection ecosystem | Smaller macOS-specific rule set | Extensive community and vendor coverage |

---

## Practical Recommendations (Derived from Findings)

1. **Centralise macOS telemetry** — forward Unified Logging (priority subsystems:
   `com.apple.TCC`, `launchd`, `com.apple.securityd`, process execution records) to a SIEM.
   Tools: osquery, NXLog.

2. **Alert on LaunchAgent creation** — particularly `.plist` files written from unexpected
   directories (`/tmp/`, `/Downloads/`, `~/Desktop/`).

3. **Tighten sudo configuration** — reduce `timestamp_timeout` from the default 5 minutes;
   restrict which accounts have sudo access; monitor `sudo -s` invocations from anomalous
   parent processes.

4. **Treat Gatekeeper/TCC denial events as detection signals** — these are not noise; they
   are attributable artefacts that indicate something attempted access to protected resources.

5. **Verify SIP status fleet-wide** — any macOS endpoint with SIP disabled should be treated
   as a high-severity finding requiring immediate investigation.

6. **Validate detection coverage periodically** — run the core technique set quarterly (manually
   if needed) to confirm that collection and detection rules are still functioning. Detection rules
   degrade silently if never exercised.

---

## Tools Used

| Tool | Role |
|---|---|
| Kali Linux 2025.4 (ARM64) | Attacker platform |
| Metasploit Framework / msfvenom | Payload generation and listener |
| GoPhish | Phishing simulation and credential capture |
| Nmap | Network reconnaissance |
| Netcat | Reverse shell and data transfer |
| UTM 4.7.5 | Apple Silicon virtualisation |
| macOS Unified Logging (`log show`) | Telemetry collection and artefact review |
| Python 3 | Manual hash cracking script (PBKDF2) |

---

## Repository Contents

```
├── thesis/
│   └── Daiyaan_Easthorpe_Bachelors_Thesis_REDACTED.pdf   ← address page removed
├── appendix-b-artefacts/
│   └── [screenshots and terminal outputs from controlled lab]
├── detection-logic/
│   └── detection_templates.md    ← pseudocode templates derived from empirical findings
└── README.md
```

> **Dual-use note:** All techniques were executed in an isolated virtual lab using synthetic
> credentials. No external systems, live infrastructure, or real credentials were involved.
> Appendix B artefacts are included to support reproducibility of a defensive research study.

---

## Academic Context

- **Institution:** IU International University of Applied Sciences (Germany, online)
- **Programme:** BSc Cyber Security (FS-BACSE), 180 ECTS
- **Submission date:** 9 March 2026
- **Grade:** 86% (Merit)
- **Related work:** [APT29 Adversary Simulation — Windows](../apt29-adversary-simulation) ← companion repo

---

*Daiyaan Easthorpe | [LinkedIn](https://linkedin.com/in/yourprofile) | [GitHub](https://github.com/Daiyaan11)*
