# Detection Logic Templates

Pseudocode detection templates derived from empirical artefact patterns observed during the
adversary emulation. These are **not deployable rules** — they are structured starting points
for detection engineers to adapt to their SIEM platform and tune against their environment.

---

## Detection 1: Suspicious LaunchAgent Creation (T1543.001)

```
event_source: "macOS_FileSystem"
operation: (CREATE, WRITE, RENAME)
file_path: (/Library/LaunchAgents/*, ~/Library/LaunchAgents/*)
file_extension: ".plist"
NOT file_path contains (/Adobe/, /Microsoft/, /Jamf/, /Google/)
join with process_events on hostname, time_window(5m)
where process_events.process_path contains (/tmp/, /Downloads/, /Users/*/Desktop/)
output: "Suspicious LaunchAgent creation detected" | severity: HIGH
```

---

## Detection 2: TCC Database Access (T1548)

```
event_source: "macOS_UnifiedLogging"
process: (sqlite3, sqlite, defaults)
command_line: "*TCC.db*"
NOT command_line contains (/System/Library/, com.apple.*)
process_parent NOT IN (launchd, kernel_task, SystemUIServer)
output: "Potential TCC database manipulation detected" | severity: HIGH
```

---

## Detection 3: Quarantine Bypass Followed by Execution (T1564.014 + T1204.002)

```
let xattr_events = (
  event_source: "macOS_UnifiedLogging"
  process: "xattr" | command_line: "*-c*" | target_file: file_path
);
let exec_events = (
  event_source: "macOS_UnifiedLogging"
  event_type: "process_execution" | process_path: file_path
);
join (xattr_events, exec_events) on hostname, file_path
where exec_events.timestamp > xattr_events.timestamp AND time_diff < 300
output: "Quarantine bypass followed by execution" | severity: HIGH
```

---

## Detection 4: Keychain Enumeration from Suspicious Context (T1555.001)

```
event_source: "macOS_UnifiedLogging"
process: "security"
command_line: (*dump-keychain*, *list-keychains*, *find-generic-password*)
NOT parent_process IN (/usr/bin/sudo, /bin/bash, /bin/zsh)
lookup download_events where hostname = hostname AND time_window(1h)
where download_events.source_url contains (temp, anonymous)
output: "Suspicious keychain enumeration detected" | severity: HIGH
```

---

*Source: Easthorpe, D. (2026). Cross-Platform Adversary Emulation [Bachelor's Thesis]. IU International University of Applied Sciences.*
