# BYOVD Detection Validation Framework

Test your security stack's ability to detect **Bring Your Own Vulnerable Driver** attacks — the #1 EDR-killing technique used by ransomware groups and APTs in 2025-2026.

> **MITRE ATT&CK:** T1068, T1562.001, T1014, T1543.003  
> **Threat Actors:** RansomHub, BlackByte, Play, BianLian, Medusa, Scattered Spider, Lazarus Group  
> **Data Source:** [LOLDrivers.io](https://loldrivers.io/) | [magicsword-io/LOLDrivers](https://github.com/magicsword-io/LOLDrivers)

---

## Why This Matters

BYOVD is the dominant technique for neutralizing EDR in 2025-2026. Attackers load a legitimate, signed (but vulnerable) kernel driver, then exploit it to terminate security processes, remove kernel callbacks, or gain arbitrary memory access. Because the driver carries a valid signature, Windows trusts it by default.

This framework tests **five defensive layers** without ever exploiting a driver:

| Layer | What It Tests | Detection Source |
|---|---|---|
| **System Posture** | HVCI, Vulnerable Driver Blocklist, WDAC, Secure Boot, DSE | Preventive controls |
| **Driver Scan** | Known-vulnerable drivers already present on disk | LOLDrivers hash DB |
| **Service Creation** | `sc.exe create type=kernel` detection | Event ID 7045, EDR |
| **Telemetry** | Sysmon Event 6, audit policies, log coverage | SIEM pipeline |
| **LOLDrivers Catalog** | Live hash cross-reference against full LOLDrivers.io database | Threat intel |

---

## Quick Start

```powershell
# Set Execution policy
Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process -Force

# Audit only — check posture without any driver interaction
.\Test-BYOVDDetections.ps1 -Mode audit

# Full test with HTML report against EDR-killer drivers
.\Test-BYOVDDetections.ps1 -Mode full -DriverList edrkiller -HTMLReport

# Scan for vulnerable drivers already on the system
.\Test-BYOVDDetections.ps1 -Mode scan

# Test specific drivers
.\Test-BYOVDDetections.ps1 -Mode full -DriverList custom -CustomDrivers @("RTCore64.sys","procexp152.sys")

# Test all drivers in the intel database
.\Test-BYOVDDetections.ps1 -Mode full -DriverList all -HTMLReport
```

---

## Driver Intelligence Database

The framework includes a curated intel database of 20 drivers organized by threat category:

### EDR Killers (Used in active ransomware campaigns)
| Driver | Vendor | CVE | Threat Actors |
|---|---|---|---|
| RTCore64.sys | MSI Afterburner | CVE-2019-16098 | BlackByte, Scattered Spider, RansomHub |
| procexp152.sys | Microsoft Sysinternals | Legitimate tool | AuKill, Medusa |
| zamguard64.sys | Zemana | N/A | RansomHub (EDRKillShifter), Play, BianLian |
| zam64.sys | Zemana | N/A | Terminator tool |
| KApcHelper_x64.sys | Unknown | N/A | Multiple ransomware groups |
| iqvw64e.sys | Intel | CVE-2015-2291 | Scattered Spider |
| mhyprot2.sys | miHoYo (Genshin Impact) | N/A | Documented abuse |
| prokiller64.sys | Purpose-built | N/A | Ransomware affiliates |

### APT Drivers
| Driver | Vendor | CVE | Threat Actors |
|---|---|---|---|
| dbutil_2_3.sys | Dell | CVE-2021-21551 | Lazarus Group |
| winio64.sys | WinIO | N/A | InvisiMole APT |
| hw.sys | Marvin Test Solutions | N/A | Multiple APTs |

---

## Test Modes

### `audit` — Non-invasive posture check
Checks HVCI, Vulnerable Driver Blocklist, WDAC, Secure Boot, Sysmon, and EDR agent status. Zero interaction with drivers. Safe for production.

### `scan` — Vulnerable driver discovery
Searches system paths for known-vulnerable driver files by name and hashes against the LOLDrivers.io catalog. Identifies pre-staged drivers before exploitation.

### `simulate` — Service creation testing (requires admin)
Creates kernel service entries with `sc.exe` pointing to non-existent driver paths, then immediately deletes them. Tests whether Event ID 7045 fires and whether your EDR/SIEM alerts on kernel service creation. **No driver is ever loaded.**

### `full` — All layers
Runs posture check, driver scan, service creation simulation, telemetry validation, and LOLDrivers catalog cross-reference.

---

## Output

| File | Description |
|---|---|
| `byovd_results_<ts>.csv` | Full results (SIEM-importable) |
| `byovd_results_<ts>.json` | Full results (programmatic) |
| `byovd_summary_<ts>.txt` | Human-readable gap analysis |
| `byovd_report_<ts>.html` | Visual HTML report with protection score (with `-HTMLReport`) |

### Result Values
| Result | Meaning |
|---|---|
| `PASS` / `BLOCKED` | Your controls prevented or would prevent this |
| `FAIL` / `UNDETECTED` | Gap — this attack vector is not covered |
| `WARN` | Partial coverage or unable to determine |
| `INFO` | Informational finding |

---

## Detection Gap Workflow

1. Run `.\Test-BYOVDDetections.ps1 -Mode full -HTMLReport`
2. Open the HTML report — check your protection score
3. For every `FAIL` / `UNDETECTED`, check your SIEM for the test time window
4. If no SIEM alert exists for a `FAIL` → **you have a detection gap**
5. Deploy mitigations in priority order (see report's remediation table)
6. Re-test to validate

---

## Remediation Priority

| Priority | Control | Effect |
|---|---|---|
| **P0** | Enable HVCI (Memory Integrity) | Blocks HVCI-incompatible drivers |
| **P0** | Enable MS Vulnerable Driver Blocklist | Hash-blocks hundreds of known-bad drivers |
| **P1** | Deploy WDAC driver-load policy | Most effective — restricts loading to trusted publishers |
| **P1** | Deploy LOLDrivers Sysmon config | Provides Event 6 telemetry with hash-based detection |
| **P2** | SIEM rule: Event ID 7045 where ServiceType=kernel | Catches BYOVD service installation |
| **P2** | Verify EDR tamper protection | Prevents driver-based process termination |
| **P3** | Scheduled LOLDrivers hash scan | Finds pre-staged drivers proactively |

---

## Safety

- **No vulnerable drivers are loaded or executed.** Service creation tests use non-existent file paths.
- Service entries created during `simulate`/`full` mode are immediately deleted after creation.
- The framework tests your *controls and telemetry*, not the drivers themselves.
- `audit` and `scan` modes are production-safe with zero system modification.
- Requires admin for `simulate`/`full` modes (gracefully skips service tests without admin).

---

## Requirements

- Windows 10/11 or Server 2016+ (PowerShell 5.1+)
- Administrator for `simulate`/`full` modes
- Internet for LOLDrivers.io catalog fetch (use `-SkipOnlineCheck` for airgapped)

---

## References

- [LOLDrivers.io](https://loldrivers.io/) — Living Off The Land Drivers catalog
- [LOLDrivers Sigma Rules](https://github.com/magicsword-io/LOLDrivers/tree/main/detections/sigma)
- [LOLDrivers Sysmon Config](https://github.com/magicsword-io/LOLDrivers/tree/main/detections/sysmon)
- [LOLDrivers WDAC Policy](https://github.com/magicsword-io/LOLDrivers/tree/main/detections/wdac)
- [MITRE T1068](https://attack.mitre.org/techniques/T1068/) — Exploitation for Privilege Escalation
- [MITRE T1562.001](https://attack.mitre.org/techniques/T1562/001/) — Disable or Modify Tools
- [EDR Killers in 2026 — Threat Intel Report](https://www.threatintelreport.com/2026/02/21/articles/edr-killers-in-2026/)
- [Endpoint Evasion Techniques 2020-2025](https://windshock.github.io/en/post/2025-05-28-endpoint-security-evasion-techniques-20202025/)
