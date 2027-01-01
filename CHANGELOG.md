# Changelog

All notable changes to `endpoint-usb-dlp` are documented following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2027-01-01
### Added
- Windows removable USB drive detection (`ctypes`) and filesystem monitoring (`watchdog`) with plain-text & Excel (`.xlsx`/`.xls`) inspection (`openpyxl`).
- False-positive reduction via official Portuguese NIF/NIPC (`mod-11`) and PT IBAN (`mod-97`) checksum validation plus classification keywords and companion YARA rules (`rules/dlp_rules.yar`).
- Local quarantine (`C:\DLP\quarantine`) and immediate-flushed NDJSON telemetry (`C:\DLP\logs\dlp_events.json`) compatible with Wazuh SIEM (`ossec.conf`) and `aegis-open ndr`.
- Cross-platform automated unit tests (`5/5` passing across Python 3.11–3.13), Bandit SAST, and `aegis-open` white-box SARIF CI gate.
- Governance documentation (`SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, MIT `LICENSE`).
