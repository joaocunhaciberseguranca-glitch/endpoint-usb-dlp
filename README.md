# `endpoint-usb-dlp` — Windows USB DLP Monitor & Wazuh NDJSON Telemetry (`v1.0.0`)

[![CI](https://github.com/joaocunhaciberseguranca-glitch/endpoint-usb-dlp/actions/workflows/ci.yml/badge.svg)](https://github.com/joaocunhaciberseguranca-glitch/endpoint-usb-dlp/actions/workflows/ci.yml)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/19137/badge)](https://www.bestpractices.dev/projects/19137)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

> **Governance & Docs:** [SECURITY.md](./SECURITY.md) · [CHANGELOG.md](./CHANGELOG.md) · [CONTRIBUTING.md](./CONTRIBUTING.md)

Lightweight **Endpoint USB DLP prototype** for Windows written in Python, emitting structured NDJSON security telemetry for **Wazuh SIEM** ingestion.

> **Disclaimer:** Educational/lab prototype. It is **not** a replacement for enterprise Endpoint DLP solutions, and does not by itself certify GDPR/NIS 2/ISO 27001 compliance.

## Features
- Detects removable (USB) drives on Windows via Win32 APIs (`ctypes`) and monitors newly copied/moved files via `watchdog`.
- Inspects plain-text and Excel (`.xlsx`/`.xls` via `openpyxl`) files.
- Reduces false positives by validating:
  - **Portuguese NIF/NIPC** official `mod-11` check digit.
  - **Portuguese IBAN (`PT50`)** ISO 13616 `mod-97` checksum.
  - Classification keywords (`Confidencial`, `Secreto`).
- Moves matching files to local quarantine (`C:\DLP\quarantine`) and records `quarantined` vs `quarantine_failed` accurately.
- Writes immediate-flushed NDJSON events to `C:\DLP\logs\dlp_events.json` aligned with `ossec.conf`.
- Includes companion YARA rules (`rules/dlp_rules.yar`).

## Setup & Usage (Windows)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install watchdog openpyxl
python dlp_usb_monitor.py
```

## Run Unit Tests (cross-platform, no USB drive required)
```powershell
python -m unittest discover -s tests -v
```

## Wazuh Agent Integration
Copy the `<localfile>` blocks from `ossec.conf` into your Windows Wazuh agent configuration and replace `192.0.2.10` (RFC 5737 placeholder) with your Wazuh Manager IP.

## Part of the Aegis Open-Source Cyber Defense Suite
- **[aegis-open](https://github.com/joaocunhaciberseguranca-glitch/aegis-open):** Ingest `dlp_events.json` natively into `aegis-open ndr` to correlate USB exfiltration alerts with Suricata and Wazuh kill-chains (`python -m aegis_open.cli ndr --input dlp_events.json eve.json`). `aegis-open` also audits this repository automatically in CI.
- **[soc-shield](https://github.com/joaocunhaciberseguranca-glitch/soc-shield):** Pseudonymize DLP NDJSON logs offline before external LLM review.
- **[sysmon-wazuh-lab](https://github.com/joaocunhaciberseguranca-glitch/sysmon-wazuh-lab)** & **[aegis-ioc-portal](https://github.com/joaocunhaciberseguranca-glitch/aegis-ioc-portal):** Companion endpoint telemetry and firewall blocking portals.
