# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `1.0.x` (`main`) | Yes |

## Reporting a Vulnerability (Coordinated Vulnerability Disclosure)

Please **do not** disclose security vulnerabilities in public GitHub issues.

1. Use **GitHub Private Vulnerability Reporting** on this repository (`Security` tab -> `Report a vulnerability`):
   https://github.com/joaocunhaciberseguranca-glitch/endpoint-usb-dlp/security/advisories/new
2. Include the affected file, reproduction steps, and impact assessment.

### Response Targets
- **Initial acknowledgement:** within **72 hours**
- **Triage & fix timeline:** critical/high issues prioritized within **14 days**; medium/low within **60 days**

## Security Architecture Notes
- **Local-Only Operation:** `dlp_usb_monitor.py` never initiates outbound network connections; it writes local NDJSON events for an installed Wazuh agent.
- **False-Positive Reduction:** Validates Portuguese NIF (`mod-11`) and PT IBAN (`mod-97`) check digits before triggering quarantine.
- **Placeholder Discipline:** `ossec.conf` uses RFC 5737 documentation IP placeholders (`192.0.2.10`) — never production addresses or credentials.
- **Honest Scope:** Prototype for educational/lab environments; not a drop-in replacement for certified enterprise Endpoint DLP suites.
