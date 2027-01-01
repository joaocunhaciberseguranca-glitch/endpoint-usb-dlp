# Contributing to `endpoint-usb-dlp`

Contributions, bug reports, and new YARA or validation rules are welcome via GitHub Issues and Pull Requests.

## Pull Request Process
1. Fork the repository and create a feature branch from `main`.
2. Add or update automated unit tests under `tests/` for every new detection or bug fix.
3. Run verification checks locally before opening a Pull Request:
   ```powershell
   python -m unittest discover -s tests -v
   python -m bandit -r dlp_usb_monitor.py -ll
   ```
4. Never commit real PII, real internal IP addresses, or credentials (use RFC 5737 placeholders and synthetic test fixtures).

## Requirements for Acceptable Contributions
- All automated tests in GitHub Actions CI (`Python 3.11–3.13`), Bandit SAST, and `aegis-open` white-box security checks must pass.
- Code and documentation must be written in English (Portuguese regulatory terms like `NIF`/`IBAN` are explained clearly).
- New functionality must include corresponding automated tests in `tests/`.
