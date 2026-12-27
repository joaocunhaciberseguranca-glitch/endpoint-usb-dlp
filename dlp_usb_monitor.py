#!/usr/bin/env python3
"""Endpoint USB DLP Monitor (Prototype) — Windows + Wazuh JSON Telemetry.

Detects removable drives (USB), inspects newly copied text/Excel files for
Portuguese NIF (mod-11 validated), PT IBAN (mod-97 validated), and sensitive
keywords, quarantines matching files, and writes structured NDJSON events for
Wazuh agent ingestion (C:\\DLP\\logs\\dlp_events.json).
"""

from __future__ import annotations

import ctypes
import getpass
import json
import os
import re
import shutil
import time
from pathlib import Path
from typing import Any

# ============================================================
# CONFIGURACOES
# ============================================================
BASE_DIR = Path(os.environ.get("DLP_BASE_DIR", r"C:\DLP"))
LOG_DIR = BASE_DIR / "logs"
QUARANTINE_DIR = BASE_DIR / "quarantine"
LOG_FILE = LOG_DIR / "dlp_events.json"

DRIVE_REMOVABLE = 2

NIF_RE = re.compile(r"\b([1-9][0-9]{8})\b")
IBAN_PT_RE = re.compile(r"\b(PT50(?:\s?[0-9]{4}){5}\s?[0-9])\b", re.IGNORECASE)
KEYWORD_RE = re.compile(r"\b(confidencial|secreto)\b", re.IGNORECASE)


# ============================================================
# VALIDACOES (REDUCAO DE FALSOS POSITIVOS)
# ============================================================
def is_valid_pt_nif(nif: str) -> bool:
    """Validate Portuguese NIF/NIPC using official mod-11 check digit."""
    if not re.fullmatch(r"[1-9]\d{8}", nif):
        return False
    digits = [int(c) for c in nif]
    total = sum(d * (9 - i) for i, d in enumerate(digits[:8]))
    rem = total % 11
    check = 0 if rem < 2 else 11 - rem
    return digits[8] == check


def is_valid_pt_iban(iban_raw: str) -> bool:
    """Validate PT IBAN using ISO 13616 mod-97 checksum."""
    iban = re.sub(r"\s+", "", iban_raw).upper()
    if len(iban) != 25 or not iban.startswith("PT50") or not iban[2:].isdigit():
        return False
    rearranged = iban[4:] + iban[:4]
    numeric = "".join(str(ord(c) - 55) if c.isalpha() else c for c in rearranged)
    return int(numeric) % 97 == 1


def detect_sensitive_rules(content: str) -> list[str]:
    """Return list of triggered DLP rule names for the given text content."""
    matches: list[str] = []
    if any(is_valid_pt_nif(m.group(1)) for m in NIF_RE.finditer(content)):
        matches.append("PortugueseNIF")
    if any(is_valid_pt_iban(m.group(1)) for m in IBAN_PT_RE.finditer(content)):
        matches.append("IBAN_PT")
    if KEYWORD_RE.search(content):
        matches.append("SensitiveKeyword")
    return matches


# ============================================================
# FUNCOES AUXILIARES (WINDOWS + LOGGING)
# ============================================================
def get_removable_drives() -> list[str]:
    """Return active removable (USB) drive letters on Windows."""
    if os.name != "nt":
        return []
    drives: list[str] = []
    bitmask = ctypes.windll.kernel32.GetLogicalDrives()
    for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        if bitmask & 1:
            drive_path = f"{letter}:\\"
            if ctypes.windll.kernel32.GetDriveTypeW(drive_path) == DRIVE_REMOVABLE:
                drives.append(drive_path)
        bitmask >>= 1
    return drives


def extract_text(file_path: str) -> str:
    """Read text content from plain text or Excel (.xlsx/.xls) files."""
    time.sleep(0.5)
    if not os.path.exists(file_path):
        return ""

    _, ext = os.path.splitext(file_path.lower())
    if ext in {".xlsx", ".xls"}:
        try:
            import openpyxl

            wb = openpyxl.load_workbook(file_path, data_only=True, read_only=True)
            lines = []
            for sheet in wb.sheetnames:
                for row in wb[sheet].iter_rows(values_only=True):
                    row_str = " ".join(str(c) for c in row if c is not None)
                    if row_str.strip():
                        lines.append(row_str)
            wb.close()
            return "\n".join(lines)
        except Exception:
            pass

    try:
        with open(file_path, encoding="utf-8", errors="ignore") as f:
            return f.read()
    except OSError:
        return ""


def write_log(event_data: dict[str, Any]) -> None:
    """Append NDJSON event with immediate flush for Wazuh agent ingestion."""
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(event_data, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())
        print("\n[+ REGISTO WAZUH] Evento gerado:")
        print(json.dumps(event_data, indent=2, ensure_ascii=False))
    except OSError as exc:
        print(f"[-] Erro ao escrever log JSON: {exc}")


# ============================================================
# MONITORIZACAO USB (WATCHDOG)
# ============================================================
def run_monitor() -> None:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer

    LOG_DIR.mkdir(parents=True, exist_ok=True)
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)

    class USBFileHandler(FileSystemEventHandler):
        def __init__(self, drive_letter: str) -> None:
            super().__init__()
            self.drive_letter = drive_letter

        def process(self, file_path: str) -> None:
            filename = os.path.basename(file_path)
            if os.path.isdir(file_path) or filename.startswith("~$") or filename.endswith(".tmp"):
                return

            print(f"[*] Ficheiro detetado na USB ({self.drive_letter}): {filename}")
            content = extract_text(file_path)
            if not content:
                return

            matches = detect_sensitive_rules(content)
            if not matches:
                return

            print("[!] ALERTA: Conteudo sensivel detetado em copia para USB.")
            action_taken = "quarantined"
            error_msg = None
            dest_file = QUARANTINE_DIR / filename
            try:
                if dest_file.exists():
                    dest_file.unlink()
                shutil.move(file_path, str(dest_file))
                print(f"[BLOQUEADO] Movido para quarentena: {dest_file}")
            except OSError as exc:
                action_taken = "quarantine_failed"
                error_msg = str(exc)
                print(f"[-] Erro ao mover ficheiro para quarentena: {exc}")

            event_data: dict[str, Any] = {
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "event": "usb_copy",
                "severity": "high",
                "file": filename,
                "destination_path": file_path,
                "drive": self.drive_letter,
                "user": getpass.getuser(),
                "matches": matches,
                "action_taken": action_taken,
            }
            if error_msg:
                event_data["error"] = error_msg
            write_log(event_data)

        def on_created(self, event) -> None:
            if not event.is_directory:
                self.process(event.src_path)

        def on_moved(self, event) -> None:
            if not event.is_directory:
                self.process(event.dest_path)

    print("=" * 65)
    print("      DLP AGENT - MONITORIZACAO DE DISPOSITIVOS USB")
    print("=" * 65)
    print(f"[*] Logs JSON (Wazuh): {LOG_FILE}")
    print(f"[*] Quarentena:        {QUARANTINE_DIR}\n")

    observers: dict[str, Any] = {}
    known_drives: set[str] = set()
    try:
        while True:
            current_drives = set(get_removable_drives())

            for drive in current_drives - known_drives:
                print(f"[+] USB CONETADO: {drive}")
                write_log({
                    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                    "event": "usb_connected",
                    "drive": drive,
                    "severity": "medium",
                    "user": getpass.getuser(),
                })
                obs = Observer()
                obs.schedule(USBFileHandler(drive), path=drive, recursive=True)
                obs.start()
                observers[drive] = obs

            for drive in known_drives - current_drives:
                print(f"[-] USB DESCONETADO: {drive}")
                write_log({
                    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                    "event": "usb_disconnected",
                    "drive": drive,
                    "severity": "low",
                    "user": getpass.getuser(),
                })
                if drive in observers:
                    observers[drive].stop()
                    observers[drive].join()
                    del observers[drive]

            known_drives = current_drives
            time.sleep(2)
    except KeyboardInterrupt:
        print("\n[*] A encerrar monitorizacao...")
        for obs in observers.values():
            obs.stop()
            obs.join()


if __name__ == "__main__":
    run_monitor()
