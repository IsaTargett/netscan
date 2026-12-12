"""report.py - build the text report, ask where to save it, and write it to disk."""

import os
import re
import subprocess
from datetime import datetime

from tabulate import tabulate

# Default folder for auto-saved reports: "<project dir>/scan reports".
# Based on this file's own location, so it's the same folder no matter what
# directory you happen to run the tool from (e.g. under sudo).
DEFAULT_REPORTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scan reports")


def build_report(hosts, subnet, method_note, ports_checked):
    """
    hosts: list of dicts with keys ip, mac, vendor, hostname, ports
           (ports is None when port scanning was skipped).
    Returns the whole report as one string.
    """
    scanned = ports_checked is not None
    headers = ["IP", "MAC", "Vendor", "Hostname"] + (["Open Ports"] if scanned else [])

    rows = []
    for host in hosts:
        row = [host["ip"], host["mac"], host["vendor"], host["hostname"]]
        if scanned:
            row.append(", ".join(str(p) for p in host["ports"]) or "-")
        rows.append(row)

    lines = [
        "NETWORK SCAN REPORT",
        "=" * 60,
        f"Scan date  : {datetime.now():%Y-%m-%d %H:%M:%S}",
        f"Subnet     : {subnet}",
        f"Hosts found: {len(hosts)}",
        f"Discovery  : {method_note}",
        f"Ports      : {len(ports_checked)} checked ({', '.join(map(str, ports_checked))})" if scanned
        else "Ports      : not scanned (--no-ports)",
        "=" * 60,
        "",
        tabulate(rows, headers=headers, tablefmt="grid"),
        "",
        "('-' means not available, e.g. no hostname or no open ports found.)",
    ]
    return "\n".join(lines) + "\n"


def get_ssid():
    """
    Return the name of the Wi-Fi network we're connected to (Linux).
    Returns 'Network' if we're on Ethernet or the lookup fails.
    """
    # Method 1: iwgetid prints just the SSID (and nothing if not on Wi-Fi).
    try:
        out = subprocess.run(["iwgetid", "-r"], capture_output=True, text=True, timeout=5).stdout.strip()
        if out:
            return out
    except (OSError, subprocess.SubprocessError):
        pass  # iwgetid isn't installed - try nmcli instead

    # Method 2: nmcli lists Wi-Fi networks; the connected one starts with "yes:".
    try:
        out = subprocess.run(["nmcli", "-t", "-f", "active,ssid", "dev", "wifi"],
                             capture_output=True, text=True, timeout=5).stdout
        for line in out.splitlines():
            if line.startswith("yes:"):
                ssid = line[4:].replace("\\:", ":").strip()  # nmcli escapes ':' as '\:'
                if ssid:
                    return ssid
    except (OSError, subprocess.SubprocessError):
        pass

    return "Network"


def safe_name(text):
    """Make text safe for a filename: spaces become '_', odd characters are dropped."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", text.strip()).strip("._")
    return cleaned or "Network"


def default_filename():
    """e.g. MyWiFi_2026-12-12_1409.txt  (Wi-Fi name + date + time; always ends in .txt)"""
    return f"{safe_name(get_ssid())}_{datetime.now():%Y-%m-%d_%H%M}.txt"


def _unique_path(path):
    """If the file already exists, add _2, _3... so we never overwrite an old report."""
    base, ext = os.path.splitext(path)
    candidate, n = path, 2
    while os.path.exists(candidate):
        candidate = f"{base}_{n}{ext}"
        n += 1
    return candidate


def resolve_save_path(user_input, filename):
    """
    Turn whatever the user gave us into a full file path:
      - a folder (existing, or ending in '/')  -> folder + auto-generated filename
      - a filename or file path                -> kept, but '.txt' is added if missing
      - nothing / empty                        -> DEFAULT_REPORTS_DIR + auto-generated filename
                                                   (created automatically if it doesn't exist yet)
    """
    text = (user_input or "").strip().strip("\"'")  # drop quotes if the path was pasted with them
    text = os.path.expanduser(text)

    if not text:
        return _unique_path(os.path.join(DEFAULT_REPORTS_DIR, filename))

    if os.path.isdir(text) or text.endswith(("/", os.sep)):
        return _unique_path(os.path.join(text, filename))

    if not text.lower().endswith(".txt"):
        text += ".txt"
    return text


def ask_save_path():
    """
    Ask the user for a FOLDER to save into (the filename is generated for them).
    Returns the full file path. If the user cancels the dialog, or presses enter
    without typing anything, the report is saved into DEFAULT_REPORTS_DIR
    ("scan reports" inside the project folder) instead of being discarded.
    If tkinter or a display isn't available (e.g. over SSH), ask in the terminal instead.
    """
    filename = default_filename()
    try:
        import tkinter as tk
        from tkinter import filedialog

        root = tk.Tk()
        root.withdraw()                      # hide the empty main window
        root.attributes("-topmost", True)    # make sure the dialog isn't hidden behind other windows
        folder = filedialog.askdirectory(title=f"Choose a folder to save {filename}")
        root.destroy()
        if not folder:
            print(f"No folder chosen - saving into the default '{DEFAULT_REPORTS_DIR}' folder.")
        return resolve_save_path(folder, filename)   # "" falls back to DEFAULT_REPORTS_DIR
    except Exception:  # tkinter missing, or no display available
        print("(No file dialog available here - type a path instead.)")
        print(f"Report name will be: {filename}")
        try:
            typed = input(f"Save in folder (or type a file name) [{DEFAULT_REPORTS_DIR}]: ")
        except EOFError:
            typed = ""
        return resolve_save_path(typed, filename)


def write_report(path, text):
    """Write the report to disk. Returns True on success, False (with a message) on failure."""
    try:
        path = os.path.abspath(os.path.expanduser(path))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"Report saved to: {path}")
        return True
    except OSError as err:
        print(f"Could not save the report: {err}")
        return False