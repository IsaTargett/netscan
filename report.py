"""report.py - build the text report, ask where to save it, and write it to disk."""

import os
from datetime import datetime

from tabulate import tabulate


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


def default_filename():
    return f"netscan_report_{datetime.now():%Y%m%d_%H%M%S}.txt"


def ask_save_path():
    """
    Show a "Save As" dialog. Returns the chosen path, or None if the user cancelled.
    If tkinter or a display isn't available (e.g. over SSH), ask in the terminal instead.
    """
    name = default_filename()
    try:
        import tkinter as tk
        from tkinter import filedialog

        root = tk.Tk()
        root.withdraw()                      # hide the empty main window
        root.attributes("-topmost", True)    # make sure the dialog isn't hidden behind other windows
        path = filedialog.asksaveasfilename(
            title="Save scan report",
            initialfile=name,
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
        )
        root.destroy()
        return path or None
    except Exception:  # tkinter missing, or no display available
        print("(No file dialog available here - type a path instead.)")
        try:
            typed = input(f"Save report as [{name}]: ").strip()
        except EOFError:
            typed = ""
        return typed or name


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
