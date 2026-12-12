#!/usr/bin/env python3
"""
netscan - a simple network scanner (learning project)

WHAT IT DOES
  Finds your current network automatically, discovers live hosts, and for each
  one shows IP, MAC, hardware vendor, hostname and open ports. Then it asks where
  to save a text report.

USAGE
  sudo python3 main.py                        # auto-detect subnet, scan, save report
  sudo python3 main.py --subnet 192.168.1.0/24
  sudo python3 main.py --ports 22,80,443,8000-8100
  sudo python3 main.py --timeout 0.5          # seconds per connection attempt
  sudo python3 main.py --output ~/Scans       # save into a folder (name auto-generated)
  sudo python3 main.py --output report        # or a file name (.txt added automatically)
  sudo python3 main.py --no-ports             # host discovery only
  python3 main.py --subnet 203.0.113.0/28 --i-have-permission   # skip public-range prompt
  sudo python3 main.py --silent --output ~/Scans   # quiet, throttled, non-interactive run

  ARP scanning needs root/Administrator (sudo on Linux/macOS, "Run as administrator"
  on Windows). Only scan networks you own or have written permission to scan.

  --silent / -s runs quietly for scripted/automated use: no progress bars, no
  status lines (just a fatal error or the final "Report saved to:" line), a
  throttled port scan to keep the network footprint low, and no interactive
  prompts. Because it skips prompts, scanning a PUBLIC range in --silent mode
  still requires --i-have-permission to be passed as well - silent mode never
  grants that permission for you.
"""

import argparse
import ipaddress
import sys

from discovery import (ScanError, choose_method, detect_local_network, discover_hosts,
                       is_admin, resolve_hostnames)
from portscan import DEFAULT_PORTS, parse_ports, scan_hosts
from report import (ask_save_path, build_report, default_filename, resolve_save_path,
                    write_report)
from vendor import lookup_vendor

METHOD_NOTES = {
    "arp": "ARP scan (Scapy)",
    "tcp-lan": "TCP probe + system ARP cache (Scapy not installed)",
    "tcp-remote": "TCP probe (not on local network, so no MAC addresses)",
}


def build_parser():
    p = argparse.ArgumentParser(description="Simple network scanner: hosts, MACs, vendors, hostnames, open ports.")
    p.add_argument("--subnet", help="subnet to scan, e.g. 192.168.1.0/24 (default: auto-detect)")
    p.add_argument("--ports", help="ports to scan, e.g. 22,80,443 or 8000-8100 (default: common ports)")
    p.add_argument("--timeout", type=float, default=0.8, help="seconds per connection attempt (default: 0.8)")
    p.add_argument("--output", help="save the report to this folder or file (skips the dialog); "
                                  "a folder gets an auto-generated name, and .txt is always added")
    p.add_argument("--no-ports", action="store_true", help="host discovery only, skip port scanning")
    p.add_argument("--i-have-permission", action="store_true",
                   help="skip the confirmation prompt for public IP ranges (you MUST have permission)")
    p.add_argument("-s", "--silent", action="store_true",
                   help="quiet, throttled, non-interactive run: no progress bars or status lines, "
                        "a slower/lower-footprint port scan, and no prompts (public ranges still "
                        "need --i-have-permission too)")
    return p


def ask(prompt):
    """input() that treats a closed stdin (non-interactive use) as 'no'."""
    try:
        return input(prompt).strip().lower()
    except EOFError:
        return ""


def parse_subnet(text):
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise ScanError(f"'{text}' is not a valid subnet. Example: 192.168.1.0/24")
    if network.version != 4:
        raise ScanError("Only IPv4 ranges are supported.")
    return network


def run(args):
    if args.timeout <= 0:
        raise ScanError("--timeout must be greater than 0.")
    try:
        ports = parse_ports(args.ports) if args.ports else DEFAULT_PORTS
    except ValueError as err:
        raise ScanError(str(err))

    # ---- 1. Decide what to scan ------------------------------------------
    iface, local_network = None, None
    try:
        iface, local_ip, local_network = detect_local_network()
    except ScanError:
        if not args.subnet:
            raise  # auto-detection was our only option and it failed

    network = parse_subnet(args.subnet) if args.subnet else local_network
    method = choose_method(network, local_network)

    # ---- 2. Privilege / dependency checks (before asking any questions) ------
    if method == "arp" and not is_admin():
        raise ScanError("ARP scanning needs raw-socket access.\n"
                        "  Linux/macOS: run with sudo   (e.g. sudo python3 main.py)\n"
                        "  Windows    : open the terminal with 'Run as administrator'\n"
                        "  (If you use a virtualenv: sudo .venv/bin/python main.py)")
    if method == "tcp-lan":
        print("Note: Scapy isn't available, so using the slower TCP-probe fallback "
              "(install it with: pip install scapy).")

    quiet = args.silent

    # ---- 3. Confirmations -------------------------------------------------
    # --silent never prompts. For the local-subnet check and the large-range
    # warning that just means "proceed automatically" - but a PUBLIC range
    # still needs --i-have-permission explicitly; --silent on its own does not
    # grant it, since silently scanning a range you don't have permission for
    # is exactly what that confirmation exists to prevent.
    host_count = max(network.num_addresses - 2, 1)
    if not args.subnet and not quiet:
        print(f"Detected interface : {iface}")
        print(f"Local IP address   : {local_ip}")
        print(f"Subnet to scan     : {network} ({host_count} hosts)")
        if ask("Scan this subnet? [y/N]: ") not in ("y", "yes"):
            print("Cancelled. Use --subnet to choose a different range.")
            return

    if not network.is_private and not args.i_have_permission:
        if quiet:
            raise ScanError(f"{network} is a public range. --silent does not skip the permission "
                            "check for public ranges - pass --i-have-permission as well.")
        print(f"\nWARNING: {network} is a PUBLIC address range.")
        print("Scanning networks you don't own or lack permission to scan may be illegal "
              "and can be treated as abuse.")
        if ask("Type 'yes' to confirm you have permission to scan it: ") != "yes":
            print("Cancelled.")
            return

    if network.num_addresses > 256 and not quiet:
        print(f"\nWARNING: {network} contains {network.num_addresses:,} addresses (larger than a /24).")
        print("This can take a very long time and generate a lot of traffic.")
        if ask("Continue? [y/N]: ") not in ("y", "yes"):
            print("Cancelled.")
            return

    # ---- 4. Scan ------------------------------------------------------------
    if not quiet:
        print(f"\n[1/4] Finding live hosts on {network} using {METHOD_NOTES[method]}...")
    found = discover_hosts(network, method, iface, args.timeout, quiet=quiet)
    if not found:
        if not quiet:
            print("No hosts responded. Check the subnet, or try again (some devices ignore probes).")
        return
    if not quiet:
        print(f"Found {len(found)} host(s).")
    ips = [h["ip"] for h in found]

    if not quiet:
        print("\n[2/4] Looking up vendors and hostnames...")
    hostnames = resolve_hostnames(ips, quiet=quiet)

    open_ports = None
    if args.no_ports:
        if not quiet:
            print("\n[3/4] Skipping port scan (--no-ports).")
    else:
        if not quiet:
            print(f"\n[3/4] Scanning {len(ports)} port(s) on each host...")
        if quiet:
            # Slower and lower-footprint: fewer concurrent connections, plus a
            # small pause before each attempt, to reduce the chance of tripping
            # a basic IDS/rate-based alert.
            open_ports = scan_hosts(ips, ports, args.timeout, max_workers=10, delay=0.05, quiet=True)
        else:
            open_ports = scan_hosts(ips, ports, args.timeout)

    hosts = [{
        "ip": h["ip"],
        "mac": h["mac"],
        "vendor": lookup_vendor(h["mac"]),
        "hostname": hostnames.get(h["ip"], "-"),
        "ports": open_ports[h["ip"]] if open_ports is not None else None,
    } for h in found]

    # ---- 5. Report --------------------------------------------------------
    if not quiet:
        print("\n[4/4] Building report...")
    text = build_report(hosts, network, METHOD_NOTES[method], None if args.no_ports else ports)
    if args.output:
        path = resolve_save_path(args.output, default_filename())
    elif quiet:
        # --silent has no --output: skip the interactive dialog/prompt entirely
        # and save straight into the current folder instead.
        path = resolve_save_path(None, default_filename())
    else:
        path = ask_save_path()

    if path is None:
        print("Save cancelled - here is the report instead:\n")
        print(text)
    elif not write_report(path, text):
        # write_report already printed the error; always show the report so it isn't lost,
        # even in --silent mode, since this is a fatal-ish failure the user needs to see.
        print("\nHere is the report so it isn't lost:\n")
        print(text)


def main():
    args = build_parser().parse_args()
    try:
        run(args)
    except ScanError as err:
        print(f"\nError: {err}")
        return 1
    except KeyboardInterrupt:
        print("\nScan cancelled.")
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())