"""
discovery.py - work out which network we are on, then find the live hosts on it.

Two ways of finding hosts:
  * ARP scan (Scapy)  - the most reliable method, but it only works for the
                        local network you are plugged into, and needs root/admin.
  * TCP probe         - fallback when Scapy isn't installed, or when the range is
                        NOT on your local network (ARP can't cross routers).
                        A host counts as "alive" if it accepts OR actively
                        refuses a connection on one of a few common ports.
"""

import errno
import ipaddress
import os
import platform
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed

import psutil
from tqdm import tqdm

# Scapy is optional: if it's missing we fall back to the TCP probe method.
try:
    from scapy.all import ARP, Ether, srp
    SCAPY_AVAILABLE = True
except Exception:  # ImportError, or Scapy failing to load (e.g. no Npcap on Windows)
    SCAPY_AVAILABLE = False

ARP_TIMEOUT = 3.0  # seconds to wait for ARP replies

# Ports used only to check "is something there?" in the TCP fallback method.
PROBE_PORTS = [80, 443, 22, 445, 139, 53, 8080]

# "Connection refused" still proves a host exists (it answered us!).
# 10061 is the Windows version of the same error.
REFUSED_CODES = {errno.ECONNREFUSED, 10061}


class ScanError(Exception):
    """Raised for problems we want to show to the user as a friendly message."""


# --------------------------------------------------------------------------
# Privileges
# --------------------------------------------------------------------------
def is_admin():
    """Return True if we're running as root (Linux/macOS) or Administrator (Windows)."""
    try:
        if platform.system() == "Windows":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


# --------------------------------------------------------------------------
# Subnet detection
# --------------------------------------------------------------------------
def _outbound_ip():
    """
    Find the IP address our machine uses to reach the internet.
    Connecting a UDP socket doesn't send any data; it just makes the OS pick
    the right interface, which we can then read back.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return None


def detect_local_network():
    """
    Return (interface_name, local_ip, network) for the active connection,
    where network is an ipaddress.IPv4Network like 192.168.1.0/24.
    """
    wanted_ip = _outbound_ip()
    fallback = None

    for iface, addresses in psutil.net_if_addrs().items():
        for addr in addresses:
            if addr.family != socket.AF_INET or not addr.netmask:
                continue
            if addr.address.startswith("127."):  # skip loopback
                continue
            network = ipaddress.ip_network(f"{addr.address}/{addr.netmask}", strict=False)
            if addr.address == wanted_ip:
                return iface, addr.address, network
            if fallback is None:
                fallback = (iface, addr.address, network)

    if fallback:  # no internet route, but we do have some network interface
        return fallback
    raise ScanError("No active network connection found. Connect to Wi-Fi/Ethernet "
                    "or pass a range yourself with --subnet.")


# --------------------------------------------------------------------------
# Host discovery
# --------------------------------------------------------------------------
def choose_method(network, local_network):
    """Decide how to discover hosts: 'arp', 'tcp-lan' or 'tcp-remote'."""
    on_local_lan = local_network is not None and network.subnet_of(local_network)
    if on_local_lan and SCAPY_AVAILABLE:
        return "arp"
    if on_local_lan:
        return "tcp-lan"      # local, but Scapy is missing
    return "tcp-remote"       # not our LAN, so ARP can't reach it


def _sort_key(host):
    return ipaddress.ip_address(host["ip"])


def arp_scan(network, iface):
    """Broadcast ARP "who has?" requests and collect the replies (needs root/admin)."""
    try:
        # Ether(dst=ff:ff:...) = send to everyone on the LAN; ARP(pdst=...) = ask about every IP in range.
        packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(network))
        # On Windows, let Scapy choose the interface itself (its names differ from psutil's).
        use_iface = None if platform.system() == "Windows" else iface
        answered, _ = srp(packet, iface=use_iface, timeout=ARP_TIMEOUT, retry=1, verbose=False)
    except PermissionError:
        raise ScanError("Permission denied while sending ARP packets. Run with sudo / as Administrator.")
    except Exception as err:
        raise ScanError(f"ARP scan failed: {err}\n"
                        "(On Windows, make sure Npcap is installed: https://npcap.com)")

    found = {}
    for _sent, received in answered:
        found[received.psrc] = received.hwsrc.lower()
    return sorted(({"ip": ip, "mac": mac} for ip, mac in found.items()), key=_sort_key)


def _probe_host(ip, timeout):
    """Return ip if the host answers (or refuses) on any probe port, else None."""
    for port in PROBE_PORTS:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                code = s.connect_ex((ip, port))
            if code == 0 or code in REFUSED_CODES:
                return ip
        except OSError:
            continue
    return None


def tcp_discovery(network, timeout, quiet=False):
    """Fallback discovery: try to connect to a few common ports on every address."""
    ips = [str(ip) for ip in network.hosts()] or [str(network.network_address)]  # /32 has no .hosts()
    alive = []
    pool = ThreadPoolExecutor(max_workers=200)
    try:
        futures = [pool.submit(_probe_host, ip, timeout) for ip in ips]
        for future in tqdm(as_completed(futures), total=len(futures), desc="Probing hosts",
                           unit="host", disable=quiet):
            if future.result():
                alive.append(future.result())
    except KeyboardInterrupt:
        pool.shutdown(wait=False, cancel_futures=True)
        raise
    pool.shutdown()
    return alive


def read_arp_cache():
    """
    Read the operating system's own ARP table: {ip: mac}.
    After we've just talked to a host on the LAN, its MAC is usually in here.
    """
    mac_re = r"((?:[0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2})"
    line_re = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}).*?" + mac_re)
    table = {}
    for command in (["arp", "-a"], ["ip", "neigh"]):
        try:
            output = subprocess.run(command, capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.SubprocessError):
            continue  # command not installed; try the next one
        for line in output.splitlines():
            match = line_re.search(line)
            if match:
                # Normalise e.g. "0:1a:2b:..." or "00-1A-2B-..." to "00:1a:2b:..."
                parts = re.split(r"[:-]", match.group(2))
                mac = ":".join(p.zfill(2) for p in parts).lower()
                if mac not in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
                    table[match.group(1)] = mac
    return table


def discover_hosts(network, method, iface, timeout, quiet=False):
    """Run the chosen discovery method. Returns a list of {"ip": ..., "mac": ...}."""
    if method == "arp":
        return arp_scan(network, iface)  # no progress bar here, so nothing to quiet

    alive = tcp_discovery(network, timeout, quiet=quiet)
    cache = read_arp_cache() if method == "tcp-lan" else {}
    hosts = [{"ip": ip, "mac": cache.get(ip, "-")} for ip in alive]  # "-" = MAC unknown
    return sorted(hosts, key=_sort_key)


# --------------------------------------------------------------------------
# Hostnames (reverse DNS)
# --------------------------------------------------------------------------
def resolve_hostname(ip):
    """Reverse DNS lookup. Many devices have no name, so failure just gives '-'."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:  # socket.herror / gaierror are both OSError subclasses
        return "-"


def resolve_hostnames(ips, quiet=False):
    """Look up many hostnames at once (lookups can be slow, so we use threads)."""
    names = {}
    with ThreadPoolExecutor(max_workers=32) as pool:
        futures = {pool.submit(resolve_hostname, ip): ip for ip in ips}
        for future in tqdm(as_completed(futures), total=len(futures), desc="Resolving names",
                           unit="host", disable=quiet):
            names[futures[future]] = future.result()
    return names