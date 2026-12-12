"""portscan.py - a simple threaded TCP port scanner."""

import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from tqdm import tqdm

DEFAULT_PORTS = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 3389, 8080]


def parse_ports(text):
    """Turn '22,80,8000-8100' into a sorted list of port numbers. Raises ValueError if invalid."""
    ports = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            if "-" in part:
                low, high = (int(x) for x in part.split("-", 1))
                if low > high:
                    raise ValueError
                numbers = range(low, high + 1)
            else:
                numbers = [int(part)]
        except ValueError:
            raise ValueError(f"Invalid port entry: '{part}'")
        for number in numbers:
            if not 1 <= number <= 65535:
                raise ValueError(f"Port out of range (1-65535): {number}")
            ports.add(number)
    if not ports:
        raise ValueError("No ports given.")
    return sorted(ports)


def is_port_open(ip, port, timeout, delay=0.0):
    """Try a TCP connection. connect_ex returns 0 on success instead of raising."""
    if delay:
        time.sleep(delay)  # pace this thread's attempts out, for a quieter/slower scan
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            return s.connect_ex((ip, port)) == 0
    except OSError:
        return False


def scan_hosts(ips, ports, timeout, max_workers=100, delay=0.0, quiet=False):
    """
    Scan every port on every host using a pool of threads.
    delay: extra pause (seconds) before each connection attempt - set this, and
           pass a smaller max_workers, for a slower, lower-footprint scan.
    quiet: hide the progress bar when True.
    Returns {ip: [open ports]}.
    """
    open_ports = {ip: [] for ip in ips}
    pool = ThreadPoolExecutor(max_workers=max_workers)
    try:
        # One small job per (host, port) pair; the threads work through them in parallel.
        futures = {pool.submit(is_port_open, ip, port, timeout, delay): (ip, port)
                   for ip in ips for port in ports}
        for future in tqdm(as_completed(futures), total=len(futures), desc="Scanning ports",
                           unit="port", disable=quiet):
            ip, port = futures[future]
            if future.result():
                open_ports[ip].append(port)
    except KeyboardInterrupt:
        pool.shutdown(wait=False, cancel_futures=True)  # stop queued jobs, then let main() handle it
        raise
    pool.shutdown()

    for ip in open_ports:
        open_ports[ip].sort()
    return open_ports