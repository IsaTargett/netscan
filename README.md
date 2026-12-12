# netscan

A beginner-friendly Python network scanner. It auto-detects your network, finds live hosts, and produces a readable text report.

For every host it shows: **IP | MAC | Vendor | Hostname | Open Ports**.

## ⚠️ Legal warning

**Only scan networks you own or have explicit permission to scan.** Scanning
addresses you don't control may be illegal in your country and can be treated as
abuse by network operators. Public IP ranges are supported, but the tool asks you
to type `yes` to confirm permission first (or pass `--i-have-permission` in
scripts). You are responsible for how you use this tool.

## What it does

1. Detects your interface, local IP and subnet (confirms with you first).
2. Finds live hosts with ARP requests (Scapy); falls back to TCP probing if Scapy
   is missing or the range isn't on your local network (no MACs in that case,
   because ARP can't cross routers).
3. Looks up each MAC's manufacturer (OUI prefix) via `mac-vendor-lookup`.
4. Tries a reverse-DNS hostname lookup (shows `-` when there's none).
5. Scans common ports with a thread pool and shows a progress bar.
6. Asks you to pick a **folder** (dialog, or a terminal prompt if no display) and saves an aligned
   report there, named automatically from your Wi-Fi name, date and time, e.g.
   `MyWiFi_2026-12-12_1409.txt`. On Ethernet or if the name can't be read, it uses `Network`.

Deliberately **not** included: OS fingerprinting, device type/model detection,
exploitation, vulnerability scanning, or any packet injection beyond ARP discovery.

## Install

Requires Python 3.9+.

```bash
git clone https://github.com/<your-username>/netscan.git
cd netscan
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

- **Windows:** install [Npcap](https://npcap.com) (needed by Scapy).
- **Linux:** the Save As dialog needs `python3-tk` (`sudo apt install python3-tk`).
  Without it, the tool asks for a path in the terminal.

## Root / admin requirement

ARP scanning uses raw sockets, which need elevated privileges.

- **Linux/macOS:** run with `sudo`. If you use a virtualenv, call its Python
  directly, because plain `sudo python3` won't see your venv's packages:
  `sudo .venv/bin/python main.py`
- **Windows:** open the terminal with **Run as administrator**.

If you forget, the tool prints a short explanation instead of crashing.
(Under `sudo` the folder dialog may not open; use `--output` or the terminal prompt.)

## Usage

```bash
sudo .venv/bin/python main.py                               # auto-detect, scan, Save As dialog
sudo .venv/bin/python main.py --subnet 192.168.1.0/24       # choose the range yourself
sudo .venv/bin/python main.py --ports 22,80,443,8000-8100   # custom ports (lists and ranges)
sudo .venv/bin/python main.py --timeout 0.5                 # seconds per connection attempt
sudo .venv/bin/python main.py --output ~/Scans              # save into a folder, name auto-generated
sudo .venv/bin/python main.py --output myscan               # or a file name (.txt added for you)
sudo .venv/bin/python main.py --no-ports                    # host discovery only
python main.py --subnet 203.0.113.0/28 --i-have-permission  # skip the public-range prompt
```

| Flag | Meaning |
|------|---------|
| `--subnet CIDR` | Override auto-detection. |
| `--ports LIST` | Ports to scan, e.g. `22,80,443` or `1-1024`. Default: 21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 3389, 8080. |
| `--timeout SECONDS` | Per-connection timeout (default 0.8). |
| `--output PATH` | Skip the dialog. A folder gets an auto-generated filename; a filename is used as given, with `.txt` added if missing. |
| `--no-ports` | Skip port scanning. |
| `--i-have-permission` | Skip the "type yes" prompt for public ranges. |

Ranges larger than a /24 always ask for confirmation first.

## Example report

```
NETWORK SCAN REPORT
============================================================
Scan date  : 2026-12-12 14:03:11
Subnet     : 192.168.1.0/24
Hosts found: 2
...
+--------------+-------------------+------------------+-----------+--------------+
| IP           | MAC               | Vendor           | Hostname  | Open Ports   |
+==============+===================+==================+===========+==============+
| 192.168.1.1  | aa:bb:cc:dd:ee:ff | Example Corp     | router    | 53, 80, 443  |
+--------------+-------------------+------------------+-----------+--------------+
| 192.168.1.20 | 02:11:22:33:44:55 | Unknown (private/random MAC) | - | -        |
+--------------+-------------------+------------------+-----------+--------------+
```

## Project layout

| File | Purpose |
|------|---------|
| `main.py` | CLI entry point and orchestration |
| `discovery.py` | Subnet detection, ARP/TCP host discovery, reverse DNS |
| `vendor.py` | MAC → manufacturer lookup |
| `portscan.py` | Threaded port scanner |
| `report.py` | Report formatting, Save As dialog, file writing |

## Development workflow

After `v1.0.0`, nothing is committed directly to `main`. Every change goes through
a branch and a pull request:

```bash
git checkout main && git pull
git checkout -b feature/<short-name>      # or fix/<short-name>, docs/<short-name>
# ...edit, commit in small steps...
git push -u origin feature/<short-name>
gh pr create --base main --fill
gh pr merge --squash --delete-branch      # once tested
git checkout main && git pull
```