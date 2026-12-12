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
6. Asks you to pick a **folder** and saves an aligned report there, named
   automatically from your Wi-Fi name, date and time (see
   [Saving the report](#saving-the-report-and-auto-naming)).

Deliberately **not** included: OS fingerprinting, device type/model detection,
exploitation, vulnerability scanning, or any packet injection beyond ARP discovery.

---

## Requirements & install

Pick your operating system. Both paths need **Python 3.9 or newer**.

### 🪟 Windows

**1. Install the requirements**

- **Python 3.9+** from [python.org](https://www.python.org/downloads/).
  On the first installer screen, tick **"Add python.exe to PATH"**.
- **Npcap** from [https://npcap.com](https://npcap.com). **This is required.**
  Scapy uses Npcap to send raw network packets, and ARP scanning won't work without it.
  In the Npcap installer, tick **"Install Npcap in WinPcap API-compatible Mode"**.
- Optional: [Git](https://git-scm.com/download/win) to clone the project, and the
  GitHub CLI (`winget install --id GitHub.cli`) if you plan to contribute.

**2. Download the project and install the packages**

Open a normal terminal (PowerShell or Command Prompt):

```powershell
git clone https://github.com/IsaTargett/netscan.git
cd netscan
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

> If `python` isn't recognised, try `py` instead (e.g. `py -m venv .venv`).
> The tool's folder dialog (tkinter) is included with the standard python.org installer.

### 🐧 Linux / macOS

**1. Install the requirements** (Ubuntu/Debian shown)

```bash
sudo apt update
sudo apt install python3 python3-venv python3-tk
```

- **Python 3.9+** (`python3 --version` to check) and `python3-venv` for virtual environments.
- **`python3-tk`** is needed for the folder-picker dialog. Without it the tool
  still works and asks for the folder in the terminal instead.
- Optional, only if you plan to contribute: the GitHub CLI with `sudo apt install gh`
  (or see [cli.github.com](https://cli.github.com) if your Ubuntu version doesn't have it).
- **macOS:** use Python from [python.org](https://www.python.org/downloads/) or
  Homebrew (`brew install python python-tk`). Everything below works the same way.

**2. Download the project and install the packages**

```bash
git clone https://github.com/IsaTargett/netscan.git
cd netscan
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

---

## How to run (permissions)

ARP scanning uses raw sockets, which need elevated privileges. If you forget, the
tool prints a short explanation instead of crashing.

### 🪟 Windows: run the terminal as Administrator

1. Open the Start menu and search for **PowerShell** (or **Command Prompt**).
2. **Right-click it → Run as administrator**, then approve the prompt.
3. Move into the project folder (an admin terminal starts in `C:\Windows\System32`):

   ```powershell
   cd C:\path\to\netscan
   ```

Then run `python main.py ...` as shown below. If you did **not** use an administrator
terminal, the scan will fail with a message telling you to reopen it as Administrator.

> Using the venv without activating it, as in `.venv\Scripts\python.exe main.py`,
> avoids PowerShell's "running scripts is disabled" error.

### 🐧 Linux / macOS: use `sudo`

Run the tool with `sudo`, calling the **virtualenv's Python directly**. A plain
`sudo python3` won't see the packages installed in your venv:

```bash
sudo .venv/bin/python main.py
```

---

## Usage examples

### 🪟 Windows (in an Administrator terminal)

```powershell
python main.py                                         # auto-detect your subnet, scan, choose a save folder
python main.py --subnet 192.168.1.0/24                 # choose the range yourself
python main.py --ports 22,80,443,8000-8100             # custom ports (lists and ranges)
python main.py --timeout 0.5                           # seconds per connection attempt
python main.py --output "C:\Users\You\Scans"           # skip the dialog, save into this folder
python main.py --output myscan                         # or a file name (.txt is added for you)
python main.py --no-ports                              # host discovery only
python main.py --subnet 203.0.113.0/28 --i-have-permission   # skip the public-range prompt
python main.py --silent --output "C:\Users\You\Scans"  # quiet, throttled, non-interactive run
```

If `python` doesn't use your venv, run `.venv\Scripts\python.exe main.py ...` instead.

### 🐧 Linux / macOS

```bash
sudo .venv/bin/python main.py                                # auto-detect your subnet, scan, choose a save folder
sudo .venv/bin/python main.py --subnet 192.168.1.0/24        # choose the range yourself
sudo .venv/bin/python main.py --ports 22,80,443,8000-8100    # custom ports (lists and ranges)
sudo .venv/bin/python main.py --timeout 0.5                  # seconds per connection attempt
sudo .venv/bin/python main.py --output ~/Scans               # skip the dialog, save into this folder
sudo .venv/bin/python main.py --output myscan                # or a file name (.txt is added for you)
sudo .venv/bin/python main.py --no-ports                     # host discovery only
.venv/bin/python main.py --subnet 203.0.113.0/28 --i-have-permission   # skip the public-range prompt
sudo .venv/bin/python main.py --silent --output ~/Scans      # quiet, throttled, non-interactive run
```

> **Public ranges don't need admin/sudo.** ARP only works on your own LAN, so ranges
> outside it use the TCP-probe method, which needs no elevated rights (and shows `-`
> for MAC and Vendor). Only scan public ranges you have permission to scan.

### CLI flags

| Flag | Meaning |
|------|---------|
| `--subnet CIDR` | Override auto-detection, e.g. `192.168.1.0/24`. |
| `--ports LIST` | Ports to scan, e.g. `22,80,443` or `1-1024`. Default: 21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 3389, 8080. |
| `--timeout SECONDS` | Per-connection timeout (default 0.8). |
| `--output PATH` | Skip the dialog. A folder gets an auto-generated filename; a filename is used as given, with `.txt` added if missing. |
| `--no-ports` | Host discovery only; skip port scanning (the report drops the Open Ports column). |
| `--i-have-permission` | Skip the "type yes" confirmation for public ranges. You must have permission to scan them. |
| `-s`, `--silent` | Quiet, throttled, non-interactive run: no progress bars or status lines, a slower/lower-footprint port scan, and no prompts. Scanning a public range in silent mode still needs `--i-have-permission` as well - silent mode never grants that permission for you. |

Ranges larger than a /24 always ask for confirmation first (skipped automatically in `--silent`).

---

## Saving the report and auto-naming

When the scan finishes, the tool opens a **folder dialog**. Pick where to save, and the
report is written there as a `.txt` file. If no dialog is available (for example over
SSH, or under `sudo` on some desktops), it asks for the folder in the terminal instead.

**Default folder:** if you don't choose a folder — you cancel the dialog, press enter
without typing anything at the terminal prompt, or run with `--silent` and no
`--output` — the report is saved automatically into a **`scan reports`** folder inside
the project directory. That folder is created for you the first time it's needed, so
there's nothing to set up. Pass `--output` any time you want to save somewhere else instead.

The filename is generated automatically from your **Wi-Fi network name (SSID)** plus
the date and time:

```
MyWiFi_YYYY-MM-DD_HHMM.txt
```

- The `.txt` extension is always added for you.
- Spaces and odd characters in the Wi-Fi name become `_`.
- If a file with that name already exists, `_2`, `_3`, … is added, so old reports are never overwritten.
- With `--output`, a folder gets the auto-generated name; a file name you type is
  used as given (with `.txt` added if missing).

**🪟 Windows note (known limitation):** the Wi-Fi name is read with Linux commands
(`iwgetid` / `nmcli`), so on Windows the lookup can't find it and the file is named
`Network_YYYY-MM-DD_HHMM.txt` (for example `Network_2026-12-12_1430.txt`) instead of
using your Wi-Fi name. Everything else works the same. Linux users on Ethernet, and
macOS users, also get `Network`, since there is no Wi-Fi name to read.

`scan reports/` is listed in `.gitignore`, so your own saved reports — which contain
details about your network — are never committed or pushed to GitHub by accident.

---

## Example report

```
NETWORK SCAN REPORT
============================================================
Scan date  : YYYY-MM-DD 14:00:00
Subnet     : 192.168.x.x/24
Hosts found: 2
...
+--------------+-------------------+------------------+-----------+--------------+
| IP           | MAC               | Vendor           | Hostname  | Open Ports   |
+==============+===================+==================+===========+==============+
| 192.168.X.X  | aa:bb:cc:dd:ee:ff | Example Corp     | router    | 53, 80, 443  |
+--------------+-------------------+------------------+-----------+--------------+
| 192.168.X.X | 02:11:22:33:44:55 | Unknown (private/random MAC) | - | -        |
+--------------+-------------------+------------------+-----------+--------------+
```

## Project layout

| File | Purpose |
|------|---------|
| `main.py` | CLI entry point and orchestration |
| `discovery.py` | Subnet detection, ARP/TCP host discovery, reverse DNS |
| `vendor.py` | MAC → manufacturer lookup |
| `portscan.py` | Threaded port scanner |
| `report.py` | Report formatting, folder dialog, SSID-based filename, default `scan reports` folder, file writing |

## Development workflow

After `v1.0.0`, nothing is committed directly to `main`. Every change goes through
a branch and a pull request:

```bash
git checkout main && git pull
git checkout -b feature/<short-name> # or fix/<short-name>, docs/<short-name> / SHORT NAME IS THE NAME OF THE UPDATE
# ...edit, commit in small steps...
git push -u origin feature/<short-name>
gh pr create --base main --fill
gh pr merge --squash --delete-branch      # once tested
git checkout main && git pull
```