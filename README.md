# NetScanner

A Python command-line tool that finds live hosts on a local subnet. It broadcasts ARP requests with [Scapy](https://scapy.net) and lists every IP and MAC address that answers. You can also save the results to CSV or JSON.

![Python](https://img.shields.io/badge/python-3.8%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS-informational?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-yellow?style=flat-square)

## Features

- ARP sweep of a single IP or a whole CIDR range (`192.168.1.0/24`)
- Results sorted by IP, shown as a table when `rich` is installed and as plain text otherwise
- `--output hosts.csv` or `--output hosts.json` to save results for reporting or other tools
- Configurable interface, timeout and retries
- Checks input first: rejects bad ranges and stops with a clear message when not run as root

## Requirements

- Python 3.8 or later
- Root privileges, because it sends raw packets
- `scapy`, plus optional `rich` for the table output

```bash
git clone https://github.com/Cyb0rgbytes/NetScanner.git
cd NetScanner
pip install -r requirements.txt
```

## Usage

```text
usage: NetScanner.py [-h] -t TARGET [-i IFACE] [--timeout TIMEOUT] [--retry RETRY] [-o OUTPUT]

  -t, --target    IP address or CIDR range, e.g. 192.168.1.0/24
  -i, --iface     network interface to send from
  --timeout       seconds to wait for replies (default 2)
  --retry         extra attempts for hosts that didn't reply (default 1)
  -o, --output    save results to a .csv or .json file
```

```bash
sudo python3 NetScanner.py -t 192.168.1.0/24
sudo python3 NetScanner.py -t 10.0.0.0/24 -i eth0 --timeout 3 -o hosts.csv
```

Example output:

```text
[+] Scanning 192.168.1.0/24 ...
         Live hosts on 192.168.1.0/24
┏━━━┳━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━┓
┃ # ┃ IP address    ┃ MAC address       ┃
┡━━━╇━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━┩
│ 1 │ 192.168.1.1   │ 3c:52:82:4f:1a:09 │
│ 2 │ 192.168.1.23  │ a4:83:e7:10:2b:6c │
└───┴───────────────┴───────────────────┘
2 host(s) responded.
```

## How it works

ARP only works inside a single broadcast domain. NetScanner sends one Ethernet broadcast frame for each address in the range, and every host on the same layer-2 segment that owns one of those IPs replies with its MAC address. Hosts behind a router, and hosts that ignore ARP, won't appear.

## Legal

Scan only networks that you own or are authorised to test.

## License

MIT
