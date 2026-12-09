#!/usr/bin/env python3
"""
NetScanner - discover live hosts on a local subnet with ARP requests.

Usage:
    sudo python3 NetScanner.py -t 192.168.1.0/24
    sudo python3 NetScanner.py -t 10.0.0.0/24 -i eth0 --timeout 3 -o hosts.csv

Only scan networks you own or are authorised to test.
"""
import argparse
import csv
import ipaddress
import json
import os
import sys

try:
    import scapy.all as scapy
except ImportError:
    sys.exit("[-] scapy is required: pip install -r requirements.txt")

try:
    from rich.console import Console
    from rich.table import Table
    console = Console()
except ImportError:  # rich is optional
    console = None


def parse_args():
    p = argparse.ArgumentParser(description="Discover live hosts on a local subnet using ARP.")
    p.add_argument("-t", "--target", required=True, help="IP address or CIDR range, e.g. 192.168.1.0/24")
    p.add_argument("-i", "--iface", help="network interface to send from (default: scapy's choice)")
    p.add_argument("--timeout", type=float, default=2.0, help="seconds to wait for replies (default 2)")
    p.add_argument("--retry", type=int, default=1, help="extra attempts for hosts that didn't reply (default 1)")
    p.add_argument("-o", "--output", help="save results to a .csv or .json file")
    args = p.parse_args()
    try:
        if ipaddress.ip_network(args.target, strict=False).version != 4:
            raise ValueError
    except ValueError:
        p.error(f"'{args.target}' is not a valid IPv4 address or CIDR range")
    if args.output and not args.output.lower().endswith((".csv", ".json")):
        p.error("--output must end in .csv or .json")
    return args


def scan(target, iface=None, timeout=2.0, retry=1):
    packet = scapy.Ether(dst="ff:ff:ff:ff:ff:ff") / scapy.ARP(pdst=target)
    answered, _ = scapy.srp(packet, timeout=timeout, retry=retry, iface=iface, verbose=False)
    hosts = {}
    for _, reply in answered:
        hosts[reply.psrc] = reply.hwsrc.lower()
    return [{"ip": ip, "mac": mac} for ip, mac in sorted(hosts.items(), key=lambda h: ipaddress.ip_address(h[0]))]


def print_results(hosts, target):
    if console:
        table = Table(title=f"Live hosts on {target}", header_style="bold magenta")
        table.add_column("#", justify="right", style="dim")
        table.add_column("IP address", style="cyan")
        table.add_column("MAC address", style="green")
        for n, h in enumerate(hosts, 1):
            table.add_row(str(n), h["ip"], h["mac"])
        console.print(table)
        console.print(f"[bold]{len(hosts)}[/bold] host(s) responded.")
    else:
        print(f"{'IP address':<18}MAC address\n{'-' * 36}")
        for h in hosts:
            print(f"{h['ip']:<18}{h['mac']}")
        print(f"\n{len(hosts)} host(s) responded.")


def save(hosts, path):
    if path.lower().endswith(".json"):
        with open(path, "w") as fh:
            json.dump(hosts, fh, indent=2)
    else:
        with open(path, "w", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=["ip", "mac"])
            writer.writeheader()
            writer.writerows(hosts)
    print(f"[+] Results saved to {path}")


def main():
    args = parse_args()
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        sys.exit("[-] Sending raw ARP packets needs root. Re-run with sudo.")
    print(f"[+] Scanning {args.target} ...")
    hosts = scan(args.target, args.iface, args.timeout, args.retry)
    print_results(hosts, args.target)
    if args.output:
        save(hosts, args.output)


if __name__ == "__main__":
    main()
