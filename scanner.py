#!/usr/bin/env python3
"""
Full TCP Port Scanner - Scans all 1-65535 ports by default.
Multi-threaded, supports CIDR subnets, timeout control.
"""

import socket
import threading
import argparse
from ipaddress import ip_network

DEFAULT_PORTS = "1-65535"

def scan_port(host, port, timeout=1.0):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        result = s.connect_ex((host, port))
        s.close()
        if result == 0:
            print(f"[+] {host}:{port} open")
            return port
    except:
        pass
    return None

def scan_host(host, ports, timeout, thread_count):
    print(f"\n--- Scanning {host} (total ports: {len(ports)}) ---")
    open_ports = []
    threads = []
    print_lock = threading.Lock()

    def worker(port):
        res = scan_port(host, port, timeout)
        if res:
            with print_lock:
                open_ports.append(res)

    for port in ports:
        t = threading.Thread(target=worker, args=(port,))
        threads.append(t)
        t.start()
        if len(threads) >= thread_count:
            for t in threads:
                t.join()
            threads = []

    for t in threads:
        t.join()
    return sorted(open_ports)

def parse_port_range(port_str):
    ports = []
    if '-' in port_str:
        start, end = map(int, port_str.split('-'))
        start = max(1, start)
        end = min(65535, end)
        ports = list(range(start, end+1))
    else:
        ports = [int(p) for p in port_str.split(',') if 1 <= int(p) <= 65535]
    return ports

def main():
    parser = argparse.ArgumentParser(description="Full TCP Port Scanner")
    parser.add_argument("-t", "--target", required=True, help="CIDR subnet")
    parser.add_argument("-p", "--ports", default=DEFAULT_PORTS, help="Port range")
    parser.add_argument("-th", "--threads", type=int, default=100, help="Threads per host")
    parser.add_argument("-to", "--timeout", type=float, default=0.5, help="Timeout seconds")
    args = parser.parse_args()

    if args.ports == DEFAULT_PORTS:
        print("WARNING: Scanning all 65535 TCP ports. Type 'yes' to continue.")
        confirm = input()
        if confirm.lower() != 'yes':
            print("Aborted.")
            return

    try:
        network = ip_network(args.target, strict=False)
    except ValueError:
        print(" Invalid CIDR.")
        return

    ports = parse_port_range(args.ports)
    if not ports:
        print(" No valid ports.")
        return

    print(f"Target: {network}")
    print(f"Ports: {len(ports)} (first {ports[0]}, last {ports[-1]})")
    print(f"Threads: {args.threads}, Timeout: {args.timeout}s\n")

    for ip in network.hosts():
        host = str(ip)
        open_ports = scan_host(host, ports, args.timeout, args.threads)
        if open_ports:
            print(f"\n {host}: {open_ports}\n")

if __name__ == "__main__":
    main()
