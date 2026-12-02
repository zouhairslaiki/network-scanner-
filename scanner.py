import argparse
from scapy.all import srp
from scapy.layers.l2 import ARP, Ether
import socket
from concurrent.futures import ThreadPoolExecutor
import sys
import json
from datetime import datetime

DEFAULT_PORTS = {
    'TCP': [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 3389, 8080, 3306],
    'UDP': [53, 67, 68, 69, 123, 137, 161, 162, 500, 514]
}
SERVICE_DB = {
    21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
    80: 'HTTP', 110: 'POP3', 135: 'MSRPC', 139: 'NetBIOS',
    443: 'HTTPS', 445: 'SMB', 3389: 'RDP', 3306: 'MySQL'
}


def scan_network(target_ip):
    arp = ARP(pdst=target_ip)
    ether = Ether(dst='ff:ff:ff:ff:ff:ff')
    packet = ether / arp

    try:
        result = srp(packet, timeout=15, verbose=0)[0]
    except Exception as e:
        print(f"\n[!] ARP scanning error: {e}", file=sys.stderr)
        return []

    return [{'IP': received.psrc, 'MAC': received.hwsrc} for sent, received in result]


def check_port(ip, port, protocol='TCP', timeout=1):
    try:
        if protocol == 'TCP':
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                return port if s.connect_ex((ip, port)) == 0 else None
        else:  # UDP
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                return port if s.connect_ex((ip, port)) == 0 else None
    except Exception:
        return None


def scan_ports(ip, ports=None, protocol='TCP', max_threads=100):
    if ports is None:
        ports = DEFAULT_PORTS[protocol]

    open_ports = []

    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        results = executor.map(lambda p: check_port(ip, p, protocol), ports)
        for port, is_open in zip(ports, results):
            if is_open:
                open_ports.append(port)

    return open_ports


def get_service(port):
    return SERVICE_DB.get(port, 'Unknown')


def export_results(devices, format='txt'):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"scan_results_{timestamp}.{format}"

    try:
        if format == 'json':
            with open(filename, 'w') as f:
                json.dump(devices, f, indent=2)
        else:  # txt
            with open(filename, 'w') as f:
                f.write("Network Scan Results\n")
                f.write("=" * 40 + "\n")
                for device in devices:
                    f.write(f"IP: {device['IP']}\n")
                    f.write(f"MAC: {device['MAC']}\n")
                    f.write("Open Ports:\n")
                    for proto in ['TCP', 'UDP']:
                        if device.get(proto):
                            f.write(f"  {proto}:\n")
                            for port in device[proto]:
                                f.write(f"    {port} ({get_service(port)})\n")
                    f.write("\n")
        print(f"\n[+] Results saved to {filename}")
    except Exception as e:
        print(f"\n[!] Export error: {e}", file=sys.stderr)


def interactive_scan():

    while True:
        target_ip = input("\nEnter target IP/subnet (or 'q' to quit): ").strip()

        if target_ip.lower() in ('quit', 'q'):
            print("\n[+] Exiting scanner...")
            break

        if not target_ip:
            print("[!] Please enter a valid IP/subnet")
            continue

        # ARP Scan
        print(f"\n[+] Scanning {target_ip}...")
        devices = scan_network(target_ip)

        if not devices:
            print("[!] No devices found!")
            continue

        # Port Scan Configuration
        port_choice = input("Scan ports? [Y/n]: ").strip().lower()
        scan_ports_flag = port_choice != 'n'

        tcp_ports = None
        udp_flag = False

        if scan_ports_flag:
            custom_ports = input("Enter custom ports (space separated) or Enter for default: ").strip()
            if custom_ports:
                try:
                    tcp_ports = list(map(int, custom_ports.split()))
                except ValueError:
                    print("[!] Invalid ports, using defaults")
                    tcp_ports = None

            udp_choice = input("Scan UDP ports? [y/N]: ").strip().lower()
            udp_flag = udp_choice == 'y'

        # Port Scanning
        if scan_ports_flag:
            print("\n[+] Scanning ports...")
            for device in devices:
                print(f"  Scanning {device['IP']}...", end='\r')
                device['TCP'] = scan_ports(device['IP'], tcp_ports, 'TCP', 100)
                if udp_flag:
                    device['UDP'] = scan_ports(device['IP'], tcp_ports, 'UDP', 100)
                print(
                    f"  {device['IP']}: {len(device.get('TCP', []))} TCP, {len(device.get('UDP', [])) if udp_flag else 0} UDP open ports")

        # Display Results
        print("\n[+] Scan Results:")
        print("{:<16}    {:<17}    {:<25}    {}".format(
            "IP Address", "MAC Address",
            "Open TCP Ports" if scan_ports_flag else "",
            "Open UDP Ports" if (scan_ports_flag and udp_flag) else ""))
        print("-" * 100)

        for device in devices:
            tcp_ports = ', '.join(
                [f"{p} ({get_service(p)})" for p in device.get('TCP', [])]) if scan_ports_flag else "Not scanned"
            udp_ports = ', '.join(map(str, device.get('UDP', []))) if (scan_ports_flag and udp_flag) else "Not scanned"

            print("{:<16}    {:<17}    {:<25}    {}".format(
                device['IP'],
                device['MAC'],
                tcp_ports,
                udp_ports if udp_flag else ""
            ))

        # Export Results
        export_choice = input("\nExport results? [y/N]: ").strip().lower()
        if export_choice == 'y':
            format_choice = input("Format (txt/json): ").strip().lower()
            if format_choice in ('txt', 'json'):
                export_results(devices, format_choice)
            else:
                print("[!] Invalid format, using txt")
                export_results(devices, 'txt')


def main():
    parser = argparse.ArgumentParser(
        prog='Interactive Network Scanner',
        description='Scans networks interactively until stopped'
    )
    args = parser.parse_args()

    try:
        interactive_scan()
    except KeyboardInterrupt:
        print("\n[!] Scanner stopped by user")
    except Exception as e:
        print(f"\n[!] Error: {e}", file=sys.stderr)


if __name__ == "__main__":
    main()