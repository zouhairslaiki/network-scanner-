# Network Scanner

An interactive command-line network scanner written in Python. It discovers live devices on a local network using ARP requests (Scapy), then checks common TCP ports in parallel and identifies the services running on them (SSH, HTTP, RDP...). Results can be exported to TXT or JSON.

## Features

- Device discovery on a subnet with ARP (IP and MAC addresses)
- Multithreaded TCP port scan (100 threads)
- Default list of common ports, or your own custom ports
- Service name detection (FTP, SSH, HTTP, HTTPS, SMB, RDP, MySQL...)
- Export results to `.txt` or `.json`
- Interactive mode: scan several targets without restarting

## Requirements

- Python 3.8 or newer
- [Scapy](https://scapy.net/)
- On Windows: [Npcap](https://npcap.com/) installed (needed for ARP scanning)
- Administrator rights (needed to send raw packets)

## Installation

```
git clone https://github.com/zouhairslaiki/network-scanner-.git
cd network-scanner-
pip install scapy
```

## Usage

Run the scanner as administrator:

```
python scanner.py
```

Then follow the prompts:

1. Enter a target IP or subnet, for example `192.168.1.0/24`
2. Choose whether to scan ports (default ports or custom ones)
3. View the results table
4. Optionally export the results to TXT or JSON

Type `q` to quit.

## Example output

```
IP Address          MAC Address          Open TCP Ports
----------------------------------------------------------------------
192.168.1.1         aa:bb:cc:dd:ee:ff    80 (HTTP), 443 (HTTPS)
192.168.1.20        11:22:33:44:55:66    22 (SSH)
```

## Disclaimer

Use this tool only on networks you own or have written permission to test. Scanning networks without authorization may be illegal.

## License

MIT License (see the `LICENSE` file)

## Author

Zouhair Slaiki, Computer Engineering student at EMSI Tanger
