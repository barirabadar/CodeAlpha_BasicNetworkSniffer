# Basic Network Sniffer

A command-line network sniffer written in Python with Scapy. It captures live packets and prints a one-line summary of each: time, IP version, source and destination address, and protocol.

Built as Task 1 of my CodeAlpha cybersecurity internship.

## Features
- Captures IPv4 and IPv6 packets
- Identifies TCP, UDP and ICMP, and shows source and destination ports for TCP and UDP
- Optional short hexadecimal preview of each packet's payload
- Choose the network interface, number of packets and capture filter from the command line
- Clear messages for permission and capture errors

## Requirements
- Python 3
- Scapy (`pip install -r requirements.txt`)
- Windows users may also need [Npcap](https://npcap.com/)
- Administrator (Windows) or root (Linux/macOS) rights to capture packets

## Usage
Capture 20 packets (the default):

`python network_sniffer.py`

Capture 50 packets:

`python network_sniffer.py -c 50`

Capture only web traffic:

`python network_sniffer.py -f "tcp port 80 or tcp port 443"`

Show a payload preview:

`python network_sniffer.py --payload`

Choose an interface:

`python network_sniffer.py -i "Wi-Fi"`

| Option | Meaning | Default |
|---|---|---|
| `-i`, `--interface` | Network interface to sniff on | system default |
| `-c`, `--count` | Number of packets to capture | 20 |
| `-f`, `--filter` | Capture filter | `ip or ip6` |
| `--payload` | Show a short hex payload preview | off |

Press Ctrl+C to stop early.

## Output format
Each packet is printed as:

`[14:32:07] IPv4 | 192.168.1.5 -> 142.250.190.14 | TCP 52144 -> 443`

## What I practised
Packet capture, TCP/UDP/ICMP and IPv4/IPv6 basics, command-line arguments with `argparse`, and error handling.

## Responsible use
Only capture traffic on networks you own or have permission to test.
