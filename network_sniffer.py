import argparse
from datetime import datetime
from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, Raw, conf
def describe_packet(packet, show_payload=False, payload_limit=48):
    timestamp = datetime.now().strftime("%H:%M:%S")
    src = "Unknown"
    dst = "Unknown"
    if IP in packet:
       src = packet[IP].src
       dst = packet[IP].dst
       ip_version = "IPv4"
    elif IPv6 in packet:
       src = packet[IPv6].src
       dst = packet[IPv6].dst
       ip_version = "IPv6"
    else:
       ip_version = "Non-IP"
    if TCP in packet:
       protocol = (
            f"TCP {packet[TCP].sport} "
            f"-> {packet[TCP].dport}"
       )
    elif UDP in packet:
       protocol = (
            f"UDP {packet[UDP].sport} "
            f"-> {packet[UDP].dport}"
       )
    elif ICMP in packet:
       protocol = "ICMP"
    else:
       protocol = packet.lastlayer().name
    payload = ""
    if show_payload and Raw in packet:
       raw = bytes(packet[Raw].load)
       preview = raw[:payload_limit].hex(" ")
       suffix = " ..." if len(raw) > payload_limit else ""
       payload = (
            f" | Payload: {preview}{suffix}"
       )
    print(
       f"[{timestamp}] {ip_version} | "
       f"{src} -> {dst} | {protocol}{payload}"
    )
def main():
    parser = argparse.ArgumentParser(
       description="Basic Network Sniffer"
    )
    parser.add_argument(
       "-i", "--interface",
       help="Network interface name"
    )
    parser.add_argument(
       "-c", "--count",
       type=int,
       default=20,
       help="Number of packets to capture"
    )
    parser.add_argument(
       "-f", "--filter",
       default="ip or ip6",
       help="Packet capture filter"
    )
    parser.add_argument(
       "--payload",
       action="store_true",
       help="Show a short hexadecimal payload preview"
    )
    args = parser.parse_args()
    if args.count < 1:
       parser.error("--count must be at least 1")
    print("\n================================")
    print("       BASIC NETWORK SNIFFER")
    print("================================")
    print("Interface:", args.interface or conf.iface)
    print("Filter:", args.filter)
    print("Packet Limit:", args.count)
    print("\nCapturing packets...\n")
    try:
       sniff(
            iface=args.interface,
            filter=args.filter,
            prn=lambda pkt: describe_packet(
              pkt, args.payload
            ),
            count=args.count,
            store=False
       )
    except PermissionError:
       print("Permission denied.")
       print("Run as Administrator or root.")
    except OSError as error:
       print("Capture error:", error)
       print("Check interface name and capture permissions.")
       print("Windows users may need Npcap.")
    except KeyboardInterrupt:
       print("\nCapture stopped.")
if __name__ == "__main__":
    main()
