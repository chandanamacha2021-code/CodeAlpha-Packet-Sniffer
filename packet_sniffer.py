from scapy.all import sniff, IP, TCP, UDP

def process_packet(packet):
    if packet.haslayer(IP):
        src = packet[IP].src
        dst = packet[IP].dst
        proto = "TCP" if packet.haslayer(TCP) else "UDP" if packet.haslayer(UDP) else "OTHER"
        print(f"[{proto}] {src} -> {dst}")

print("Packet Sniffer Started...")
print("Press Ctrl+C to stop")
sniff(prn=process_packet, store=False)
