from scapy.all import sniff, IP, TCP, UDP, Ether

# Function to process each captured packet
def analyze_packet(packet):
    print("="*50)
    
    # Ethernet Layer
    if packet.haslayer(Ether):
        ether = packet[Ether]
        print(f"[Ethernet] Source MAC: {ether.src}, Destination MAC: {ether.dst}, Type: {ether.type}")
    
    # IP Layer
    if packet.haslayer(IP):
        ip = packet[IP]
        print(f"[IP] Source: {ip.src} --> Destination: {ip.dst}")
        print(f"    Protocol: {ip.proto}, TTL: {ip.ttl}, Length: {ip.len}")

        # TCP Layer
        if packet.haslayer(TCP):
            tcp = packet[TCP]
            print(f"[TCP] Src Port: {tcp.sport}, Dst Port: {tcp.dport}, Flags: {tcp.flags}")

        # UDP Layer
        elif packet.haslayer(UDP):
            udp = packet[UDP]
            print(f"[UDP] Src Port: {udp.sport}, Dst Port: {udp.dport}, Length: {udp.len}")
    
    # Payload
    if packet.haslayer(Raw := getattr(packet, "load", None)):
        try:
            payload = packet[Raw].load.decode(errors="ignore")
            print(f"[Payload] {payload[:100]}...")  # print first 100 chars
        except:
            print("[Payload] Non-printable data")
    
    print("="*50 + "\n")

# Start sniffing packets
print("Starting packet capture... (Press Ctrl+C to stop)")
sniff(prn=analyze_packet, store=False)