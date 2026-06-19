from scapy.all import *
from scapy.layers.inet import IP, TCP, UDP, ICMP

def process_packet(packet):

    print("\n" + "="*50)
    print("PACKET CAPTURED")
    print("="*50)

    if packet.haslayer(IP):

        ip_layer = packet[IP]

        print(f"Source IP: {ip_layer.src}")
        print(f"Destination IP: {ip_layer.dst}")

        if packet.haslayer(TCP):
            print("Protocol: TCP")

        elif packet.haslayer(UDP):
            print("Protocol: UDP")

        elif packet.haslayer(ICMP):
            print("Protocol: ICMP")

        else:
            print("Protocol: Other")

        print(f"Packet Length: {len(packet)} bytes")

        try:
            payload = bytes(packet.payload)
            print(f"Payload: {payload[:50].decode(errors='ignore')}")
        except:
            print("Payload: Unable to decode")

print("Starting Packet Sniffer...")

# Change interface name if needed
sniff(iface="Wi-Fi", prn=process_packet, store=False)