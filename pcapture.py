from scapy.all import *


# I will be creating functions that can be used as a parameter for prn
# to execute on each packet
# these functions will represent different pieces of packet analysis

# stage 1: packet summaries
def packet_summary(pkt):
    print(pkt.summary())

# stage 2: check packet layer, ports, and IPs 
def packet_info_fields(pkt):

    # if packet has IP layer, print its source and destination IPs
    if IP in pkt:
        print("INTERNET PROTOCOL (IP)")
        print(f"Source IP Address: {pkt[IP].src}")
        print(f"Destination IP Address:{pkt[IP].dst}")

    # if packet has TCP layer, print the source and destination ports
    if TCP in pkt:
        print("TRANSMISSION CONTROL PROTOCOL (TCP)")
        print(f"Source Port: {pkt[TCP].sport}")
        print(f"Destination Port: {pkt[TCP].dport}")

    # if packet has UDP layer, print its fields
    if UDP in pkt:
        print("USER DATAGRAM PROTOCOL (UDP)")
        print(f"UDP Source Port: {pkt[UDP].sport}")
        print(f"UDP Destination Port: {pkt[UDP].dport}")
        print(f"UDP Length: {pkt[UDP].len}")
        print(f"UDP Checksum: {pkt[UDP].chksum}")

    #line of space in between each packet's info
    print()

# stage 5: detect a network scan
# hold IP:ports tried (set) pairs inside a dictionary
ports_by_ip = {}
alerted_ips = set()

def detect_scan(pkt):
    if IP in pkt and TCP in pkt and pkt[TCP].flags == "S":
        src = pkt[IP].src
        port = pkt[TCP].dport

        if src not in ports_by_ip:
            ports_by_ip[src] = set()
        ports_by_ip[src].add(port)

        # detect if a network scan is possibly happening by setting an alert 
        # if too many different ports are detected in the packets

        if len(ports_by_ip[src]) > 10:
            if src not in alerted_ips:
                print(f"ALERT: possible port scan from {src}!")
                alerted_ips.add(src)


# sniff() will take count (number of packets to sniff)
# and prn (an action to call for each packet)
# uncomment the lines below to check each stage

# stage 1:
#net_capture = sniff(count=20, prn=packet_summary)

# stage 2:
#net_capture = sniff(count=20, prn=packet_info_fields)

# stage 3: filter stage 2's results by layer 
#net_capture = sniff(count=4, filter='udp port 53', prn=packet_info_fields)

# stage 4: write the packet info to a .pcap file
#net_capture = sniff(count=20, prn=packet_info_fields)
#wrpcap("/captures/stage4.pcap", net_capture)

# open the .pcap file from stage 4 in wireshark and compare contents to terminal output

# stage 5: detect a network scan
net_capture = sniff(filter="tcp", prn=detect_scan)
