from scapy.all import *


# I will be creating functions that can be used as a parameter for prn
# to execute on each packet
# these functions will represent different pieces of packet analysis

# stage 1: packet summaries
def packet_summary(pkt):
    print(pkt.summary())


# stage 2: check packet layer, ports, and IPs 


# sniff() will take count (number of packets to sniff)
# and prn (an action to call for each packet)
net_capture = sniff(count=20, prn=packet_summary)


