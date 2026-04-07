from scapy.all import sniff

# function to process packets
def packet_info(packet):

    print("Packet captured")

    if packet.haslayer("IP"):

        src = packet["IP"].src
        dst = packet["IP"].dst
        length = len(packet)

        print("Source IP:", src)
        print("Destination IP:", dst)
        print("Packet Length:", length)
        print("---------------------------")

# capture 5 packets
sniff(prn=packet_info, count=5)