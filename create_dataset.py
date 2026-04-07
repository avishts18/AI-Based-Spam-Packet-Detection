from scapy.all import sniff
import pandas as pd
import time

packets = []
last_time = time.time()

def collect(packet):
    global last_time
    current_time = time.time()
    time_interval = current_time - last_time
    last_time = current_time

    if packet.haslayer("IP"):
        length = len(packet)
        protocol = packet["IP"].proto
        src_ip = packet["IP"].src
        dst_ip = packet["IP"].dst
        src_port = None
        dst_port = None

        if packet.haslayer("TCP"):
            src_port = packet["TCP"].sport
            dst_port = packet["TCP"].dport
        elif packet.haslayer("UDP"):
            src_port = packet["UDP"].sport
            dst_port = packet["UDP"].dport

        packets.append([length, protocol, src_ip, dst_ip, src_port, dst_port, time_interval])

# capture 20 packets
sniff(prn=collect, count=20)

df = pd.DataFrame(packets, columns=["packet_length", "protocol", "src_ip", "dst_ip", "src_port", "dst_port", "time_interval"])

print(df)

# save dataset
df.to_csv("packets.csv", index=False)

print("Dataset saved")