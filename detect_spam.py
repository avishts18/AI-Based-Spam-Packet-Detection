from scapy.all import sniff
import joblib
import time
import ipaddress

model = joblib.load("spam_model.pkl")
last_time = time.time()

def detect(packet):
    global last_time
    current_time = time.time()
    time_interval = current_time - last_time
    last_time = current_time

    if packet.haslayer("IP"):
        length = len(packet)
        protocol_num = packet["IP"].proto
        src_ip = packet["IP"].src
        dst_ip = packet["IP"].dst
        src_ip_int = int(ipaddress.IPv4Address(src_ip))
        dst_ip_int = int(ipaddress.IPv4Address(dst_ip))
        src_port = None
        dst_port = None

        if packet.haslayer("TCP"):
            src_port = packet["TCP"].sport
            dst_port = packet["TCP"].dport
        elif packet.haslayer("UDP"):
            src_port = packet["UDP"].sport
            dst_port = packet["UDP"].dport

        if src_port is None:
            src_port = -1
        if dst_port is None:
            dst_port = -1

        features = [[length, protocol_num, src_ip_int, dst_ip_int, src_port, dst_port, time_interval]]
        prediction = model.predict(features)

        print(f"Packet Length: {length}, Protocol: {protocol_num}, Src IP: {src_ip}, Dst IP: {dst_ip}, Src Port: {src_port}, Dst Port: {dst_port}, Time Interval: {time_interval:.4f}s")
        if prediction == 1:
            print("Spam Packet Detected")
        else:
            print("Normal Packet")

sniff(prn=detect, count=10)