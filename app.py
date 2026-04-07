from flask import Flask, render_template, request, jsonify
import joblib
from scapy.all import sniff
import threading
import time
import ipaddress

app = Flask(__name__)

model = joblib.load("spam_model.pkl")

detections = []
last_time = time.time()

def detect_packet(packet):
    global last_time
    current_time = time.time()
    time_interval = current_time - last_time
    last_time = current_time

    if packet.haslayer("IP"):
        length = len(packet)
        protocol_num = packet["IP"].proto
        protocol = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(protocol_num, str(protocol_num))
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

        detection = f"Packet Captured\nPacket Length: {length}\nProtocol: {protocol}\nSource IP: {src_ip}\nDestination IP: {dst_ip}\nSource Port: {src_port}\nDestination Port: {dst_port}\nTime Interval: {time_interval:.4f}s\n"
        if prediction == 1:
            detection += "⚠ Spam Packet Detected"
        else:
            detection += "Normal Packet"
        detections.append(detection)

@app.route('/')
def index():
    return render_template('index.html', detections=detections)

@app.route('/get_detections')
def get_detections():
    return jsonify(detections)

@app.route('/start_capture')
def start_capture():
    thread = threading.Thread(target=lambda: sniff(prn=detect_packet, count=10))
    thread.start()
    return "Capture started"

if __name__ == '__main__':
    app.run(debug=True)