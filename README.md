# AI Spam Packet Detection

This project uses machine learning to detect spam packets in network traffic based on multiple features.

## Features Analyzed

- Packet length
- Protocol (TCP, UDP, ICMP)
- Source and destination IP addresses
- Source and destination port numbers
- Time interval between packets

## Detection Capabilities

- Identifies repeated requests from the same source
- Detects suspicious sources based on traffic patterns
- Analyzes packet frequency and timing

## Files

- `create_dataset.py`: Captures network packets and creates a dataset with multiple features.
- `train_model.py`: Trains a decision tree model on the dataset.
- `detect_spam.py`: Uses the trained model to detect spam in live packet capture (command line).
- `packet_capture.py`: Simple packet capture script.
- `app.py`: Flask web app for real-time detection.

## Setup

1. Install dependencies: `pip install -r requirements.txt`
2. Run `python create_dataset.py` to create dataset.
3. Run `python train_model.py` to train the model.
4. Run `python app.py` to start the web app, or `python detect_spam.py` for command line detection.

## Requirements

- Python 3.14+
- Scapy (for packet capture)
- Pandas, Scikit-learn, Joblib (for ML)
- Flask (for web app)