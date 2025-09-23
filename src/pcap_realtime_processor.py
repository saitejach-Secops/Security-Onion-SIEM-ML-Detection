import os
import glob
import time
import json
import requests
from scapy.all import PcapReader, IP, TCP, UDP, Scapy_Exception
import pandas as pd
import numpy as np
from decimal import Decimal

class RealTimePcapProcessor:
    def __init__(self, input_dir, poll_interval=5, flask_url='http://localhost:5680/predict', offset_file='offsets.json'):
        self.input_dir = input_dir
        self.poll_interval = poll_interval
        self.flask_url = flask_url
        self.offset_file = offset_file
        self.file_mtimes = self.load_mtimes()

    def load_mtimes(self):
        """ Load the saved file modification times from a JSON file """
        if os.path.exists(self.offset_file):
            with open(self.offset_file, 'r') as f:
                return json.load(f)
        return {}

    def save_mtimes(self):
        """ Save the current file modification times to a JSON file """
        with open(self.offset_file, 'w') as f:
            json.dump(self.file_mtimes, f)

    def initialize_mtimes(self):
        """ Initialize modification times for all existing files in the directory """
        pcap_files = glob.glob(os.path.join(self.input_dir, "so-pcap.*"))
        for pcap_file in pcap_files:
            if pcap_file not in self.file_mtimes:
                self.file_mtimes[pcap_file] = os.path.getmtime(pcap_file)
        self.save_mtimes()

    def get_latest_file(self):
        """ Monitor directory and get the latest file matching 'so-pcap.*' pattern. """
        pcap_files = glob.glob(os.path.join(self.input_dir, "so-pcap.*"))
        if not pcap_files:
            return None
        latest_file = max(pcap_files, key=os.path.getmtime)
        return latest_file

    def process_new_data(self, pcap_file, last_processed_time):
        """ Read and process packets with timestamp greater than last_processed_time """
        flow_features = {}
        
        try:
            with open(pcap_file, 'rb') as f:
                with PcapReader(f) as pcap_reader:
                    for packet in pcap_reader:
                        if not packet.haslayer(IP):
                            continue

                        packet_time = packet.time
                        if packet_time <= last_processed_time:
                            continue  # Skip packets that are not new

                        # Extract the flow key (5-tuple)
                        src_ip = packet[IP].src
                        dst_ip = packet[IP].dst
                        protocol = packet[IP].proto

                        if packet.haslayer(TCP):
                            src_port = packet[TCP].sport
                            dst_port = packet[TCP].dport
                        elif packet.haslayer(UDP):
                            src_port = packet[UDP].sport
                            dst_port = packet[UDP].dport
                        else:
                            continue  # Ignore non-TCP/UDP packets

                        flow_key = (src_ip, dst_ip, src_port, dst_port, protocol)

                        if flow_key not in flow_features:
                            flow_features[flow_key] = {
                                'dst_port': dst_port,
                                'protocol': protocol,
                                'start_time': packet_time,
                                'end_time': packet_time,
                                'total_fwd_packets': 0,
                                'total_rev_packets': 0,
                                'total_fwd_bytes': 0,
                                'total_rev_bytes': 0,
                                'fwd_packet_lengths': [],
                                'rev_packet_lengths': [],
                                'SYN Flag Cnt': 0,
                                'FIN Flag Cnt': 0,
                                'RST Flag Cnt': 0,
                                'PSH Flag Cnt': 0,
                                'ACK Flag Cnt': 0,
                                'URG Flag Cnt': 0,
                                'Fwd PSH Flags': 0,
                                'Bwd PSH Flags': 0,
                                'Fwd URG Flags': 0,
                                'Bwd URG Flags': 0
                            }

                        # Update flow features
                        if src_ip == flow_key[0]:  # Forward direction
                            flow_features[flow_key]['total_fwd_packets'] += 1
                            flow_features[flow_key]['total_fwd_bytes'] += len(packet)
                            flow_features[flow_key]['fwd_packet_lengths'].append(len(packet))
                            if TCP in packet:
                                flags = packet[TCP].flags
                                flow_features[flow_key]['SYN Flag Cnt'] += 1 if flags & 0x02 else 0
                                flow_features[flow_key]['FIN Flag Cnt'] += 1 if flags & 0x01 else 0
                                flow_features[flow_key]['RST Flag Cnt'] += 1 if flags & 0x04 else 0
                                flow_features[flow_key]['PSH Flag Cnt'] += 1 if flags & 0x08 else 0
                                flow_features[flow_key]['ACK Flag Cnt'] += 1 if flags & 0x10 else 0
                                flow_features[flow_key]['URG Flag Cnt'] += 1 if flags & 0x20 else 0
                                flow_features[flow_key]['Fwd PSH Flags'] += 1 if flags & 0x08 else 0
                                flow_features[flow_key]['Fwd URG Flags'] += 1 if flags & 0x20 else 0
                        else:  # Reverse direction
                            flow_features[flow_key]['total_rev_packets'] += 1
                            flow_features[flow_key]['total_rev_bytes'] += len(packet)
                            flow_features[flow_key]['rev_packet_lengths'].append(len(packet))
                            if TCP in packet:
                                flags = packet[TCP].flags
                                flow_features[flow_key]['Bwd PSH Flags'] += 1 if flags & 0x08 else 0
                                flow_features[flow_key]['Bwd URG Flags'] += 1 if flags & 0x20 else 0

                        # Update flow duration
                        flow_features[flow_key]['end_time'] = packet_time

            # Update file modification time after processing
            self.file_mtimes[pcap_file] = os.path.getmtime(pcap_file)
            self.save_mtimes()  # Save the updated modification times to disk

            # Calculate derived features for each flow
            for flow_key, features in flow_features.items():
                flow_duration = features['end_time'] - features['start_time']
                
                # Set flow_duration to 0.01 if it is less than or equal to 0 to avoid division errors
                if flow_duration <= 0:
                    flow_duration = 0.01

                total_packets = features['total_fwd_packets'] + features['total_rev_packets']
                total_bytes = features['total_fwd_bytes'] + features['total_rev_bytes']

                flow_data = {
                    'Dst Port': int(features['dst_port']),
                    'Protocol': int(features['protocol']),
                    'Flow Duration': float(flow_duration),
                    'Tot Fwd Pkts': int(features['total_fwd_packets']),
                    'Tot Bwd Pkts': int(features['total_rev_packets']),
                    'TotLen Fwd Pkts': int(features['total_fwd_bytes']),
                    'TotLen Bwd Pkts': int(features['total_rev_bytes']),
                    'Fwd Pkt Len Max': float(max(features['fwd_packet_lengths']) if features['fwd_packet_lengths'] else 0),
                    'Fwd Pkt Len Min': float(min(features['fwd_packet_lengths']) if features['fwd_packet_lengths'] else 0),
                    'Fwd Pkt Len Mean': float((sum(features['fwd_packet_lengths']) / features['total_fwd_packets']) if features['total_fwd_packets'] > 0 else 0),
                    'Fwd Pkt Len Std': float(np.std(features['fwd_packet_lengths']) if features['fwd_packet_lengths'] else 0),
                    'Bwd Pkt Len Max': float(max(features['rev_packet_lengths']) if features['rev_packet_lengths'] else 0),
                    'Bwd Pkt Len Min': float(min(features['rev_packet_lengths']) if features['rev_packet_lengths'] else 0),
                    'Bwd Pkt Len Mean': float((sum(features['rev_packet_lengths']) / features['total_rev_packets']) if features['total_rev_packets'] > 0 else 0),
                    'Bwd Pkt Len Std': float(np.std(features['rev_packet_lengths']) if features['rev_packet_lengths'] else 0),
                    'Flow Byts/s': float(total_bytes / flow_duration),
                    'Flow Pkts/s': float(total_packets / flow_duration),
                    'SYN Flag Cnt': int(features['SYN Flag Cnt']),
                    'FIN Flag Cnt': int(features['FIN Flag Cnt']),
                    'RST Flag Cnt': int(features['RST Flag Cnt']),
                    'PSH Flag Cnt': int(features['PSH Flag Cnt']),
                    'ACK Flag Cnt': int(features['ACK Flag Cnt']),
                    'URG Flag Cnt': int(features['URG Flag Cnt']),
                    'Fwd PSH Flags': int(features['Fwd PSH Flags']),
                    'Bwd PSH Flags': int(features['Bwd PSH Flags']),
                    'Fwd URG Flags': int(features['Fwd URG Flags']),
                    'Bwd URG Flags': int(features['Bwd URG Flags']),
                    'Fwd Pkts/s': float(features['total_fwd_packets'] / flow_duration),
                    'Bwd Pkts/s': float(features['total_rev_packets'] / flow_duration),
                    'Down/Up Ratio': float((features['total_rev_bytes'] / features['total_fwd_bytes']) if features['total_fwd_bytes'] > 0 else 0)
                }

                # Post the data to the Flask server
                response = requests.post(self.flask_url, json=flow_data)
                if response.status_code == 200:
                    # print(f"Prediction: {response.json()['prediction']}")
                    if response.json()['prediction'] != 'Benign':
                        print("Flow data sent to Machine learning server: ", flow_data)
                        print(f"Prediction: {response.json()['prediction']}")
                else:
                    print(f"Failed to get prediction: {response.status_code}, {response.text}")

        except Scapy_Exception as e:
            print(f"Error reading {pcap_file}: {e}")

    def run(self):
        """ Continuously monitor the directory and process updated files """
        print(f"Monitoring directory: {self.input_dir}")
        self.initialize_mtimes()  # Initialize modification times for existing files

        while True:
            latest_file = self.get_latest_file()
            if latest_file:
                file_mtime = os.path.getmtime(latest_file)
                last_processed_time = self.file_mtimes.get(latest_file, 0)
                
                if file_mtime > last_processed_time:
                    print(f"Processing file: {latest_file}")
                    self.process_new_data(latest_file, last_processed_time)
            time.sleep(self.poll_interval)

# Directory to monitor
input_dir = '/nsm/suripcap/1/'
processor = RealTimePcapProcessor(input_dir)
processor.run()