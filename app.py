import streamlit as st
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
import subprocess
import os
import time
import threading
from datetime import datetime, timedelta
import plotly.express as px
import plotly.graph_objects as go
from collections import Counter, deque, defaultdict
import psutil
from scipy import stats
import re

st.set_page_config(page_title="Complete Anomaly Detection System", layout="wide")
st.title("🛡️ Complete Network Anomaly Detection System")

# Session state initialization
if 'live_data' not in st.session_state:
    st.session_state.live_data = deque(maxlen=5000)
if 'file_data' not in st.session_state:
    st.session_state.file_data = []
if 'baseline_established' not in st.session_state:
    st.session_state.baseline_established = False
if 'baseline_stats' not in st.session_state:
    st.session_state.baseline_stats = {}
if 'capture_process' not in st.session_state:
    st.session_state.capture_process = None
if 'is_capturing' not in st.session_state:
    st.session_state.is_capturing = False
if 'anomaly_log' not in st.session_state:
    st.session_state.anomaly_log = []
if 'current_mode' not in st.session_state:
    st.session_state.current_mode = "Upload File"

# Sidebar Configuration
st.sidebar.header("🔧 Configuration")

# Mode Selection
capture_mode = st.sidebar.radio("Analysis Mode", ["Upload File", "Live Capture"])

# Update mode and clear data when switching
if capture_mode != st.session_state.current_mode:
    st.session_state.current_mode = capture_mode
    st.session_state.anomaly_log = []
    st.session_state.baseline_established = False
    if capture_mode == "Upload File":
        st.session_state.file_data = []
    else:
        st.session_state.live_data.clear()

# Live capture settings (only show when in live mode)
if capture_mode == "Live Capture":
    st.sidebar.subheader("Live Capture Settings")
    
    def get_network_interfaces():
        """Get list of available network interfaces"""
        try:
            result = subprocess.run(['tshark', '-D'], capture_output=True, text=True, timeout=10)
            if result.returncode == 0:
                interfaces = []
                for line in result.stdout.strip().split('\n'):
                    if line and not line.startswith('Running'):
                        parts = line.split('.', 1)
                        if len(parts) > 1:
                            interface_info = parts[1].strip()
                            interfaces.append(interface_info)
                return interfaces
            return ["Default Interface"]
        except Exception:
            return ["Default Interface", "Wi-Fi", "Ethernet", "Loopback"]
    
    available_interfaces = get_network_interfaces()
    selected_interface = st.sidebar.selectbox("Network Interface", available_interfaces)
    interface_name = selected_interface.split('(')[0].strip() if selected_interface != "Default Interface" else None
    
    capture_duration = st.sidebar.slider("Capture Duration (seconds)", 10, 300, 60)
    packet_limit = st.sidebar.slider("Max Packets to Capture", 100, 5000, 1000)
    capture_filter = st.sidebar.text_input("Capture Filter (BPF syntax)", 
                                          placeholder="e.g., tcp port 80 or udp port 53")
    update_interval = st.sidebar.slider("Update Interval (seconds)", 1, 10, 3)

# Detection Settings
st.sidebar.subheader("Detection Categories")
detect_size_anomalies = st.sidebar.checkbox("Size Anomalies", value=True)
detect_rate_anomalies = st.sidebar.checkbox("Traffic Rate Anomalies", value=True) 
detect_port_anomalies = st.sidebar.checkbox("Port Scanning", value=True)
detect_protocol_anomalies = st.sidebar.checkbox("Protocol Anomalies", value=True)
detect_statistical_anomalies = st.sidebar.checkbox("Statistical Anomalies", value=True)
detect_behavioral_anomalies = st.sidebar.checkbox("Behavioral Anomalies", value=True)

# Thresholds
st.sidebar.subheader("Thresholds")
size_threshold_upper = st.sidebar.slider("Large Packet Threshold", 500, 9000, 1500)
size_threshold_lower = st.sidebar.slider("Small Packet Threshold", 1, 200, 50)
rate_threshold = st.sidebar.slider("High Rate Threshold (pps)", 10, 1000, 100)
port_scan_threshold = st.sidebar.slider("Port Scan Detection (ports/min)", 5, 100, 20)
statistical_sensitivity = st.sidebar.slider("Statistical Sensitivity", 1.0, 5.0, 2.5, 0.1)

# Known threat indicators
SUSPICIOUS_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995, 1337, 31337, 4444, 6667, 6969]
MALWARE_SIGNATURES = {
    'dns_tunneling': r'[a-f0-9]{32,}\..*',
    'base64_dns': r'[A-Za-z0-9+/]{20,}=*\..*',
    'dga_domains': r'^[a-z]{8,}\.(?:com|net|org|info)$',
}
HIGH_RISK_PROTOCOLS = ['IRC', 'P2P', 'BitTorrent', 'Tor']
EXPECTED_PROTOCOLS = ["TCP", "UDP", "TLS", "QUIC", "HTTP", "HTTP2", "DNS", "ARP", "ICMP"]

def check_tshark_available():
    """Check if tshark is available and get path"""
    tshark_paths = [
        "tshark",
        "C:\\Program Files\\Wireshark\\tshark.exe",
        "/usr/bin/tshark",
        "/usr/local/bin/tshark",
    ]
    
    for tshark_path in tshark_paths:
        try:
            subprocess.run([tshark_path, "--version"], capture_output=True, check=True, timeout=5)
            return tshark_path
        except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired):
            continue
    return None

def extract_packet_data_from_file(file_path, tshark_path="tshark"):
    """Extract packet data from uploaded file using tshark"""
    cmd = [
        tshark_path, "-r", file_path,
        "-T", "fields",
        "-E", "separator=,",
        "-e", "frame.time_epoch",
        "-e", "frame.time",
        "-e", "ip.src",
        "-e", "ip.dst", 
        "-e", "_ws.col.Protocol",
        "-e", "frame.len",
        "-e", "tcp.srcport",
        "-e", "tcp.dstport"
    ]
    
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
        return result.stdout
    except subprocess.CalledProcessError as e:
        st.error(f"Error running tshark: {e}")
        return None

def start_live_capture(interface, duration, packet_limit, capture_filter, tshark_path):
    """Start live packet capture using tshark"""
    try:
        cmd = [tshark_path]
        
        if interface and interface != "Default Interface":
            cmd.extend(["-i", interface])
        
        if capture_filter:
            cmd.extend(["-f", capture_filter])
        
        cmd.extend(["-a", f"duration:{duration}"])
        cmd.extend(["-c", str(packet_limit)])
        
        cmd.extend([
            "-T", "fields",
            "-E", "separator=,",
            "-e", "frame.time_epoch",
            "-e", "frame.time",
            "-e", "ip.src",
            "-e", "ip.dst", 
            "-e", "_ws.col.Protocol",
            "-e", "frame.len",
            "-e", "tcp.srcport",
            "-e", "tcp.dstport"
        ])
        
        process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, 
                                 text=True, bufsize=1, universal_newlines=True)
        
        return process
        
    except Exception as e:
        st.error(f"Failed to start capture: {e}")
        return None

def parse_packet_line(line):
    """Parse a single packet line from tshark output"""
    try:
        fields = line.strip().split(',')
        while len(fields) < 8:
            fields.append('')
        
        # Handle potential extra columns by taking only first 8
        fields = fields[:8]
        
        packet = {
            'timestamp': float(fields[0]) if fields[0] else time.time(),
            'time_str': fields[1] if fields[1] else datetime.now().strftime('%H:%M:%S'),
            'src_ip': fields[2] if fields[2] else 'Unknown',
            'dst_ip': fields[3] if fields[3] else 'Unknown', 
            'protocol': fields[4] if fields[4] else 'Unknown',
            'length': int(fields[5]) if fields[5].isdigit() else 0,
            'src_port': fields[6] if fields[6] else '',
            'dst_port': fields[7] if fields[7] else '',
            'anomaly': None
        }
        
        return packet
    except Exception as e:
        return None

class AdvancedAnomalyDetector:
    def __init__(self):
        self.baseline_window = 100
        self.time_windows = {
            'short': 60,
            'medium': 300,
            'long': 900
        }
        
    def establish_baseline(self, packets):
        """Establish normal traffic baseline"""
        if len(packets) < self.baseline_window:
            return False
            
        recent_packets = list(packets)[-self.baseline_window:] if hasattr(packets, '__iter__') and not isinstance(packets, (str, bytes)) else packets[-self.baseline_window:]
        
        sizes = [p['length'] for p in recent_packets if p['length'] > 0]
        intervals = []
        for i in range(1, len(recent_packets)):
            interval = recent_packets[i]['timestamp'] - recent_packets[i-1]['timestamp']
            if interval > 0:
                intervals.append(interval)
        
        protocols = [p['protocol'] for p in recent_packets]
        sources = [p['src_ip'] for p in recent_packets]
        destinations = [p['dst_ip'] for p in recent_packets]
        
        st.session_state.baseline_stats = {
            'size_mean': np.mean(sizes) if sizes else 0,
            'size_std': np.std(sizes) if sizes else 0,
            'interval_mean': np.mean(intervals) if intervals else 0,
            'interval_std': np.std(intervals) if intervals else 0,
            'common_protocols': Counter(protocols).most_common(5),
            'unique_sources': len(set(sources)),
            'unique_destinations': len(set(destinations)),
            'timestamp': time.time()
        }
        
        st.session_state.baseline_established = True
        return True
    
    def detect_size_anomalies(self, packet):
        """Detect packet size anomalies"""
        anomalies = []
        size = packet['length']
        
        if size > size_threshold_upper:
            severity = "HIGH" if size > size_threshold_upper * 2 else "MEDIUM"
            anomalies.append({
                'type': 'Large Packet',
                'severity': severity,
                'description': f'Packet size {size} bytes exceeds threshold',
                'value': size,
                'threshold': size_threshold_upper
            })
        elif size < size_threshold_lower and size > 0:
            anomalies.append({
                'type': 'Small Packet',
                'severity': 'MEDIUM',
                'description': f'Unusually small packet: {size} bytes',
                'value': size,
                'threshold': size_threshold_lower
            })
        
        return anomalies
    
    def detect_statistical_anomalies(self, packet, packets):
        """Detect statistical anomalies using z-score"""
        anomalies = []
        
        if not st.session_state.baseline_established:
            return anomalies
        
        baseline = st.session_state.baseline_stats
        
        if baseline['size_std'] > 0:
            z_score = abs(packet['length'] - baseline['size_mean']) / baseline['size_std']
            if z_score > statistical_sensitivity:
                severity = "HIGH" if z_score > statistical_sensitivity * 2 else "MEDIUM"
                anomalies.append({
                    'type': 'Statistical Size Anomaly',
                    'severity': severity,
                    'description': f'Packet size deviates {z_score:.2f} standard deviations from baseline',
                    'value': z_score,
                    'threshold': statistical_sensitivity
                })
        
        return anomalies
    
    def detect_port_scanning(self, packets):
        """Detect port scanning activities"""
        anomalies = []
        now = time.time()
        
        # Get recent packets based on mode
        if capture_mode == "Live Capture":
            recent_packets = [p for p in packets if now - p['timestamp'] <= 60]
        else:
            # For file analysis, use a different time window approach
            if len(packets) > 100:
                recent_packets = packets[-100:]  # Last 100 packets
            else:
                recent_packets = packets
        
        source_activities = defaultdict(lambda: {'ports': set(), 'destinations': set()})
        
        for packet in recent_packets:
            src = packet['src_ip']
            dst = packet['dst_ip']
            dst_port = packet.get('dst_port', '')
            
            if src != 'Unknown' and dst != 'Unknown':
                if dst_port and dst_port.isdigit():
                    source_activities[src]['ports'].add(int(dst_port))
                source_activities[src]['destinations'].add(dst)
        
        for src_ip, activity in source_activities.items():
            ports_per_window = len(activity['ports'])
            destinations = len(activity['destinations'])
            
            if ports_per_window >= port_scan_threshold:
                severity = "HIGH" if ports_per_window > port_scan_threshold * 2 else "MEDIUM"
                anomalies.append({
                    'type': 'Port Scanning',
                    'severity': severity,
                    'description': f'{src_ip} accessed {ports_per_window} different ports',
                    'source_ip': src_ip,
                    'value': ports_per_window,
                    'threshold': port_scan_threshold,
                    'destinations': destinations
                })
        
        return anomalies
    
    def detect_protocol_anomalies(self, packet, packets):
        """Detect unusual protocol usage"""
        anomalies = []
        protocol = packet['protocol']
        
        if protocol in HIGH_RISK_PROTOCOLS:
            anomalies.append({
                'type': 'High-Risk Protocol',
                'severity': 'HIGH',
                'description': f'Detected high-risk protocol: {protocol}',
                'protocol': protocol
            })
        
        if protocol not in EXPECTED_PROTOCOLS and protocol != 'Unknown':
            anomalies.append({
                'type': 'Unexpected Protocol',
                'severity': 'MEDIUM',
                'description': f'Unexpected protocol detected: {protocol}',
                'protocol': protocol
            })
        
        return anomalies
    
    def detect_dns_anomalies(self, packet):
        """Detect DNS-based attacks and tunneling"""
        anomalies = []
        
        if packet.get('dst_port') == '53' or packet.get('src_port') == '53':
            dst_ip = packet['dst_ip']
            
            for signature_name, pattern in MALWARE_SIGNATURES.items():
                if re.search(pattern, dst_ip):
                    anomalies.append({
                        'type': 'DNS Anomaly',
                        'severity': 'HIGH',
                        'description': f'Potential {signature_name} detected in DNS query',
                        'destination': dst_ip,
                        'pattern': signature_name
                    })
        
        return anomalies
    
    def detect_behavioral_anomalies(self, packet, packets):
        """Detect behavioral anomalies like beaconing"""
        anomalies = []
        
        if len(packets) < 50:
            return anomalies
        
        src_ip = packet['src_ip']
        dst_ip = packet['dst_ip']
        
        # Look for beaconing behavior
        connection_packets = [
            p for p in packets 
            if p['src_ip'] == src_ip and p['dst_ip'] == dst_ip
        ]
        
        # Take recent connections for live mode, or last N for file mode
        if capture_mode == "Live Capture":
            now = time.time()
            connection_packets = [p for p in connection_packets if now - p['timestamp'] <= 300]
        else:
            connection_packets = connection_packets[-20:]  # Last 20 connections
        
        if len(connection_packets) >= 5:
            intervals = []
            for i in range(1, len(connection_packets)):
                interval = connection_packets[i]['timestamp'] - connection_packets[i-1]['timestamp']
                intervals.append(interval)
            
            if len(intervals) >= 3:
                interval_std = np.std(intervals)
                interval_mean = np.mean(intervals)
                
                if interval_mean > 0 and interval_std / interval_mean < 0.1:
                    anomalies.append({
                        'type': 'Potential Beaconing',
                        'severity': 'HIGH',
                        'description': f'Regular communication pattern detected between {src_ip} and {dst_ip}',
                        'source_ip': src_ip,
                        'destination_ip': dst_ip,
                        'interval_consistency': interval_std / interval_mean,
                        'packet_count': len(connection_packets)
                    })
        
        return anomalies
    
    def detect_traffic_rate_anomalies(self, packets):
        """Detect unusual traffic rate patterns"""
        anomalies = []
        
        if capture_mode == "Live Capture":
            now = time.time()
            for window_name, window_size in self.time_windows.items():
                recent_packets = [p for p in packets if now - p['timestamp'] <= window_size]
                rate = len(recent_packets) / window_size
                
                if rate > rate_threshold:
                    severity = "HIGH" if rate > rate_threshold * 3 else "MEDIUM"
                    anomalies.append({
                        'type': f'High Traffic Rate ({window_name})',
                        'severity': severity,
                        'description': f'Traffic rate of {rate:.2f} pps in {window_name} window exceeds threshold',
                        'value': rate,
                        'threshold': rate_threshold,
                        'window': window_name
                    })
        else:
            # For file analysis, check packet density in chunks
            if len(packets) > 100:
                chunk_size = min(100, len(packets) // 10)
                for i in range(0, len(packets) - chunk_size, chunk_size):
                    chunk = packets[i:i + chunk_size]
                    if len(chunk) > 1:
                        time_span = chunk[-1]['timestamp'] - chunk[0]['timestamp']
                        if time_span > 0:
                            rate = len(chunk) / time_span
                            if rate > rate_threshold:
                                severity = "HIGH" if rate > rate_threshold * 3 else "MEDIUM"
                                anomalies.append({
                                    'type': 'High Traffic Rate (File Analysis)',
                                    'severity': severity,
                                    'description': f'Traffic rate of {rate:.2f} pps detected in packet range {i}-{i+chunk_size}',
                                    'value': rate,
                                    'threshold': rate_threshold
                                })
                                break  # Avoid too many similar alerts
        
        return anomalies

# Initialize detector
detector = AdvancedAnomalyDetector()

def comprehensive_anomaly_detection(packet, packets):
    """Run all enabled anomaly detection methods"""
    all_anomalies = []
    
    # Establish baseline if needed
    if not st.session_state.baseline_established and len(packets) >= 100:
        detector.establish_baseline(packets)
    
    if detect_size_anomalies:
        all_anomalies.extend(detector.detect_size_anomalies(packet))
    
    if detect_statistical_anomalies:
        all_anomalies.extend(detector.detect_statistical_anomalies(packet, packets))
    
    if detect_protocol_anomalies:
        all_anomalies.extend(detector.detect_protocol_anomalies(packet, packets))
    
    all_anomalies.extend(detector.detect_dns_anomalies(packet))
    
    if detect_behavioral_anomalies:
        all_anomalies.extend(detector.detect_behavioral_anomalies(packet, packets))
    
    # Run less frequently for performance
    packet_index = len(packets)
    if detect_port_anomalies and packet_index % 50 == 0:
        port_anomalies = detector.detect_port_scanning(packets)
        all_anomalies.extend(port_anomalies)
    
    if detect_rate_anomalies and packet_index % 100 == 0:
        rate_anomalies = detector.detect_traffic_rate_anomalies(packets)
        all_anomalies.extend(rate_anomalies)
    
    return all_anomalies

def log_anomaly(anomaly, packet):
    """Log detected anomaly with timestamp"""
    log_entry = {
        'timestamp': datetime.now(),
        'anomaly': anomaly,
        'packet_info': {
            'src_ip': packet['src_ip'],
            'dst_ip': packet['dst_ip'],
            'protocol': packet['protocol'],
            'length': packet['length']
        }
    }
    st.session_state.anomaly_log.append(log_entry)
    
    if len(st.session_state.anomaly_log) > 100:
        st.session_state.anomaly_log.pop(0)

def analyze_packets(packets):
    """Analyze all packets for anomalies"""
    progress_bar = st.progress(0)
    status_text = st.empty()
    
    anomaly_count = 0
    total_packets = len(packets)
    
    for i, packet in enumerate(packets):
        # Update progress
        progress = (i + 1) / total_packets
        progress_bar.progress(progress)
        status_text.text(f"Analyzing packet {i + 1} of {total_packets}")
        
        # Detect anomalies
        detected_anomalies = comprehensive_anomaly_detection(packet, packets[:i+1])
        
        # Log anomalies
        for anomaly in detected_anomalies:
            log_anomaly(anomaly, packet)
            anomaly_count += 1
    
    progress_bar.empty()
    status_text.empty()
    
    return anomaly_count

# Main Application Logic
if capture_mode == "Upload File":
    st.subheader("📁 File Upload Analysis")
    
    uploaded_file = st.file_uploader("Upload a .pcap or .pcapng file", type=["pcap", "pcapng"])
    
    if uploaded_file:
        tshark_path = check_tshark_available()
        
        if not tshark_path:
            st.error("⚠️ tshark is not available on this system.")
            st.info("Please install Wireshark and ensure tshark is in your PATH.")
        else:
            with st.spinner("Processing file, please wait..."):
                # Save uploaded file
                file_path = "temp_capture.pcapng"
                with open(file_path, "wb") as f:
                    f.write(uploaded_file.getbuffer())
                
                # Extract packet data
                raw_data = extract_packet_data_from_file(file_path, tshark_path)
                
                if raw_data:
                    # Parse data
                    lines = [line for line in raw_data.strip().split("\n") if line.strip()]
                    
                    if lines:
                        st.session_state.file_data = []
                        
                        for line in lines:
                            packet = parse_packet_line(line)
                            if packet:
                                st.session_state.file_data.append(packet)
                        
                        st.success(f"✅ Successfully loaded {len(st.session_state.file_data)} packets")
                        
                        # Analyze packets for anomalies
                        if st.button("🔍 Start Anomaly Analysis"):
                            st.session_state.anomaly_log = []  # Clear previous results
                            anomaly_count = analyze_packets(st.session_state.file_data)
                            st.success(f"🎯 Analysis complete! Found {anomaly_count} anomalies")
                    
                    else:
                        st.error("No packet data could be extracted from the file.")
                else:
                    st.error("Failed to extract data from the uploaded file.")
                
                # Cleanup
                try:
                    os.remove(file_path)
                except OSError:
                    pass

else:  # Live Capture mode
    st.subheader("🔴 Live Network Capture")
    
    tshark_path = check_tshark_available()
    
    if not tshark_path:
        st.error("⚠️ tshark is not available on this system.")
        st.info("Please install Wireshark and ensure tshark is in your PATH.")
    else:
        col1, col2, col3 = st.columns(3)
        
        with col1:
            if st.button("🔴 Start Live Capture", disabled=st.session_state.is_capturing):
                if not st.session_state.is_capturing:
                    st.session_state.capture_process = start_live_capture(
                        interface_name, capture_duration, packet_limit, capture_filter, tshark_path
                    )
                    if st.session_state.capture_process:
                        st.session_state.is_capturing = True
                        st.session_state.live_data.clear()
                        st.success("🟢 Capture started!")
                        st.rerun()
        
        with col2:
            if st.button("⏹️ Stop Capture", disabled=not st.session_state.is_capturing):
                if st.session_state.capture_process:
                    st.session_state.capture_process.terminate()
                    st.session_state.capture_process = None
                st.session_state.is_capturing = False
                st.info("⏸️ Capture stopped.")
                st.rerun()
        
        with col3:
            if st.button("🗑️ Clear Data"):
                st.session_state.live_data.clear()
                st.session_state.anomaly_log = []
                st.session_state.baseline_established = False
                st.info("📭 Data cleared.")
                st.rerun()
        
        # Live capture processing
        if st.session_state.is_capturing and st.session_state.capture_process:
            status_placeholder = st.empty()
            
            try:
                if st.session_state.capture_process.poll() is None:
                    line = st.session_state.capture_process.stdout.readline()
                    
                    if line:
                        packet = parse_packet_line(line)
                        if packet:
                            st.session_state.live_data.append(packet)
                            
                            # Real-time anomaly detection
                            detected_anomalies = comprehensive_anomaly_detection(
                                packet, list(st.session_state.live_data)
                            )
                            
                            for anomaly in detected_anomalies:
                                log_anomaly(anomaly, packet)
                
                if st.session_state.capture_process.poll() is not None:
                    st.session_state.is_capturing = False
                    status_placeholder.info("🟡 Capture completed.")
                else:
                    status_placeholder.success("🟢 Capturing... (live)")
                    
            except Exception as e:
                st.error(f"Capture error: {e}")
                st.session_state.is_capturing = False

# Display Analysis Results (common for both modes)
current_data = st.session_state.file_data if capture_mode == "Upload File" else list(st.session_state.live_data)

if current_data:
    # Baseline Status
    col1, col2 = st.columns([2, 1])
    
    with col1:
        st.subheader("🎯 Anomaly Detection Status")
        
        if st.session_state.baseline_established:
            st.success("✅ Baseline established - Active monitoring")
            baseline = st.session_state.baseline_stats
            
            with st.expander("📊 Baseline Statistics"):
                col_a, col_b, col_c = st.columns(3)
                with col_a:
                    st.metric("Avg Packet Size", f"{baseline['size_mean']:.0f} bytes")
                    st.metric("Size Std Dev", f"{baseline['size_std']:.0f}")
                with col_b:
                    st.metric("Avg Interval", f"{baseline['interval_mean']:.3f} sec")
                    st.metric("Unique Sources", baseline['unique_sources'])
                with col_c:
                    st.metric("Unique Destinations", baseline['unique_destinations'])
                    st.write("**Common Protocols:**")
                    for proto, count in baseline['common_protocols'][:3]:
                        st.write(f"• {proto}: {count}")
        else:
            packets_needed = detector.baseline_window - len(current_data)
            if packets_needed > 0:
                st.warning(f"📈 Establishing baseline... Need {packets_needed} more packets")
            else:
                st.info("📊 Ready to establish baseline")
    
    with col2:
        st.subheader("🚨 Alert Summary")
        if st.session_state.anomaly_log:
            recent_anomalies = st.session_state.anomaly_log[-5:]
            
            for log_entry in reversed(recent_anomalies):
                anomaly = log_entry['anomaly']
                severity_color = {
                    'HIGH': '🔴',
                    'MEDIUM': '🟡', 
                    'LOW': '🟢'
                }.get(anomaly['severity'], '🔵')
                
                st.write(f"{severity_color} **{anomaly['type']}**")
                st.caption(f"{log_entry['timestamp'].strftime('%H:%M:%S')} - {anomaly['description']}")
        else:
            st.info("No anomalies detected yet")

    # Detailed Analysis Tabs
    st.subheader("🔍 Detailed Analysis")
    
    tab1, tab2, tab3, tab4, tab5 = st.tabs(["🚨 Active Alerts", "📊 Overview", "📈 Trends", "🎯 Detection Rules", "📋 Anomaly Log"])
    
    with tab1:
        if st.session_state.anomaly_log:
            # Group recent anomalies by type
            recent_anomalies = [log for log in st.session_state.anomaly_log 
                              if (datetime.now() - log['timestamp']).seconds < 300]
            
            if recent_anomalies:
                anomaly_types = {}
                for log_entry in recent_anomalies:
                    anomaly_type = log_entry['anomaly']['type']
                    if anomaly_type not in anomaly_types:
                        anomaly_types[anomaly_type] = []
                    anomaly_types[anomaly_type].append(log_entry)
                
                for anomaly_type, logs in anomaly_types.items():
                    st.warning(f"**{anomaly_type}**: {len(logs)} occurrences in last 5 minutes")
                    
                    with st.expander(f"Details for {anomaly_type}"):
                        for log_entry in logs[-3:]:
                            anomaly = log_entry['anomaly']
                            packet_info = log_entry['packet_info']
                            
                            st.write(f"**Time**: {log_entry['timestamp'].strftime('%H:%M:%S')}")
                            st.write(f"**Severity**: {anomaly['severity']}")
                            st.write(f"**Description**: {anomaly['description']}")
                            st.write(f"**Source**: {packet_info['src_ip']} → **Destination**: {packet_info['dst_ip']}")
                            st.write(f"**Protocol**: {packet_info['protocol']}, **Size**: {packet_info['length']} bytes")
                            
                            # Additional details based on anomaly type
                            if 'value' in anomaly:
                                st.write(f"**Value**: {anomaly['value']}")
                            if 'threshold' in anomaly:
                                st.write(f"**Threshold**: {anomaly['threshold']}")
                            
                            st.divider()
            else:
                st.success("🎉 No active alerts in the last 5 minutes")
        else:
            st.info("No anomalies detected yet. Start analysis to begin detection.")
    
    with tab2:
        # Overview metrics
        col1, col2, col3, col4 = st.columns(4)
        
        with col1:
            st.metric("Total Packets", len(current_data))
        with col2:
            anomaly_count = len(st.session_state.anomaly_log)
            st.metric("Total Anomalies", anomaly_count)
        with col3:
            if current_data:
                protocols = [p['protocol'] for p in current_data]
                unique_protocols = len(set(protocols))
                st.metric("Unique Protocols", unique_protocols)
        with col4:
            if current_data:
                avg_size = np.mean([p['length'] for p in current_data if p['length'] > 0])
                st.metric("Avg Packet Size", f"{avg_size:.1f} B")
        
        # Protocol distribution
        if current_data:
            st.subheader("Protocol Distribution")
            protocols = [p['protocol'] for p in current_data]
            protocol_counts = Counter(protocols)
            
            fig_pie = px.pie(
                values=list(protocol_counts.values()),
                names=list(protocol_counts.keys()),
                title="Protocol Distribution"
            )
            st.plotly_chart(fig_pie, use_container_width=True)
        
        # Packet size distribution
        if current_data:
            st.subheader("Packet Size Analysis")
            sizes = [p['length'] for p in current_data if p['length'] > 0]
            
            col1, col2 = st.columns(2)
            
            with col1:
                
# Replace this problematic code around line 822:
                # With this corrected version:
                fig_hist = px.histogram(
                    x=sizes,
                    nbins=50,  # Changed from 'bins' to 'nbins'
                    title="Packet Size Distribution",
                    labels={'x': 'Packet Size (bytes)', 'y': 'Count'}
                )
                st.plotly_chart(fig_hist, use_container_width=True)
            
            with col2:
                # Box plot for size analysis
                fig_box = px.box(
                    y=sizes,
                    title="Packet Size Box Plot",
                    labels={'y': 'Packet Size (bytes)'}
                )
                st.plotly_chart(fig_box, use_container_width=True)
        
        # Top talkers
        if current_data:
            st.subheader("Top Talkers")
            col1, col2 = st.columns(2)
            
            with col1:
                st.write("**Top Source IPs**")
                sources = [p['src_ip'] for p in current_data if p['src_ip'] != 'Unknown']
                if sources:
                    source_counts = Counter(sources).most_common(10)
                    source_df = pd.DataFrame(source_counts, columns=['IP Address', 'Packet Count'])
                    st.dataframe(source_df, use_container_width=True)
            
            with col2:
                st.write("**Top Destination IPs**")
                destinations = [p['dst_ip'] for p in current_data if p['dst_ip'] != 'Unknown']
                if destinations:
                    dest_counts = Counter(destinations).most_common(10)
                    dest_df = pd.DataFrame(dest_counts, columns=['IP Address', 'Packet Count'])
                    st.dataframe(dest_df, use_container_width=True)
    
    with tab3:
        if len(st.session_state.anomaly_log) > 1:
            # Anomaly trends over time
            anomaly_df = pd.DataFrame([
                {
                    'timestamp': log['timestamp'],
                    'type': log['anomaly']['type'],
                    'severity': log['anomaly']['severity']
                }
                for log in st.session_state.anomaly_log
            ])
            
            # Anomalies over time
            fig = px.histogram(
                anomaly_df, 
                x='timestamp', 
                color='severity',
                title='Anomaly Detection Over Time',
                color_discrete_map={'HIGH': 'red', 'MEDIUM': 'orange', 'LOW': 'yellow'}
            )
            st.plotly_chart(fig, use_container_width=True)
            
            # Anomaly type distribution
            fig2 = px.pie(anomaly_df, names='type', title='Anomaly Types Distribution')
            st.plotly_chart(fig2, use_container_width=True)
            
            # Severity distribution
            severity_counts = anomaly_df['severity'].value_counts()
            fig3 = px.bar(
                x=severity_counts.index,
                y=severity_counts.values,
                title='Anomaly Severity Distribution',
                color=severity_counts.index,
                color_discrete_map={'HIGH': 'red', 'MEDIUM': 'orange', 'LOW': 'yellow'}
            )
            st.plotly_chart(fig3, use_container_width=True)
        
        else:
            st.info("Not enough data for trend analysis. Need more anomalies detected.")
        
        # Traffic patterns over time
        if current_data and len(current_data) > 10:
            st.subheader("Traffic Patterns")
            
            # Create time-based analysis
            df = pd.DataFrame(current_data)
            if 'timestamp' in df.columns:
                df['timestamp'] = pd.to_datetime(df['timestamp'], unit='s')
                
                # Traffic volume over time
                df_resampled = df.set_index('timestamp').resample('1Min').size()
                fig_traffic = px.line(
                    x=df_resampled.index,
                    y=df_resampled.values,
                    title='Traffic Volume Over Time (packets per minute)',
                    labels={'x': 'Time', 'y': 'Packets per Minute'}
                )
                st.plotly_chart(fig_traffic, use_container_width=True)
    
    with tab4:
        st.write("**Active Detection Rules:**")
        
        rules = [
            f"✅ Size Anomalies: Large > {size_threshold_upper}B, Small < {size_threshold_lower}B" if detect_size_anomalies else "❌ Size Anomalies: Disabled",
            f"✅ Rate Anomalies: > {rate_threshold} packets/sec" if detect_rate_anomalies else "❌ Rate Anomalies: Disabled",
            f"✅ Port Scanning: > {port_scan_threshold} unique ports" if detect_port_anomalies else "❌ Port Scanning: Disabled",
            f"✅ Statistical Anomalies: Z-score > {statistical_sensitivity}" if detect_statistical_anomalies else "❌ Statistical Anomalies: Disabled",
            f"✅ Protocol Anomalies: Monitoring for unusual protocols" if detect_protocol_anomalies else "❌ Protocol Anomalies: Disabled",
            f"✅ Behavioral Anomalies: Beaconing detection" if detect_behavioral_anomalies else "❌ Behavioral Anomalies: Disabled"
        ]
        
        for rule in rules:
            st.write(rule)
        
        st.write("**Threat Intelligence:**")
        col1, col2 = st.columns(2)
        
        with col1:
            st.write("**Suspicious Ports:**")
            for i in range(0, len(SUSPICIOUS_PORTS), 5):
                ports_chunk = SUSPICIOUS_PORTS[i:i+5]
                st.write(f"• {', '.join(map(str, ports_chunk))}")
        
        with col2:
            st.write("**High-Risk Protocols:**")
            for protocol in HIGH_RISK_PROTOCOLS:
                st.write(f"• {protocol}")
        
        st.write("**Detection Signatures:**")
        st.write("• DNS Tunneling: Long hex strings in DNS queries")
        st.write("• Base64 DNS: Base64 encoded data in DNS")
        st.write("• DGA Domains: Algorithm-generated domain patterns")
        st.write("• Beaconing: Regular communication intervals")
    
    with tab5:
        if st.session_state.anomaly_log:
            # Detailed anomaly log
            log_data = []
            for log_entry in reversed(st.session_state.anomaly_log):
                anomaly = log_entry['anomaly']
                packet_info = log_entry['packet_info']
                
                log_data.append({
                    'Timestamp': log_entry['timestamp'].strftime('%Y-%m-%d %H:%M:%S'),
                    'Type': anomaly['type'],
                    'Severity': anomaly['severity'],
                    'Description': anomaly['description'],
                    'Source IP': packet_info['src_ip'],
                    'Dest IP': packet_info['dst_ip'],
                    'Protocol': packet_info['protocol'],
                    'Size': packet_info['length']
                })
            
            log_df = pd.DataFrame(log_data)
            
            # Add filtering options
            col1, col2 = st.columns(2)
            with col1:
                severity_filter = st.selectbox("Filter by Severity", 
                                             ['All', 'HIGH', 'MEDIUM', 'LOW'])
            with col2:
                type_filter = st.selectbox("Filter by Type",
                                         ['All'] + list(set([entry['Type'] for entry in log_data])))
            
            # Apply filters
            filtered_df = log_df.copy()
            if severity_filter != 'All':
                filtered_df = filtered_df[filtered_df['Severity'] == severity_filter]
            if type_filter != 'All':
                filtered_df = filtered_df[filtered_df['Type'] == type_filter]
            
            st.dataframe(filtered_df, use_container_width=True, height=400)
            
            # Export functionality
            col1, col2 = st.columns(2)
            with col1:
                csv = filtered_df.to_csv(index=False)
                st.download_button(
                    "📥 Download Filtered Log (CSV)",
                    csv,
                    f"anomaly_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                    "text/csv"
                )
            
            with col2:
                # Summary statistics
                st.write("**Log Summary:**")
                st.write(f"• Total entries: {len(filtered_df)}")
                if len(filtered_df) > 0:
                    severity_dist = filtered_df['Severity'].value_counts()
                    for severity, count in severity_dist.items():
                        st.write(f"• {severity}: {count}")
        else:
            st.info("No anomaly log entries yet")
    
    # Real-time updates for live capture
    if capture_mode == "Live Capture" and st.session_state.is_capturing:
        time.sleep(update_interval)
        st.rerun()

else:
    # No data available
    if capture_mode == "Upload File":
        st.info("👆 Please upload a .pcap or .pcapng file to begin analysis.")
    else:
        st.info("👆 Click 'Start Live Capture' to begin analyzing network traffic in real-time.")
    
    # Help section
    with st.expander("📚 How to Use This System"):
        st.markdown("""
        ## Complete Network Anomaly Detection System
        
        ### 📁 File Upload Mode
        1. **Upload**: Select a .pcap or .pcapng file
        2. **Process**: System extracts packet data using tshark
        3. **Analyze**: Click "Start Anomaly Analysis" to detect threats
        4. **Review**: Examine results in the analysis tabs
        
        ### 🔴 Live Capture Mode
        1. **Configure**: Select network interface and capture settings
        2. **Start**: Click "Start Live Capture" to begin monitoring
        3. **Monitor**: Real-time anomaly detection and alerting
        4. **Stop**: Click "Stop Capture" when finished
        
        ### 🛡️ Anomaly Detection Types
        
        **Size-Based Anomalies:**
        - Large packets (potential data exfiltration)
        - Small packets (reconnaissance probing)
        
        **Behavioral Anomalies:**
        - Port scanning (multiple ports accessed quickly)
        - Beaconing (regular communication patterns)
        - Traffic rate spikes (DDoS indicators)
        
        **Protocol Anomalies:**
        - Unexpected protocols for your network
        - High-risk protocols (IRC, P2P, Tor)
        - DNS tunneling attempts
        
        **Statistical Anomalies:**
        - Packets deviating from established baselines
        - Z-score analysis for outlier detection
        
        ### ⚙️ Configuration Tips
        - **Sensitivity**: Higher values = fewer false positives
        - **Thresholds**: Adjust based on your network's normal behavior  
        - **Baseline**: System learns normal patterns from first 100 packets
        - **Real-time**: Live mode provides immediate threat detection
        
        ### 🚨 Alert Interpretation
        - **HIGH**: Immediate attention required (red alerts)
        - **MEDIUM**: Investigate when possible (yellow alerts)  
        - **LOW**: Monitor for patterns (green alerts)
        
        ### 📊 Analysis Features
        - **Active Alerts**: Current threats requiring attention
        - **Overview**: Traffic statistics and protocol distribution
        - **Trends**: Historical patterns and anomaly evolution
        - **Detection Rules**: Current configuration and signatures
        - **Anomaly Log**: Complete audit trail with export capability
        
        ### 🔧 System Requirements
        - **tshark/Wireshark**: Required for packet analysis
        - **Administrator privileges**: May be needed for live capture
        - **Network permissions**: Only capture on authorized networks
        """)
        
        st.write("### 🛠️ Troubleshooting")
        st.write("**tshark not found**: Install Wireshark and add to system PATH")
        st.write("**Permission errors**: Run as administrator for live capture")
        st.write("**No packets captured**: Check network interface and filters")
        st.write("**High false positives**: Increase statistical sensitivity threshold")
        st.write("**Missing anomalies**: Lower thresholds or enable more detection types")

# Auto-refresh indicator for live mode
if capture_mode == "Live Capture" and st.session_state.is_capturing:
    st.sidebar.success("🔄 Live mode active - Auto-refreshing...")