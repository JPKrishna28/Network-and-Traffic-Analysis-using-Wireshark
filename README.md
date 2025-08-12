# 🛡️ Complete Network Anomaly Detection System

A powerful, interactive Streamlit application for real-time and offline network anomaly detection using Wireshark's `tshark` and advanced analytics. Detects a wide range of network threats, visualizes traffic, and provides actionable alerts.

---

## Features

- **File Upload & Live Capture**: Analyze uploaded `.pcap`/`.pcapng` files or monitor live network traffic.
- **Anomaly Detection**: Detects size, rate, port scan, protocol, statistical, and behavioral anomalies.
- **Baseline Learning**: Learns normal traffic patterns for accurate statistical anomaly detection.
- **Threat Intelligence**: Flags suspicious ports, high-risk protocols, and DNS tunneling attempts.
- **Rich Visualizations**: Interactive charts for protocol distribution, packet sizes, traffic trends, and more.
- **Detailed Alerts & Logs**: Real-time alerting, anomaly logs, and CSV export for investigations.
- **Configurable**: Fine-tune thresholds, detection categories, and capture settings via sidebar.

---

## Requirements

- **Python 3.7+**
- **tshark** (part of [Wireshark](https://www.wireshark.org/)) installed and in your system PATH
- **Administrator privileges** (for live capture on some systems)

### Python Packages
- streamlit
- pandas
- numpy
- matplotlib
- seaborn
- plotly
- psutil
- scipy

Install dependencies:
```bash
pip install -r requirements.txt
```

---

## Usage

### 1. Install Wireshark/tshark
- Download and install [Wireshark](https://www.wireshark.org/download.html)
- Ensure `tshark` is in your system PATH

### 2. Install Python dependencies
```bash
pip install -r requirements.txt
```

### 3. Run the Application
```bash
streamlit run app.py
```

### 4. Open in Browser
- Streamlit will provide a local URL (e.g., http://localhost:8501)
- Use the sidebar to select **Upload File** or **Live Capture** mode

---

## Modes

### 📁 File Upload
- Upload a `.pcap` or `.pcapng` file
- Click "Start Anomaly Analysis" to process and detect threats

### 🔴 Live Capture
- Select network interface and capture settings
- Click "Start Live Capture" for real-time monitoring
- Click "Stop Capture" to end

---

## Detection Types
- **Size Anomalies**: Large/small packets
- **Rate Anomalies**: Traffic spikes
- **Port Scanning**: Multiple ports accessed quickly
- **Protocol Anomalies**: Unexpected/high-risk protocols
- **Statistical Anomalies**: Outliers from baseline
- **Behavioral Anomalies**: Beaconing, regular intervals

---

## Output & Analysis
- **Active Alerts**: Current threats
- **Overview**: Traffic stats, protocol breakdown
- **Trends**: Anomaly evolution, traffic patterns
- **Detection Rules**: Current config
- **Anomaly Log**: Full audit trail, exportable as CSV

---

## Troubleshooting
- **tshark not found**: Install Wireshark and add to PATH
- **Permission errors**: Run as administrator for live capture
- **No packets captured**: Check interface and filters
- **High false positives**: Increase statistical sensitivity
- **Missing anomalies**: Lower thresholds or enable more detection types

---

## License
MIT License

---

## Credits
- Built with [Streamlit](https://streamlit.io/) and [Wireshark/tshark](https://www.wireshark.org/)
- Developed by [Your Name or Organization]
