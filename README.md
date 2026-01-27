# PacketSentinel 🛡️

**PacketSentinel** is a high-performance, multi-threaded Network Analyzer and Signature-based Intrusion Detection System (IDS) developed in Python. It bridges the gap between raw data collection and proactive threat monitoring.
![PacketSentinel Screenshot](sniffer.png)
## 🚀 Key Features
* **Live Sniffing:** Real-time interception and decoding of IP, TCP, UDP, and ICMP packets.
* **Intelligent IDS:** Automated detection of SYN Flood attacks and ICMP/Ping spikes with visual alerts.
* **Granular Filtering:** Built-in support for BPF (Berkeley Packet Filters) to isolate specific traffic like HTTP (Port 80) or HTTPS (Port 443).
* **Asynchronous Architecture:** Multi-threaded backend ensures the UI remains responsive during high-volume traffic.

## 🛠️ Technical Stack
* **Language:** Python 3.10+
* **Core Engine:** Scapy (Packet Manipulation & Dissection)
* **Frontend:** Tkinter (Event-driven GUI)
* **Threading:** Asynchronous background processing

## 📋 Prerequisites
* **Administrator Privileges:** Required for live network interface access.
* **Npcap:** Must be installed (with WinPcap compatibility mode) for Windows users.

## ⚖️ Ethical Disclaimer
This tool is developed for educational and ethical security testing purposes only. Usage on unauthorized networks is strictly prohibited.
