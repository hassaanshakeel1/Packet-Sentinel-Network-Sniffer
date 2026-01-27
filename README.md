PacketSentinel 🛡️
Developer: Hassaan Shakeel

Institution: Air University

Category: Cybersecurity / Network Defense / Educational Tools

📌 Overview
PacketSentinel is a high-performance, multi-threaded Network Analyzer and Signature-based Intrusion Detection System (IDS) developed in Python. It bridges the gap between raw data collection and proactive threat monitoring, featuring a professional dark-themed UI for real-time data visualization.

![PacketSentinel Screenshot](sniffer.png)

🚀 Key Features
Live Sniffing: Real-time interception and decoding of IP, TCP, UDP, and ICMP packets.

Intelligent IDS: Automated detection of SYN Flood attacks and ICMP/Ping spikes with visual alerts.

Granular Filtering: Built-in support for BPF (Berkeley Packet Filters) to isolate specific traffic like HTTP (Port 80) or HTTPS (Port 443).

Asynchronous Architecture: Multi-threaded backend ensures the UI remains responsive during high-volume traffic.

🛠️ Technical Stack
Language: Python 3.10+

Core Engine: Scapy (Packet Manipulation & Dissection)

Frontend: Tkinter (Event-driven GUI)

Threading: Asynchronous background processing

📋 Prerequisites
Administrator Privileges: Required for live network interface access.

Npcap: Must be installed (with WinPcap compatibility mode) for Windows users.

💻 Installation & Usage
Follow these commands to set up the environment and launch the tool:

1. Clone the repository

Bash

git clone https://github.com/hassaanshakeel1/Packet-Sentinel-Network-Sniffer.git
cd Packet-Sentinel-Network-Sniffer
2. Install dependencies

Bash

pip install -r requirements.txt
3. Run the application

Note: Ensure you run your terminal/IDE as Administrator.

Bash

python network_sniffer.py
⚖️ Ethical Disclaimer
This tool is developed for educational and ethical security testing purposes only. Usage on unauthorized networks is strictly prohibited.
