# PacketSentinel

A packet sniffer for Windows with two simple attack alerts, written in Python with Scapy and Tkinter.

![PacketSentinel](sniffer.png)

## What it does

- Shows live IPv4 packets: time, protocol, addresses, ports and size.
- Filters by TCP, UDP, ICMP, HTTP (port 80) or HTTPS (port 443) with BPF.
- Warns about a possible SYN flood (50 or more TCP packets with the SYN flag in one second) and an ICMP spike (30 or more in one second).
- Captures in the background, so the window stays usable.

## Run it

Needs Windows, Python 3.10 or later, [Npcap](https://npcap.com/) with WinPcap compatibility mode, and administrator rights.

```bash
git clone https://github.com/hassaanshakeel1/Packet-Sentinel-Network-Sniffer.git
cd Packet-Sentinel-Network-Sniffer
pip install -r requirements.txt
python network_sniffer.py
```

## Limits

- The alerts count all packets together, not per sender. A busy network can cause a false alarm, and a slow scan is not noticed.
- Packets are shown but not saved.
- HTTPS content stays encrypted. Only addresses, ports and sizes are visible.

## Permitted use

Capture only on networks that you own or have permission to monitor.

## Author

**Hassaan Shakeel**, BS Cyber Security, Air University, Multan Campus. [GitHub](https://github.com/hassaanshakeel1) | [LinkedIn](https://www.linkedin.com/in/hyehassaan)

## Licence

[MIT](LICENSE)
