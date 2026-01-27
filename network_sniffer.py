"""
PacketSentinel - Advanced Packet Sniffer & IDS
Professional Cyber Security GUI Tool
Developed by Hassaan Shakeel
"""

import sys, os, threading, time
from datetime import datetime
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
from scapy.all import sniff

# ======================
# GLOBAL STATE
# ======================
sniffing_active = False
PACKET_COUNT = 0
tcp_syn_count = 0
icmp_count = 0

TCP_SYN_THRESHOLD = 50
ICMP_THRESHOLD = 30

# ======================
# SYSTEM CHECK
# ======================
def check_requirements():
    if sys.version_info < (3, 10):
        messagebox.showerror("Error", "Python 3.10+ required.")
        sys.exit(1)

    if not any(os.path.exists(p) for p in [
        r"C:\Windows\System32\Npcap",
        r"C:\Program Files\Npcap"
    ]):
        messagebox.showerror(
            "Npcap Missing",
            "Npcap is required.\nInstall it with WinPcap compatibility mode."
        )
        sys.exit(1)

# ======================
# IDS LOGIC
# ======================
def reset_ids_counters():
    global tcp_syn_count, icmp_count
    while sniffing_active:
        tcp_syn_count = 0
        icmp_count = 0
        time.sleep(1)

def check_ids(proto, packet):
    global tcp_syn_count, icmp_count

    if proto == "TCP" and packet.haslayer("TCP"):
        if packet["TCP"].flags & 0x02:
            tcp_syn_count += 1
            if tcp_syn_count == TCP_SYN_THRESHOLD:
                messagebox.showwarning(
                    "IDS ALERT",
                    "⚠ TCP SYN Flood Detected"
                )

    elif proto == "ICMP":
        icmp_count += 1
        if icmp_count == ICMP_THRESHOLD:
            messagebox.showwarning(
                "IDS ALERT",
                "⚠ ICMP Ping Spike Detected"
            )

# ======================
# PACKET HANDLER
# ======================
def process_packet(packet, output, counter):
    global PACKET_COUNT

    if not sniffing_active:
        return

    PACKET_COUNT += 1
    timestamp = datetime.now().strftime("%H:%M:%S")
    length = len(packet)

    src_ip = dst_ip = "-"
    src_port = dst_port = "-"
    proto = "OTHER"

    if packet.haslayer("IP"):
        ip = packet["IP"]
        src_ip = ip.src
        dst_ip = ip.dst

        if packet.haslayer("TCP"):
            proto = "TCP"
            src_port = packet["TCP"].sport
            dst_port = packet["TCP"].dport
        elif packet.haslayer("UDP"):
            proto = "UDP"
            src_port = packet["UDP"].sport
            dst_port = packet["UDP"].dport
        elif packet.haslayer("ICMP"):
            proto = "ICMP"

    check_ids(proto, packet)

    line = (
        f"[{timestamp}] "
        f"{proto:<5} | "
        f"{src_ip}:{src_port} → {dst_ip}:{dst_port} | "
        f"{length} bytes\n"
    )

    output.insert(tk.END, line)
    output.see(tk.END)
    counter.config(text=f"Packets Captured: {PACKET_COUNT}")

# ======================
# SNIFF CONTROL
# ======================
def start_sniffing(bpf, output, counter):
    global sniffing_active, PACKET_COUNT
    PACKET_COUNT = 0
    sniffing_active = True

    threading.Thread(target=reset_ids_counters, daemon=True).start()

    try:
        sniff(
            filter=bpf,
            prn=lambda p: process_packet(p, output, counter),
            store=False,
            stop_filter=lambda _: not sniffing_active
        )
    except PermissionError:
        messagebox.showerror(
            "Permission Required",
            "Live capture requires Administrator privileges."
        )
        sniffing_active = False

def stop_sniffing():
    global sniffing_active
    sniffing_active = False

# ======================
# GUI
# ======================
def launch_gui():
    root = tk.Tk()
    root.title("PacketSentinel")
    root.geometry("1100x650")
    root.configure(bg="#0B1220")

    style = ttk.Style()
    style.theme_use("default")

    style.configure(
        "TLabel",
        background="#0B1220",
        foreground="#F9FAFB",
        font=("Segoe UI", 11)
    )

    style.configure(
        "Header.TLabel",
        font=("Segoe UI", 20, "bold"),
        foreground="#38BDF8"
    )

    style.configure(
        "TButton",
        font=("Segoe UI", 11, "bold"),
        padding=8
    )

    # Header
    ttk.Label(root, text="PacketSentinel", style="Header.TLabel").pack(pady=(10, 2))
    ttk.Label(
        root,
        text="Defensive Packet Sniffer & Intrusion Detection System",
        foreground="#CBD5E1"
    ).pack()

    # Control Panel
    panel = tk.Frame(root, bg="#0F172A", bd=1, relief="solid")
    panel.pack(padx=15, pady=15, fill="x")

    tk.Label(
        panel,
        text="Protocol Filter",
        bg="#0F172A",
        fg="#CBD5E1",
        font=("Segoe UI", 10, "bold")
    ).pack(side=tk.LEFT, padx=10)

    packet_type = tk.StringVar(value="ALL")
    combo = ttk.Combobox(
        panel,
        textvariable=packet_type,
        values=["ALL", "TCP", "UDP", "ICMP", "HTTP", "HTTPS"],
        state="readonly",
        width=12
    )
    combo.pack(side=tk.LEFT)

    # Output Box
    output = scrolledtext.ScrolledText(
        root,
        bg="#020617",
        fg="#E5E7EB",
        insertbackground="#38BDF8",
        font=("Consolas", 10),
        height=24
    )
    output.pack(padx=15, pady=10, fill="both", expand=True)

    counter = ttk.Label(
        root,
        text="Packets Captured: 0",
        foreground="#22C55E",
        font=("Segoe UI", 11, "bold")
    )
    counter.pack(pady=4)

    # Buttons
    btn_frame = tk.Frame(root, bg="#0B1220")
    btn_frame.pack(pady=10)

    def start_capture():
        output.delete("1.0", tk.END)
        filters = {
            "ALL": "ip",
            "TCP": "tcp",
            "UDP": "udp",
            "ICMP": "icmp",
            "HTTP": "tcp port 80",
            "HTTPS": "tcp port 443"
        }
        threading.Thread(
            target=start_sniffing,
            args=(filters[packet_type.get()], output, counter),
            daemon=True
        ).start()

    ttk.Button(btn_frame, text="▶ START CAPTURE", command=start_capture).pack(side=tk.LEFT, padx=15)
    ttk.Button(btn_frame, text="■ STOP", command=stop_sniffing).pack(side=tk.LEFT, padx=15)

    # Footer
    footer = tk.Frame(root, bg="#0B1220")
    footer.pack(pady=6)

    tk.Label(
        footer,
        text="Hassaan Shakeel",
        font=("Segoe UI", 9, "bold"),
        fg="#F9FAFB",
        bg="#0B1220"
    ).pack(side=tk.LEFT)

    tk.Label(
        footer,
        text="  •  Cyber Security  •  Defensive Tool",
        font=("Segoe UI", 9),
        fg="#94A3B8",
        bg="#0B1220"
    ).pack(side=tk.LEFT)

    root.protocol("WM_DELETE_WINDOW", lambda: (stop_sniffing(), root.destroy()))
    root.mainloop()

# ======================
# MAIN
# ======================
def main():
    check_requirements()
    launch_gui()

if __name__ == "__main__":
    main()
