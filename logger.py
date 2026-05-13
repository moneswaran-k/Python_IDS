from scapy.all import sniff, IP, TCP, UDP
from datetime import datetime
import json
import os
import streamlit as st
from config import interface, log_dir

# Define common ports for filtering
COMMON_PORTS = {
    20,  # FTP data
    21,  # FTP control
    22,  # SSH
    25,  # SMTP
    53,  # DNS
    67,  # DHCP server
    68,  # DHCP client
    80,  # HTTP
    110, # POP3
    143, # IMAP
    443  # HTTPS
}

def process_packet(packet, log_file):
    """Process a single packet and write to log file if it matches the port filter."""
    try:
        if packet.haslayer(IP):
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            log_entry = None
            if packet.haslayer(TCP):
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
                if src_port in COMMON_PORTS or dst_port in COMMON_PORTS:
                    log_entry = {
                        "timestamp": str(datetime.now()),
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "sport": src_port,
                        "dport": dst_port,
                        "protocol": "TCP",
                        "flags": str(packet[TCP].flags)
                    }
            elif packet.haslayer(UDP):
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport
                if src_port in COMMON_PORTS or dst_port in COMMON_PORTS:
                    log_entry = {
                        "timestamp": str(datetime.now()),
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "sport": src_port,
                        "dport": dst_port,
                        "protocol": "UDP",
                        "flags": "N/A"
                    }
            
            if log_entry:
                # Write to file incrementally
                with open(log_file, 'a') as f:
                    json.dump(log_entry, f)
                    f.write('\n')
                # Print to console (optional, can be removed for Streamlit)
                print(log_entry)
                # Update Streamlit session state
                st.session_state.packet_count = st.session_state.get('packet_count', 0) + 1
                st.session_state.last_packet = log_entry
    except Exception as e:
        st.error(f"Error processing packet: {e}")

def start_sniffing(timeout=60):
    """Start packet sniffing and log to a JSON file."""
    try:
        # Initialize Streamlit session state
        if 'packet_count' not in st.session_state:
            st.session_state.packet_count = 0
            st.session_state.last_packet = None

        # Create log directory
        os.makedirs(log_dir, exist_ok=True)
        log_file = f"{log_dir}/log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"

        # Display sniffing status in Streamlit
        status = st.empty()
        status.info(f"Sniffing on interface '{interface}' for {timeout} seconds...")

        # Sniff packets with TCP or UDP filter
        sniff(
            prn=lambda pkt: process_packet(pkt, log_file),
            iface=interface,
            filter="tcp or udp",
            timeout=timeout
        )

        # Update UI with results
        status.success(f"Sniffing complete! {st.session_state.packet_count} packets logged to {log_file}")
    except Exception as e:
        st.error(f"Sniffing failed: {e}")
        raise