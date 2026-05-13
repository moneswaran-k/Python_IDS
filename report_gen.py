import os
import json
from collections import Counter
import matplotlib.pyplot as plt
import streamlit as st
from config import log_dir

# Reports directory
report_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")
os.makedirs(report_dir, exist_ok=True)

def load_latest_log():
    """Load the latest JSON Lines log file."""
    try:
        logs = sorted([f for f in os.listdir(log_dir) if f.endswith(".json")])
        if not logs:
            st.error("No log files found in the log directory.")
            print("No log files found.")
            return []

        latest_log_file = os.path.join(log_dir, logs[-1])
        data = []
        with open(latest_log_file, 'r') as f:
            for line in f:
                try:
                    # Parse each line as a separate JSON object
                    entry = json.loads(line.strip())
                    data.append(entry)
                except json.JSONDecodeError as e:
                    st.warning(f"Skipping invalid JSON line in {latest_log_file}: {e}")
                    print(f"Skipping invalid JSON line in {latest_log_file}: {e}")
                    continue
        
        st.success(f"Loaded {latest_log_file} with {len(data)} packets")
        print(f"[+] Loaded {latest_log_file} with {len(data)} packets")
        return data
    except Exception as e:
        st.error(f"Error loading log file: {e}")
        print(f"Error loading log file: {e}")
        return []

def plot_bar(title, items, xlabel, ylabel, filename, color='blue'):
    """Generate and save a bar chart."""
    if not items:
        st.warning(f"No data for {title}.")
        print(f"No {title} found.")
        return
    try:
        labels, counts = zip(*items)
        labels = [str(label) for label in labels]  # Ensure all labels are strings
        plt.figure(figsize=(10, 5))
        plt.bar(labels, counts, color=color)
        plt.xticks(rotation=45, ha='right')
        plt.title(title)
        plt.xlabel(xlabel)
        plt.ylabel(ylabel)
        plt.tight_layout()
        plt.savefig(os.path.join(report_dir, filename))
        plt.close()
        st.success(f"Saved report: {filename}")
        print(f"[+] Saved: {filename}")
    except Exception as e:
        st.error(f"Error generating {filename}: {e}")
        print(f"Error generating {filename}: {e}")

def generate_reports():
    """Generate reports from the latest log file."""
    try:
        data = load_latest_log()
        if not data:
            return

        # Count only valid entries
        src_ips = Counter([entry.get('src_ip') for entry in data if entry.get('src_ip')]).most_common(10)
        dst_ports = Counter([entry.get('dport') for entry in data if entry.get('dport') is not None]).most_common(10)
        flags = Counter([entry.get('flags') for entry in data if entry.get('flags') and entry.get('protocol') == 'TCP']).most_common()

        # Plot charts
        plot_bar("Top Source IPs", src_ips, "IP Address", "Packet Count", "top_sources.png")
        plot_bar("Top Destination Ports", dst_ports, "Port", "Count", "top_ports.png", color='orange')

        if flags:
            try:
                plt.figure(figsize=(6, 6))
                plt.pie(
                    [count for _, count in flags],
                    labels=[str(flag) for flag, _ in flags],
                    autopct='%1.1f%%',
                    startangle=140
                )
                plt.title("TCP Flag Distribution")
                plt.savefig(os.path.join(report_dir, "tcp_flags.png"))
                plt.close()
                st.success("Saved report: tcp_flags.png")
                print("[+] Saved: tcp_flags.png")
            except Exception as e:
                st.error(f"Error generating tcp_flags.png: {e}")
                print(f"Error generating tcp_flags.png: {e}")
    except Exception as e:
        st.error(f"Error generating reports: {e}")
        print(f"Error generating reports: {e}")
        raise

if __name__ == "__main__":
    generate_reports()