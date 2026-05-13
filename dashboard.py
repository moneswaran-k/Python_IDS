from scapy.all import sniff, IP, TCP, UDP
from rich.console import Console
from rich.table import Table
from collections import defaultdict
import os
from config import interface, local_subnet

# =======================
# Stats storage
# =======================
packet_counts = 0
byte_count = 0
upload_stats = defaultdict(lambda: defaultdict(lambda: defaultdict(int)))
download_stats = defaultdict(lambda: defaultdict(lambda: defaultdict(int)))
console = Console()

# =======================
# Helper functions
# =======================
def format_bytes(size):
    """Convert bytes to KB/MB/GB readable format."""
    for unit in ['B', 'KB', 'MB', 'GB']:
        if size < 1024.0:
            return f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{size:.2f} TB"

def is_local_ip(ip):
    """Check if IP is in the local subnet."""
    return ip.startswith(local_subnet)

def get_proto(pkt):
    """Get the protocol type."""
    if TCP in pkt:
        return "TCP"
    elif UDP in pkt:
        return "UDP"
    return "Other"

# =======================
# Packet processing
# =======================
def packet_handler(pkt):
    """Process each captured packet."""
    global packet_counts, byte_count

    if IP in pkt:
        src, dst = pkt[IP].src, pkt[IP].dst
        size = len(pkt)
        proto = get_proto(pkt)

        if is_local_ip(src) and not is_local_ip(dst):
            upload_stats[src][proto][dst] += size
        elif is_local_ip(dst) and not is_local_ip(src):
            download_stats[dst][proto][src] += size

        packet_counts += 1
        byte_count += size

# =======================
# Display dashboard
# =======================
def show_dashboard():
    """Display the live dashboard."""
    os.system('cls' if os.name == 'nt' else 'clear')

    table = Table(title="📡 Local Network Data Usage Dashboard")
    table.add_column("Metric", justify="left", style="cyan", no_wrap=True)
    table.add_column("Value", justify="right", style="magenta")

    table.add_row("📦 Total Packets", str(packet_counts))
    table.add_row("💾 Total Data", format_bytes(byte_count))
    table.add_row("", "")

    table.add_row("📤 Uploads (Local ➔ Internet)", "")
    for local_ip, protocols in upload_stats.items():
        for proto, remotes in protocols.items():
            for remote_ip, data in sorted(remotes.items(), key=lambda x: x[1], reverse=True)[:3]:
                table.add_row(f"{local_ip} → {remote_ip} ({proto})", format_bytes(data))

    table.add_row("📥 Downloads (Internet ➔ Local)", "")
    for local_ip, protocols in download_stats.items():
        for proto, remotes in protocols.items():
            for remote_ip, data in sorted(remotes.items(), key=lambda x: x[1], reverse=True)[:3]:
                table.add_row(f"{remote_ip} → {local_ip} ({proto})", format_bytes(data))

    console.print(table)

# =======================
# Main loop
# =======================
def start_dashboard():
    """Start sniffing and showing the dashboard."""
    try:
        while True:
            sniff(iface=interface, prn=packet_handler, store=False, timeout=5)
            show_dashboard()
    except KeyboardInterrupt:
        console.print("[red]\n[!] Exiting dashboard...[/red]")

if __name__ == "__main__":
    start_dashboard()
