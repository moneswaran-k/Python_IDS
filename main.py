import streamlit as st
import subprocess
import os
from logger import start_sniffing
from report_gen import generate_reports
from summarizer import summarize_logs
import sys
from report_gen import report_dir  # Import the report_dir path

st.set_page_config(page_title="IDS Control Panel", layout="centered")

st.title("Intrusion Detection System (IDS) Interface")

# --- SECTION: Live Dashboard ---


if st.button("Launch Terminal Dashboard"):
    st.warning("Terminal-based dashboard will open in a new command prompt.")
    subprocess.Popen(
        [sys.executable, os.path.join(os.path.dirname(__file__), "dashboard.py")],
        creationflags=subprocess.CREATE_NEW_CONSOLE
    )


# --- SECTION: Start Logger ---
st.header("Start Logger")

with st.form("logger_form"):
    timeout = st.slider("Sniffing Duration (seconds)", min_value=10, max_value=300, value=60)
    submitted = st.form_submit_button("Start Logging")

    if submitted:
        st.info("Sniffing packets...")
        start_sniffing(timeout=timeout)
        st.success("Packet log saved!")

# --- SECTION: Generate Reports ---
st.header("Generate Reports from Logs")

if st.button("Generate Reports"):
    try:
        generate_reports()
        st.image(os.path.join(report_dir, "top_sources.png"), caption="Top Source IPs", use_container_width=True)
        st.image(os.path.join(report_dir, "top_ports.png"), caption="Top Destination Ports", use_container_width=True)
        st.image(os.path.join(report_dir, "tcp_flags.png"), caption="TCP Flag Distribution", use_container_width=True)
        st.success("Reports generated!")
    except Exception as e:
        st.error(f"Error generating reports: {e}")


# --- SECTION: Summarize Logs ---
st.header("AI-Powered Log Summarization (Mistral)")

if st.button("Summarize Logs with Mistral"):
    try:
        summary = summarize_logs(return_text=True)
        st.text_area("Mistral Summary", summary, height=300)
    except Exception as e:
        st.error(f"Summarization failed: {e}")