# summarizer.py
import os
import json
import subprocess

LOG_DIR = "logs"
MODEL = "mistral"

def summarize_logs(return_text=False):
    if not os.path.exists(LOG_DIR):
        print(f"Log directory '{LOG_DIR}' does not exist.")
        return

    log_files = [f for f in os.listdir(LOG_DIR) if f.endswith(".json")]
    if not log_files:
        print("No JSON log files found.")
        return

    log_files.sort(key=lambda f: os.path.getmtime(os.path.join(LOG_DIR, f)), reverse=True)
    latest_log = os.path.join(LOG_DIR, log_files[0])
    print(f"Using log file: {latest_log}")

    with open(latest_log, "r") as f:
        try:
            log_data = json.load(f)
        except json.JSONDecodeError as e:
            print(f"Failed to parse JSON: {e}")
            return

    if not log_data:
        print("Log file is empty.")
        return

    prompt = f"""Summarize the following intrusion detection log entries:\n\n{json.dumps(log_data[:50], indent=2)}\n\nOnly show essential info like IPs, timestamps, attack type, anomalies, etc.\nIf log is empty or malformed, state the issue clearly."""

    try:
        result = subprocess.run(
            ["ollama", "run", MODEL],
            input=prompt.encode("utf-8"),
            capture_output=True,
            check=True
        )

        output = result.stdout.decode("utf-8", errors="ignore")
        print("\nSummary by Mistral:\n")
        print(output)

    except subprocess.CalledProcessError as e:
        print("Error running Ollama:", e)
        print(e.stderr.decode("utf-8", errors="ignore"))
    if return_text:
        return output
    else:
        print(output)

