import re
from collections import Counter
from datetime import datetime

LOG_FILE = "sample_auth.log"
REPORT_FILE = "security_report.txt"
FAILED_THRESHOLD = 3


def analyze_logs(file_path):
    failed_ips = Counter()
    suspicious_events = []

    ip_pattern = re.compile(r"from\s+(\d+\.\d+\.\d+\.\d+)")

    with open(file_path, "r", encoding="utf-8") as file:
        for line_num, line in enumerate(file, start=1):
            clean_line = line.strip()
            if not clean_line:
                continue

            if "Failed password" in clean_line or "Invalid user" in clean_line:
                match = ip_pattern.search(clean_line)
                if match:
                    ip = match.group(1)
                    failed_ips[ip] += 1
                    suspicious_events.append((line_num, ip, clean_line))

    return failed_ips, suspicious_events


def save_report(failed_ips, suspicious_events, output_path):
    lines = [
        "=== SECURITY LOG ANALYSIS REPORT ===",
        f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"Total suspicious events: {len(suspicious_events)}",
        "\n--- IP Addresses with Failed Login Attempts ---",
    ]

    for ip, count in failed_ips.most_common():
        status = "ALERT (Possible Brute-Force)" if count >= FAILED_THRESHOLD else "Warning"
        lines.append(f"IP: {ip:<16} | Attempts: {count:<3} | Status: {status}")

    lines.append("\n--- Detailed Events ---")
    for line_num, ip, event in suspicious_events:
        lines.append(f"[Line {line_num}] ({ip}) {event}")

    report_text = "\n".join(lines)
    print(report_text)

    with open(output_path, "w", encoding="utf-8") as out:
        out.write(report_text + "\n")


if __name__ == "__main__":
    ips, events = analyze_logs(LOG_FILE)
    save_report(ips, events, REPORT_FILE)
