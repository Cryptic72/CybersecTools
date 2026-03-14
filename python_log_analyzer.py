import re
from collections import Counter

LOG_FILE = "/var/log/auth.log"  # Change this path if your SSH log is elsewhere

# Use regular expressions to parse SSH log entries and extract relevant information about login attempts.
def parse_ssh_log(log_file):
    ssh_pattern = re.compile(r'sshd\[.*\]: (.*)')
    events = []
    with open(log_file, 'r') as f:
        for line in f:
            match = ssh_pattern.search(line)
            if match:
                events.append(match.group(1))
    return events

# Analyze the parsed events to identify patterns such as failed login attempts, successful logins, and the IP addresses involved in these events.
def analyze_events(events):
    failed = [e for e in events if "Failed password" in e]
    accepted = [e for e in events if "Accepted password" in e or "Accepted publickey" in e]
    failed_ips = [re.search(r'from ([\d\.]+)', e).group(1) for e in failed if re.search(r'from ([\d\.]+)', e)]
    accepted_ips = [re.search(r'from ([\d\.]+)', e).group(1) for e in accepted if re.search(r'from ([\d\.]+)', e)]
    print(f"Total failed logins: {len(failed)}")
    print(f"Total successful logins: {len(accepted)}")
    print("\nTop 5 failed login IPs:")
    for ip, count in Counter(failed_ips).most_common(5):
        print(f"{ip}: {count} times")
    print("\nTop 5 successful login IPs:")
    for ip, count in Counter(accepted_ips).most_common(5):
        print(f"{ip}: {count} times")

# Main function to execute the log parsing and analysis.
if __name__ == "__main__":
    events = parse_ssh_log(LOG_FILE)
    analyze_events(events)