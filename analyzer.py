import re
from collections import defaultdict
from datetime import datetime

LOGFILE = "/var/log/auth.log"

failed_attempts = defaultdict(int)
invalid_users = defaultdict(int)
successful_root_logins = []
suspicious_times = []

# A simple rule: logins between 00:00 and 05:00 flagged as suspicious
def is_suspicious_time(timestamp_str):
    try:
        t = datetime.strptime(timestamp_str, "%b %d %H:%M:%S")
        return t.hour < 5
    except:
        return False

with open(LOGFILE, "r") as file:
    for line in file:
        # Failed logins
        failed = re.search(r"Failed password for (?:invalid user )?(\w+) from (\S+)", line)
        if failed:
            user, ip = failed.groups()
            failed_attempts[(user, ip)] += 1

        # Invalid user attempts
        invalid = re.search(r"Invalid user (\w+) from (\S+)", line)
        if invalid:
            user, ip = invalid.groups()
            invalid_users[(user, ip)] += 1

        # Successful root login
        root_login = re.search(r"Accepted .* for root from (\S+)", line)
        if root_login:
            successful_root_logins.append(line.strip())

        # Suspicious login time
        if "session opened for user" in line:
            timestamp = " ".join(line.split()[:3])
            if is_suspicious_time(timestamp):
                suspicious_times.append(line.strip())

print("\n===== Failed Login Attempts =====")
for (user, ip), count in failed_attempts.items():
    print(f"{user} from {ip}: {count} attempts")

print("\n===== Invalid User Attempts =====")
for (user, ip), count in invalid_users.items():
    print(f"{user} from {ip}: {count} attempts")

print("\n===== Successful Root Logins =====")
for entry in successful_root_logins:
    print(entry)

print("\n===== Suspicious Login Times (00:00–05:00) =====")
for entry in suspicious_times:
    print(entry)
