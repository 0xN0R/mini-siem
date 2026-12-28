"""Mini SIEM: detect SSH brute-force attempts."""
import re
import sys
from collections import defaultdict, deque
from datetime import datetime, timedelta

PATTERN = re.compile(
    r"^(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*"
    r"Failed password for (?:invalid user )?(\S+) from (\S+)"
)
THRESHOLD = 5
WINDOW = timedelta(minutes=1)


def parse_line(line):
    """Return (time, user, ip), or None if the line does not match."""
    m = PATTERN.search(line)
    if not m:
        return None
    text, user, ip = m.groups()
    # Syslog lines have no year, so a fixed leap year is used
    time = datetime.strptime(f"2000 {text}", "%Y %b %d %H:%M:%S")
    return time, user, ip


def detect(lines):
    """Yield (ip, time) when an IP reaches the threshold."""
    attempts = defaultdict(deque)
    alerted = set()
    for line in lines:
        event = parse_line(line)
        if not event:
            continue
        time, _, ip = event
        recent = attempts[ip]
        recent.append(time)
        while time - recent[0] > WINDOW:
            recent.popleft()
        if len(recent) >= THRESHOLD and ip not in alerted:
            alerted.add(ip)
            yield ip, time


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "logs/auth.log"
    with open(path, encoding="utf-8", errors="replace") as f:
        for ip, time in detect(f):
            print(f"ALERT: brute force from {ip} at {time:%b %d %H:%M:%S}")


if __name__ == "__main__":
    main()
