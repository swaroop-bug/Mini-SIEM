"""Parser for Linux auth.log (SSH events) -> normalized event dicts.

Supports both traditional BSD syslog format (e.g. 'Nov  1 10:15:32') and
modern RFC 5424 / ISO-8601 timestamps (e.g. '2026-11-04T10:15:32.451234+00:00'
or '2026-11-04T10:15:32Z') commonly found on Ubuntu 22.04+, Debian 12, and systemd.
"""
import re
from datetime import datetime

# 1. ISO 8601 / RFC 5424 prefix: 2026-11-04T10:15:32.123456+00:00 host sshd[123]: msg
ISO_SYSLOG_RE = re.compile(
    r"^(?P<isotime>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w\-/]+)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)

# 2. Traditional BSD syslog prefix: Nov  1 10:15:32 host sshd[123]: msg
BSD_SYSLOG_RE = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w\-/]+)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)

# SSH event message matchers (supports password, publickey, none, and Hydra/real sshd variations)
FAILED_RE = re.compile(
    r"Failed (?:password|publickey|none) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port \d+"
)
ACCEPTED_RE = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port \d+"
)
INVALID_RE = re.compile(
    r"Invalid user (?P<user>\S*) from (?P<ip>\S+)(?: port \d+)?"
)


def parse_timestamp(parts, year):
    """Resolve timestamp from either ISO 8601 string or BSD month/day/time."""
    if "isotime" in parts and parts["isotime"]:
        raw_iso = parts["isotime"].replace("Z", "+00:00")
        try:
            # Handle space separator e.g. 2026-11-04 10:15:32
            dt = datetime.fromisoformat(raw_iso)
            return dt.replace(tzinfo=None).isoformat(timespec="seconds")
        except Exception:
            pass

    # BSD Syslog fallback
    month = parts.get("month")
    day = parts.get("day")
    clock = parts.get("time")
    if month and day and clock:
        dt = datetime.strptime(f"{year} {month} {day} {clock}", "%Y %b %d %H:%M:%S")
        return dt.isoformat()

    return datetime.now().isoformat(timespec="seconds")


def parse_line(line, year=None):
    """Turn one auth.log line into an event dict, or None if we don't care about it."""
    year = year or datetime.now().year
    stripped = line.strip()
    if not stripped:
        return None

    # Try ISO prefix first, then fallback to BSD syslog
    match = ISO_SYSLOG_RE.match(stripped) or BSD_SYSLOG_RE.match(stripped)
    if not match:
        return None

    parts = match.groupdict()
    if parts["proc"] != "sshd":  # ignore sudo, CRON, systemd-logind, etc.
        return None

    msg = parts["msg"]
    if (m := FAILED_RE.search(msg)):
        event_type = "ssh_failed_login"
    elif (m := ACCEPTED_RE.search(msg)):
        event_type = "ssh_success_login"
    elif (m := INVALID_RE.search(msg)):
        event_type = "ssh_invalid_user"
    else:
        return None

    user = m.group("user")
    src_ip = m.group("ip")
    # Clean up empty or dash user
    if not user:
        user = "unknown"

    ts_iso = parse_timestamp(parts, year)

    return {
        "timestamp": ts_iso,
        "timestamp": ts_iso,
        "source": "auth.log",
        "host": parts["host"],
        "user": m.group("user"),
        "src_ip": m.group("ip"),
        "user": user,
        "src_ip": src_ip,
        "event_type": event_type,
        "raw": line.strip(),
        "raw": stripped,
    }


def parse_file(path, year=None):
    """Parse a whole file. Returns (events, total_lines_read)."""
    year = year or datetime.now().year
    events = []
    total = 0
    with open(path, "r", errors="replace") as f:
        for line in f:
            if not line.strip():
                continue
            total += 1
            event = parse_line(line, year)
            if event:
                events.append(event)
    return events, total
