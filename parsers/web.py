"""Parser for Apache/nginx access logs (combined format) -> normalized event dicts.

Supports combined log format, common variations, and real-world scanner payloads
(Gobuster, Nikto, SQLmap, Dirb, curl).
"""
import re
from datetime import datetime
from urllib.parse import unquote_plus

# Robust Combined log format matcher:
# 203.0.113.5 - alice [01/Nov/2026:10:15:32 +0530] "GET /a?b=1 HTTP/1.1" 200 512 "-" "Mozilla/5.0"
LOG_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Za-z]+) (?P<path>.+?)(?: HTTP/[\d.]+)?\" '
    r'(?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?'
)


def parse_timestamp(time_str):
    """Safely parse combined log format timestamp: '01/Nov/2026:10:15:32 +0530'."""
    try:
        if " " in time_str:
            dt = datetime.strptime(time_str, "%d/%b/%Y:%H:%M:%S %z").replace(tzinfo=None)
        else:
            dt = datetime.strptime(time_str, "%d/%b/%Y:%H:%M:%S")
        return dt.isoformat()
    except Exception:
        # Fallback without timezone if custom format
        clean_time = time_str.split()[0] if " " in time_str else time_str
        try:
            return datetime.strptime(clean_time, "%d/%b/%Y:%H:%M:%S").isoformat()
        except Exception:
            return datetime.now().isoformat(timespec="seconds")


def parse_line(line, host="web-server"):
    """Turn one access-log line into an event dict, or None if it doesn't match."""
    m = LOG_RE.match(line.strip())
    stripped = line.strip()
    if not stripped:
        return None

    m = LOG_RE.match(stripped)
    if not m:
        return None

    # "01/Nov/2026:10:15:32 +0530" -> datetime. We drop the timezone so web events
    # use the same "local time as written" style as auth.log (limitation: assumes
    # both logs come from the same timezone).
    ts = datetime.strptime(m["time"], "%d/%b/%Y:%H:%M:%S %z").replace(tzinfo=None)
    ts_iso = parse_timestamp(m["time"])

    user = m["user"] if m["user"] != "-" else None
    user = m["user"] if m["user"] not in (None, "-") else None
    ua = m["ua"] if m["ua"] not in (None, "-") else None

    # Handle status code
    try:
        status_code = int(m["status"])
    except (ValueError, TypeError):
        status_code = 200

    return {
        "timestamp": ts.isoformat(),
        "timestamp": ts_iso,
        "source": "web",
        "host": host,
        "user": user,
        "src_ip": m["ip"],
        "event_type": "web_request",
        "raw": line.strip(),
        "method": m["method"],
        "raw": stripped,
        "method": m["method"].upper(),
        # Attackers URL-encode payloads (%27 = '), so we decode for detection.
        # The original, still-encoded request stays in `raw`.
        "path": unquote_plus(m["path"]),
        "status": int(m["status"]),
        "status": status_code,
        "user_agent": ua,
    }


def parse_file(path, host="web-server"):
    """Parse a whole file. Returns (events, total_lines_read)."""
    events = []
    total = 0
    with open(path, "r", errors="replace") as f:
        for line in f:
            if not line.strip():
                continue
            total += 1
            event = parse_line(line, host)
            if event:
                events.append(event)
    return events, total                
    return events, total
