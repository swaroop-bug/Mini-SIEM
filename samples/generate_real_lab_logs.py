"""Generate realistic attack lab logs (Hydra, Gobuster, SQLmap) for MiniSIEM.

Creates:
  - samples/real_auth.log: Hydra brute force (SSH-001) and password spray (SSH-002)
  - samples/real_access.log: Gobuster directory scan (WEB-001) and SQLmap injection (WEB-002)

Uses a mix of real public threat IPs (185.220.101.5, 118.25.6.39) and
private lab IPs (192.168.1.105) to demonstrate both AbuseIPDB live enrichment
and RFC1918 private network handling.
"""
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import quote

OUT_DIR = Path(__file__).resolve().parent
BASE_TIME = datetime(2026, 11, 4, 14, 0, 0)
HOST_VM = "target-ubuntu-vm"

PUB_ATTACKER_1 = "185.220.101.5"    # Known public Tor exit / scanner
PUB_ATTACKER_2 = "118.25.6.39"      # Known public scanner
LAB_KALI = "192.168.1.105"          # Private lab Kali machine
BENIGN_IP = "192.168.1.20"          # Legitimate developer host


def generate_auth_log():
    lines = []
    t = BASE_TIME

    # 1. Benign operational noise
    lines.append(f"{t:%b %d %H:%M:%S} {HOST_VM} systemd[1]: Started OpenSSH server daemon.")
    lines.append(f"{t + timedelta(seconds=15):%b %d %H:%M:%S} {HOST_VM} sshd[1020]: Accepted publickey for ubuntu from {BENIGN_IP} port 54122 ssh2")

    # 2. Hydra Single-User Brute Force against 'root' (triggers SSH-001)
    # Threshold: 20 failed logins within 5m
    t_hydra = BASE_TIME + timedelta(minutes=10)
    for i in range(25):
        ts = t_hydra + timedelta(seconds=i * 2)
        port = 40000 + i
        pid = 2000 + i
        lines.append(f"{ts:%b %d %H:%M:%S} {HOST_VM} sshd[{pid}]: Failed password for root from {PUB_ATTACKER_1} port {port} ssh2")

    # 3. Hydra User-List Password Spray with password 'Winter2026!' (triggers SSH-002)
    # Threshold: 15 distinct users within 5m
    spray_users = [
        "admin", "administrator", "oracle", "test", "guest", "deploy", "postgres",
        "mysql", "backup", "jenkins", "gitlab", "nagios", "ansible", "git",
        "ftp", "www-data", "operator", "support"
    ]
    t_spray = BASE_TIME + timedelta(minutes=25)
    for i, user in enumerate(spray_users):
        ts = t_spray + timedelta(seconds=i * 3)
        port = 50000 + i
        pid = 3000 + i
        lines.append(f"{ts:%b %d %H:%M:%S} {HOST_VM} sshd[{pid}]: Invalid user {user} from {LAB_KALI} port {port}")
        lines.append(f"{ts + timedelta(seconds=1):%b %d %H:%M:%S} {HOST_VM} sshd[{pid}]: Failed password for invalid user {user} from {LAB_KALI} port {port} ssh2")

    out_path = OUT_DIR / "real_auth.log"
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"Generated {len(lines)} lines in {out_path}")


def generate_access_log():
    lines = []
    t = BASE_TIME

    # 1. Benign normal requests
    normal_paths = ["/", "/index.html", "/static/style.css", "/static/app.js", "/favicon.ico", "/api/status"]
    for i, p in enumerate(normal_paths):
        ts = t + timedelta(seconds=i * 10)
        lines.append(f'{BENIGN_IP} - - [{ts:%d/%b/%Y:%H:%M:%S} +0000] "GET {p} HTTP/1.1" 200 4521 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"')

    # 2. Gobuster Directory Enumeration (triggers WEB-001)
    # Threshold: 30 HTTP 404s within 2m
    scan_paths = [
        "/admin", "/admin/login.php", "/administrator", "/wp-admin", "/wp-login.php",
        "/phpmyadmin", "/pma", "/dbadmin", "/mysql", "/sql",
        "/.env", "/.git/config", "/.svn/entries", "/config.php", "/config.json",
        "/backup.sql", "/dump.sql", "/database.sql", "/api/v1/debug", "/server-status",
        "/console", "/dashboard", "/manager/html", "/webconsole", "/shell.php",
        "/cmd.php", "/upload.php", "/test.php", "/info.php", "/phpinfo.php",
        "/api/swagger", "/api/docs", "/actuator/health", "/actuator/env", "/debug"
    ]
    t_gobuster = BASE_TIME + timedelta(minutes=40)
    for i, p in enumerate(scan_paths):
        ts = t_gobuster + timedelta(seconds=i * 2)
        lines.append(f'{PUB_ATTACKER_2} - - [{ts:%d/%b/%Y:%H:%M:%S} +0000] "GET {p} HTTP/1.1" 404 162 "-" "gobuster/3.6"')

    # 3. SQLmap Automated SQL Injection (triggers WEB-002)
    # Threshold: 10 SQLi patterns within 2m
    sqli_payloads = [
        "/products?id=1' AND 1=1--",
        "/products?id=1' AND 1=2--",
        "/products?id=1' ORDER BY 5--",
        "/products?id=1' ORDER BY 10--",
        "/products?id=1' UNION SELECT NULL, @@version--",
        "/products?id=1' UNION SELECT 1, user()--",
        "/products?id=1' UNION SELECT 1, schema_name FROM information_schema.schemata--",
        "/products?id=1' AND SLEEP(5)--",
        "/products?id=1' WAITFOR DELAY '0:0:5'--",
        "/products?id=1' OR '1'='1",
        "/products?id=1; DROP TABLE temp_logs;--",
        "/products?id=admin'--"
    ]
    t_sqlmap = BASE_TIME + timedelta(minutes=50)
    for i, p in enumerate(sqli_payloads):
        ts = t_sqlmap + timedelta(seconds=i * 3)
        status = 500 if "DROP" in p or "WAITFOR" in p else 200
        encoded_path = quote(p, safe="/?=")
        lines.append(f'{PUB_ATTACKER_1} - - [{ts:%d/%b/%Y:%H:%M:%S} +0000] "GET {encoded_path} HTTP/1.1" {status} 1420 "-" "sqlmap/1.7#stable (https://sqlmap.org)"')

    out_path = OUT_DIR / "real_access.log"
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"Generated {len(lines)} lines in {out_path}")


if __name__ == "__main__":
    generate_auth_log()
    generate_access_log()

