# MiniSIEM

A lightweight, modular **Security Information and Event Management (SIEM)** system built in Python, SQLite, and Flask. MiniSIEM ingests raw SSH (`auth.log`) and web server (`access.log`) logs, normalizes them into a unified event schema, runs YAML-based sliding-window detection rules mapped to **MITRE ATT&CK**, enriches attacker IPs via **AbuseIPDB**, and surfaces alerts in an interactive SOC dashboard.

---

## Architecture

```
+---------------------+     +----------------------+
|  Linux auth.log     |     |  Nginx / Apache      |
|  (SSH events)       |     |  access.log          |
+----------+----------+     +----------+-----------+
           |                           |
           v                           v
+---------------------+     +----------------------+
|  parsers/auth.py    |     |  parsers/web.py      |
|  (BSD + ISO-8601)   |     |  (Combined + URL     |
+----------+----------+     |   decoding)          |
           |                +----------+-----------+
           +-------------+-------------+
                         |
                         v
              +---------------------+
              |  SQLite Database    |
              |  (minisiem.db)      |
              |  - events           |
              |  - alerts           |
              |  - alert_events     |
              |  - ip_enrichment    |
              +----------+----------+
                         |
          +--------------+--------------+
          |                             |
          v                             v
+---------------------+     +----------------------+
|  engine/matcher.py  |     |  enrichment.py       |
|  - rules/*.yaml     |     |  - AbuseIPDB v2 API  |
|  - Sliding window   |     |  - SQLite IP cache   |
|  - Burst grouping   |     |  - RFC1918 bypass    |
+----------+----------+     +----------+-----------+
           |                           |
           +-------------+-------------+
                         |
                         v
              +---------------------+
              |  Flask SOC Web UI   |
              |  (app.py)           |
              |  - Overview (/)     |
              |  - Alert Detail     |
              |  - Rules (/rules)   |
              |  - Triage & Exports |
              +---------------------+
```

---

## Quickstart

### 1. Setup Virtual Environment & Dependencies
```powershell
python -m venv venv
.\venv\Scripts\activate
pip install flask pyyaml
```

### 2. Load Sample Logs
```powershell
# Load generated realistic attack lab logs (Hydra, Gobuster, SQLmap)
python load_logs.py --auth samples/real_auth.log --web samples/real_access.log --year 2026 --reset
```

### 3. Run the Detection Engine
```powershell
python -m engine.matcher
```

### 4. (Optional) Enrich Attacker IPs with AbuseIPDB
Set your free AbuseIPDB API key in `.env` (`ABUSEIPDB_API_KEY=your_key_here`) or as an environment variable, then run:
```powershell
python enrichment.py --all
```
*(Private RFC1918 lab IPs like `192.168.x.x` are automatically tagged as `PRIVATE LAB` without consuming API quota. Results are cached in SQLite.)*

### 5. Launch the SOC Dashboard
```powershell
python app.py
```
Open **`http://127.0.0.1:5000/`** in your browser.

---

## Detection Rules & MITRE ATT&CK Coverage

| Rule ID | Name | Severity | MITRE ID | Tactic | Logic & Threshold |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `SSH-001` | SSH brute force | `high` | `T1110.001` | Credential Access | $\ge 20$ `ssh_failed_login` events per `(src_ip, user)` within `5m` |
| `SSH-002` | SSH password spraying | `high` | `T1110.003` | Credential Access | $\ge 15$ distinct `user` values on `ssh_failed_login` / `ssh_invalid_user` per `src_ip` within `5m` |
| `WEB-001` | Web directory scanning | `medium` | `T1595.003` | Reconnaissance | $\ge 30$ HTTP `404` responses per `src_ip` within `2m` |
| `WEB-002` | Web SQL injection | `high` | `T1190` | Initial Access | $\ge 10$ SQLi regex matches (`UNION`, `ORDER BY`, `'--`, `sqlmap`, etc.) per `src_ip` within `2m` |
| `WEB-003` | Web XSS attempt | `medium` | `T1059.007` | Execution | $\ge 5$ XSS regex matches (`<script>`, `onerror=`, `alert(`, etc.) per `src_ip` within `2m` |

---

## Real Attack Lab Commands (Kali &rarr; Target VM)

To reproduce these detections against a real Linux target running OpenSSH and Nginx/Apache:

1. **SSH Brute Force (`SSH-001`)**:
   ```bash
   hydra -l root -P /usr/share/wordlists/rockyou.txt ssh://<TARGET_IP> -t 4
   ```
2. **SSH Password Spraying (`SSH-002`)**:
   ```bash
   hydra -L /usr/share/seclists/Usernames/top-usernames-shortlist.txt -p Winter2026! ssh://<TARGET_IP> -t 4
   ```
3. **Web Directory Enumeration (`WEB-001`)**:
   ```bash
   gobuster dir -u http://<TARGET_IP>/ -w /usr/share/wordlists/dirb/common.txt -t 20
   ```
4. **Automated SQL Injection (`WEB-002`)**:
   ```bash
   sqlmap -u "http://<TARGET_IP>/products?id=1" --batch --dbs
   ```

---

## Limitations

* **Batch Ingestion**: Logs are loaded on-demand via `load_logs.py` rather than streamed continuously in real time.
* **Single-Node SQLite**: Uses local SQLite (`minisiem.db`), which is ideal for single-host labs and prototypes but not distributed high-volume ingestion.
* **Timezone Assumptions**: Classic BSD `auth.log` lines omit the year and timezone; `load_logs.py` assumes logs share the local timezone.
* **AbuseIPDB Private IPs**: AbuseIPDB only scores public routable IPs; private lab subnets (`192.168.x.x`, `10.x.x.x`) are bypassed and marked `PRIVATE LAB`.

---

## What I'd Add Next

* **Real-Time Log Tailer**: A background `watchdog` / `tail -f` daemon that ingests new log lines and triggers rules automatically.
* **Cross-Source Correlation Rules**: Multi-stage YAML rules (e.g. `WEB-001` scan followed by `WEB-002` SQLi from the same IP).
* **Active Response / SOAR**: Optional `ufw` / `iptables` blocklist webhook for confirmed high-severity attackers.
* **Authentication & TLS**: Basic auth or OIDC login for the Flask SOC dashboard.

---

## Running Tests

```powershell
.\venv\Scripts\python.exe -m unittest discover tests
```
