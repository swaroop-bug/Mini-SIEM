"""Mini SIEM Web Application: Overview dashboard, Alert investigation, Rules catalog & Triage."""
import argparse
import csv
import io
import json
from datetime import datetime
from pathlib import Path
from flask import Flask, Response, abort, g, jsonify, render_template, request

import db
from engine.matcher import RULES_DIR, load_rules, run_detection
from enrichment import enrich_all_alert_ips, enrich_ip


def format_timestamp(ts_str):
    """Format ISO timestamp into human-readable format."""
    if not ts_str:
        return ""
    try:
        dt = datetime.fromisoformat(ts_str)
        return dt.strftime("%b %d, %Y %H:%M:%S")
    except Exception:
        return ts_str


def calculate_duration(start_str, end_str):
    """Calculate human-readable duration between two ISO timestamps."""
    if not start_str or not end_str:
        return "N/A"
    try:
        start = datetime.fromisoformat(start_str)
        end = datetime.fromisoformat(end_str)
        delta_sec = max(0, int((end - start).total_seconds()))
        if delta_sec < 60:
            return f"{delta_sec}s"
        elif delta_sec < 3600:
            minutes = delta_sec // 60
            seconds = delta_sec % 60
            return f"{minutes}m {seconds}s"
        else:
            hours = delta_sec // 3600
            minutes = (delta_sec % 3600) // 60
            return f"{hours}h {minutes}m"
    except Exception:
        return "N/A"


def get_compromise_signals(conn):
    """Detect success AFTER 5+ failures within 10 min from same IP."""
    return conn.execute(
        """
        SELECT s.id, s.timestamp, s.src_ip, s.user, s.host, COUNT(f.id) AS prior_failures
        FROM events AS s
        JOIN events AS f
          ON f.src_ip = s.src_ip
         AND f.event_type = 'ssh_failed_login'
         AND f.timestamp < s.timestamp
         AND f.timestamp >= strftime('%Y-%m-%dT%H:%M:%S', s.timestamp, '-10 minutes')
        WHERE s.event_type = 'ssh_success_login'
        GROUP BY s.id
        HAVING COUNT(f.id) >= 5
        ORDER BY s.timestamp DESC
        """
    ).fetchall()


def get_hourly_activity(conn):
    """Fetch 24-hour distribution of events for timeline histogram."""
    rows = conn.execute(
        """
        SELECT strftime('%H', timestamp) AS hour, COUNT(*) AS count
        FROM events
        GROUP BY hour
        ORDER BY hour ASC
        """
    ).fetchall()
    hourly = {f"{h:02d}": 0 for h in range(24)}
    for r in rows:
        if r["hour"] and r["hour"] in hourly:
            hourly[r["hour"]] = r["count"]
    return hourly


def create_app(db_path=None):
    app = Flask(__name__)
    app.config["DB_PATH"] = Path(db_path) if db_path else db.DB_PATH

    # Register template filters
    app.jinja_env.filters["format_ts"] = format_timestamp
    app.jinja_env.filters["duration"] = calculate_duration

    def get_conn():
        if "db_conn" not in g:
            g.db_conn = db.get_connection(app.config["DB_PATH"])
        return g.db_conn

    @app.teardown_appcontext
    def close_conn(exception):
        conn = g.pop("db_conn", None)
        if conn is not None:
            conn.close()

    @app.route("/")
    def overview():
        conn = get_conn()

        # 1. Stat cards metrics
        total_events = conn.execute("SELECT COUNT(*) AS n FROM events").fetchone()["n"]
        total_alerts = conn.execute("SELECT COUNT(*) AS n FROM alerts").fetchone()["n"]
        critical_high = conn.execute(
            "SELECT COUNT(*) AS n FROM alerts WHERE severity IN ('critical', 'high')"
        ).fetchone()["n"]
        unique_attackers = conn.execute(
            "SELECT COUNT(DISTINCT src_ip) AS n FROM alerts WHERE src_ip IS NOT NULL"
        ).fetchone()["n"]

        stats = {
            "total_events": total_events,
            "total_alerts": total_alerts,
            "critical_high": critical_high,
            "unique_attackers": unique_attackers,
        }

        # 2. Compromise warnings (e.g. Brute Force -> Success)
        compromises = get_compromise_signals(conn)

        # 3. Severity distribution (ordered standard severities)
        severity_order = ["critical", "high", "medium", "low"]
        severity_counts = {s: 0 for s in severity_order}
        for row in conn.execute(
            "SELECT severity, COUNT(*) AS n FROM alerts GROUP BY severity"
        ).fetchall():
            s = row["severity"].lower()
            if s in severity_counts:
                severity_counts[s] = row["n"]
            else:
                severity_counts[s] = row["n"]

        severity_pct = {}
        for s, count in severity_counts.items():
            pct = round((count / total_alerts * 100), 1) if total_alerts > 0 else 0
            severity_pct[s] = pct

        # 4. Top attacker IPs
        top_attackers = conn.execute(
            """
            SELECT 
                src_ip, 
                COUNT(*) AS alert_count, 
                SUM(event_count) AS total_events,
                GROUP_CONCAT(DISTINCT rule_id) AS rule_ids,
                MAX(last_seen) AS last_seen,
                MAX(severity) AS max_severity
            FROM alerts 
            WHERE src_ip IS NOT NULL AND src_ip != ''
            GROUP BY src_ip 
            ORDER BY alert_count DESC, total_events DESC 
            LIMIT 5
            """
        ).fetchall()

        # 5. Hourly activity timeline
        hourly_activity = get_hourly_activity(conn)

        # 6. Status distribution
        status_counts = {"new": 0, "investigating": 0, "resolved": 0, "false_positive": 0}
        for row in conn.execute("SELECT status, COUNT(*) AS n FROM alerts GROUP BY status").fetchall():
            st = (row["status"] or "new").lower()
            if st in status_counts:
                status_counts[st] = row["n"]

        # 7. Alerts table with query filters
        severity_filter = request.args.get("severity", "").strip().lower()
        status_filter = request.args.get("status", "").strip().lower()
        ip_filter = request.args.get("ip", "").strip()
        search_query = request.args.get("q", "").strip()

        sql = "SELECT * FROM alerts WHERE 1=1"
        params = []

        if severity_filter and severity_filter in severity_order:
            sql += " AND LOWER(severity) = ?"
            params.append(severity_filter)

        if status_filter and status_filter in status_counts:
            sql += " AND LOWER(status) = ?"
            params.append(status_filter)

        if ip_filter:
            sql += " AND src_ip = ?"
            params.append(ip_filter)

        if search_query:
            sql += " AND (rule_name LIKE ? OR rule_id LIKE ? OR src_ip LIKE ? OR mitre_id LIKE ? OR summary LIKE ?)"
            term = f"%{search_query}%"
            params.extend([term, term, term, term, term])

        sql += " ORDER BY id DESC"
        alerts = conn.execute(sql, params).fetchall()

        # 8. IP Threat Intelligence Enrichments (AbuseIPDB)
        ip_enrichments = db.get_all_ip_enrichments(conn)
        for attacker in top_attackers:
            ip = attacker["src_ip"]
            if ip and ip not in ip_enrichments:
                enriched = enrich_ip(ip, conn)
                if enriched:
                    ip_enrichments[ip] = enriched

        return render_template(
            "overview.html",
            stats=stats,
            compromises=compromises,
            severity_counts=severity_counts,
            severity_pct=severity_pct,
            top_attackers=top_attackers,
            hourly_activity=hourly_activity,
            status_counts=status_counts,
            alerts=alerts,
            ip_enrichments=ip_enrichments,
            severity_filter=severity_filter,
            status_filter=status_filter,
            ip_filter=ip_filter,
            search_query=search_query,
        )

    @app.route("/alerts/<int:alert_id>")
    def alert_detail(alert_id):
        conn = get_conn()

        # Fetch alert metadata
        alert = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not alert:
            abort(404, description=f"Alert #{alert_id} not found.")

        # Check if attacker IP matches compromise events
        compromise = conn.execute(
            """
            SELECT s.timestamp, s.src_ip, s.user, COUNT(f.id) AS prior_failures
            FROM events AS s
            JOIN events AS f
              ON f.src_ip = s.src_ip
             AND f.event_type = 'ssh_failed_login'
             AND f.timestamp < s.timestamp
             AND f.timestamp >= strftime('%Y-%m-%dT%H:%M:%S', s.timestamp, '-10 minutes')
            WHERE s.event_type = 'ssh_success_login' AND s.src_ip = ?
            GROUP BY s.id
            HAVING COUNT(f.id) >= 5
            ORDER BY s.timestamp DESC
            LIMIT 1
            """,
            (alert["src_ip"],),
        ).fetchone()

        # Fetch evidence events
        events = conn.execute(
            """
            SELECT e.* 
            FROM events e
            JOIN alert_events ae ON e.id = ae.event_id
            WHERE ae.alert_id = ?
            ORDER BY e.timestamp ASC, e.id ASC
            """,
            (alert_id,),
        ).fetchall()

        # Event type summary breakdown
        type_counts = {}
        for ev in events:
            t = ev["event_type"]
            type_counts[t] = type_counts.get(t, 0) + 1

        duration = calculate_duration(alert["first_seen"], alert["last_seen"])
        ip_intel = enrich_ip(alert["src_ip"], conn) if alert["src_ip"] else None

        return render_template(
            "alert_detail.html",
            alert=alert,
            events=events,
            type_counts=type_counts,
            duration=duration,
            compromise=compromise,
            ip_intel=ip_intel,
        )

    @app.route("/rules")
    def rules_catalog():
        conn = get_conn()
        try:
            rules = load_rules(RULES_DIR)
        except Exception:
            rules = []

        # Annotate with alert trigger counts
        rules_data = []
        for r in rules:
            rule_id = r["id"]
            row = conn.execute("SELECT COUNT(*) AS n FROM alerts WHERE rule_id = ?", (rule_id,)).fetchone()
            r_copy = dict(r)
            r_copy["alert_count"] = row["n"] if row else 0
            rules_data.append(r_copy)

        return render_template("rules.html", rules=rules_data)

    @app.route("/logs")
    def logs_explorer():
        conn = get_conn()
        source_filter = request.args.get("source", "").strip()
        type_filter = request.args.get("event_type", "").strip()
        ip_filter = request.args.get("ip", "").strip()
        search_query = request.args.get("q", "").strip()
        page = max(1, request.args.get("page", 1, type=int))
        per_page = 50
        offset = (page - 1) * per_page

        where_clauses = ["1=1"]
        params = []
        if source_filter:
            where_clauses.append("source = ?")
            params.append(source_filter)
        if type_filter:
            where_clauses.append("event_type = ?")
            params.append(type_filter)
        if ip_filter:
            where_clauses.append("src_ip = ?")
            params.append(ip_filter)
        if search_query:
            where_clauses.append("(raw LIKE ? OR src_ip LIKE ? OR user LIKE ? OR path LIKE ?)")
            term = f"%{search_query}%"
            params.extend([term, term, term, term])

        where_sql = " AND ".join(where_clauses)
        total_matching = conn.execute(f"SELECT COUNT(*) AS n FROM events WHERE {where_sql}", params).fetchone()["n"]
        total_pages = max(1, (total_matching + per_page - 1) // per_page)

        events = conn.execute(
            f"SELECT * FROM events WHERE {where_sql} ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?",
            params + [per_page, offset],
        ).fetchall()

        sources = [r["source"] for r in conn.execute("SELECT DISTINCT source FROM events ORDER BY source").fetchall()]
        event_types = [r["event_type"] for r in conn.execute("SELECT DISTINCT event_type FROM events ORDER BY event_type").fetchall()]

        return render_template(
            "logs.html",
            events=events,
            total_matching=total_matching,
            page=page,
            total_pages=total_pages,
            sources=sources,
            event_types=event_types,
            source_filter=source_filter,
            type_filter=type_filter,
            ip_filter=ip_filter,
            search_query=search_query,
        )

    @app.route("/export/blocklist")
    def export_blocklist():
        conn = get_conn()
        fmt = request.args.get("format", "ufw").strip().lower()
        rows = conn.execute(
            "SELECT DISTINCT src_ip FROM alerts WHERE src_ip IS NOT NULL AND src_ip != '' AND status != 'false_positive' ORDER BY src_ip"
        ).fetchall()
        ips = [r["src_ip"] for r in rows]

        if fmt == "iptables":
            lines = [f"iptables -A INPUT -s {ip} -j DROP" for ip in ips]
        else:
            lines = [f"ufw deny from {ip} to any" for ip in ips]

        content = "\n".join(lines) + ("\n" if lines else "")
        return Response(
            content,
            mimetype="text/plain",
            headers={"Content-Disposition": f"attachment; filename=minisiem-blocklist-{fmt}.sh"},
        )

    @app.route("/api/alerts/<int:alert_id>/status", methods=["POST"])
    def update_status(alert_id):
        conn = get_conn()
        data = request.get_json(silent=True) or request.form
        new_status = data.get("status", "").strip().lower()
        notes = data.get("notes")

        alert = conn.execute("SELECT id FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not alert:
            abort(404, description=f"Alert #{alert_id} not found.")

        try:
            db.update_alert_triage(conn, alert_id, new_status, notes)
            return jsonify({"success": True, "alert_id": alert_id, "status": new_status, "notes": notes})
        except ValueError as e:
            return jsonify({"success": False, "error": str(e)}), 400

    @app.route("/alerts/<int:alert_id>/export/log")
    def export_alert_log(alert_id):
        conn = get_conn()
        events = conn.execute(
            """
            SELECT e.raw FROM events e
            JOIN alert_events ae ON e.id = ae.event_id
            WHERE ae.alert_id = ?
            ORDER BY e.timestamp ASC, e.id ASC
            """,
            (alert_id,),
        ).fetchall()

        if not events:
            abort(404, description=f"No evidence events for alert #{alert_id}")

        content = "\n".join(e["raw"] for e in events)
        return Response(
            content,
            mimetype="text/plain",
            headers={"Content-Disposition": f"attachment; filename=alert-{alert_id}-evidence.log"},
        )

    @app.route("/alerts/<int:alert_id>/export/json")
    def export_alert_json(alert_id):
        conn = get_conn()
        alert = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not alert:
            abort(404, description=f"Alert #{alert_id} not found.")

        events = conn.execute(
            """
            SELECT e.* FROM events e
            JOIN alert_events ae ON e.id = ae.event_id
            WHERE ae.alert_id = ?
            ORDER BY e.timestamp ASC, e.id ASC
            """,
            (alert_id,),
        ).fetchall()

        payload = {
            "alert": dict(alert),
            "evidence_count": len(events),
            "events": [dict(e) for e in events],
        }

        return Response(
            json.dumps(payload, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": f"attachment; filename=alert-{alert_id}.json"},
        )

    @app.route("/export/alerts.csv")
    def export_alerts_csv():
        conn = get_conn()
        alerts = conn.execute("SELECT * FROM alerts ORDER BY id ASC").fetchall()

        output = io.StringIO()
        writer = csv.writer(output)
        headers = ["id", "rule_id", "rule_name", "severity", "status", "mitre_id", "src_ip",
                   "event_count", "first_seen", "last_seen", "summary", "analyst_notes"]
        writer.writerow(headers)

        for a in alerts:
            writer.writerow([a[h] if h in a.keys() else "" for h in headers])

        return Response(
            output.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=minisiem-alerts.csv"},
        )

    @app.route("/api/detection/run", methods=["POST"])
    def trigger_detection():
        try:
            rules, alerts = run_detection(db_path=app.config["DB_PATH"])
            return jsonify({
                "success": True,
                "rules_loaded": len(rules),
                "alerts_generated": len(alerts),
            })
        except Exception as e:
            return jsonify({"success": False, "error": str(e)}), 500

    @app.route("/api/stats")
    def api_stats():
        conn = get_conn()
        total_events = conn.execute("SELECT COUNT(*) AS n FROM events").fetchone()["n"]
        total_alerts = conn.execute("SELECT COUNT(*) AS n FROM alerts").fetchone()["n"]
        severities = {row["severity"]: row["n"] for row in conn.execute(
            "SELECT severity, COUNT(*) AS n FROM alerts GROUP BY severity"
        ).fetchall()}
        return jsonify({
            "total_events": total_events,
            "total_alerts": total_alerts,
            "severities": severities,
        })

    @app.errorhandler(404)
    def page_not_found(e):
        return render_template("404.html", error=e), 404

    return app


def main():
    parser = argparse.ArgumentParser(description="Run MiniSIEM Web Dashboard")
    parser.add_argument("--host", default="127.0.0.1", help="Host address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5000, help="Port (default: 5000)")
    parser.add_argument("--debug", action="store_true", help="Run in debug mode")
    args = parser.parse_args()

    db.init_db()
    app = create_app()
    print(f"Mini SIEM Dashboard running at http://{args.host}:{args.port}/")
    app.run(host=args.host, port=args.port, debug=args.debug)


if __name__ == "__main__":
    main()
