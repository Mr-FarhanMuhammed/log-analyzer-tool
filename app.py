from flask import Flask, render_template, request, jsonify
import re, collections, os, json
from datetime import datetime

app = Flask(__name__)

# ── Default Settings ──────────────────────────────────
DEFAULT_SETTINGS = {
    "brute_force_threshold": 5,
    "dos_threshold": 10,
    "dir_scan_threshold": 4,
    "suspicious_paths": [
        "/admin", "/phpmyadmin", "/wp-admin", "/wp-login",
        "/.env", "/backup", "/config", "/.git",
        "/etc/passwd", "/shell", "/cmd", "/eval"
    ],
    "severity_map": {
        "BRUTE FORCE":    "CRITICAL",
        "SQL INJECTION":  "CRITICAL",
        "XSS ATTEMPT":    "CRITICAL",
        "DIRECTORY SCAN": "HIGH",
        "POSSIBLE DoS":   "HIGH",
        "SUSPICIOUS PATH":"MEDIUM"
    },
    "report_format": "txt"
}

SQLI_PATTERNS = [
    r"(\%27|\'|--|\%23|#)",
    r"(union.*select|select.*from|insert.*into|drop.*table)",
    r"OR\s+1\s*=\s*1",
    r"1\s*=\s*1",
]
XSS_PATTERNS = [
    r"<script.*?>", r"javascript:", r"onerror\s*=",
    r"onload\s*=", r"alert\s*\(",
]

def parse_log_line(line):
    pattern = r'(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) \S+" (\d+) (\d+)'
    match = re.match(pattern, line)
    if match:
        return {
            "ip":     match.group(1),
            "time":   match.group(2),
            "method": match.group(3),
            "path":   match.group(4),
            "status": int(match.group(5)),
            "size":   int(match.group(6)),
        }
    return None

def analyze_logs(entries, settings):
    alerts = []
    failed     = collections.defaultdict(int)
    not_found  = collections.defaultdict(list)
    ip_count   = collections.Counter(e["ip"] for e in entries)
    status_count = collections.Counter(e["status"] for e in entries)

    BF  = settings.get("brute_force_threshold", 5)
    DOS = settings.get("dos_threshold", 10)
    DIR = settings.get("dir_scan_threshold", 4)
    suspicious_paths = settings.get("suspicious_paths", DEFAULT_SETTINGS["suspicious_paths"])
    severity_map     = settings.get("severity_map", DEFAULT_SETTINGS["severity_map"])

    for e in entries:
        if e["status"] == 401 and ("login" in e["path"] or "auth" in e["path"]):
            failed[e["ip"]] += 1
        if e["status"] in [403, 404]:
            not_found[e["ip"]].append(e["path"])
        for p in SQLI_PATTERNS:
            if re.search(p, e["path"], re.IGNORECASE):
                alerts.append({"type": "SQL INJECTION",
                    "severity": severity_map.get("SQL INJECTION", "CRITICAL"),
                    "ip": e["ip"], "detail": f"SQLi payload: {e['path']}", "time": e["time"]})
                break
        for p in XSS_PATTERNS:
            if re.search(p, e["path"], re.IGNORECASE):
                alerts.append({"type": "XSS ATTEMPT",
                    "severity": severity_map.get("XSS ATTEMPT", "CRITICAL"),
                    "ip": e["ip"], "detail": f"XSS payload: {e['path']}", "time": e["time"]})
                break
        for sp in suspicious_paths:
            if sp in e["path"].lower():
                alerts.append({"type": "SUSPICIOUS PATH",
                    "severity": severity_map.get("SUSPICIOUS PATH", "MEDIUM"),
                    "ip": e["ip"], "detail": f"Sensitive path: {e['path']}", "time": e["time"]})
                break

    for ip, count in failed.items():
        if count >= BF:
            alerts.append({"type": "BRUTE FORCE",
                "severity": severity_map.get("BRUTE FORCE", "CRITICAL"),
                "ip": ip, "detail": f"{count} failed login attempts",
                "time": datetime.now().strftime("%d/%b/%Y:%H:%M:%S")})

    for ip, paths in not_found.items():
        if len(paths) >= DIR:
            alerts.append({"type": "DIRECTORY SCAN",
                "severity": severity_map.get("DIRECTORY SCAN", "HIGH"),
                "ip": ip, "detail": f"Scanned {len(paths)} paths: {', '.join(set(paths))}",
                "time": datetime.now().strftime("%d/%b/%Y:%H:%M:%S")})

    for ip, count in ip_count.items():
        if count >= DOS:
            alerts.append({"type": "POSSIBLE DoS",
                "severity": severity_map.get("POSSIBLE DoS", "HIGH"),
                "ip": ip, "detail": f"{count} requests from same IP",
                "time": datetime.now().strftime("%d/%b/%Y:%H:%M:%S")})

    sev = collections.Counter(a["severity"] for a in alerts)
    return {
        "total_entries": len(entries),
        "unique_ips":    len(ip_count),
        "total_alerts":  len(alerts),
        "alerts":        alerts,
        "status_codes":  dict(status_count),
        "top_ips":       ip_count.most_common(5),
        "critical":      sev.get("CRITICAL", 0),
        "high":          sev.get("HIGH", 0),
        "medium":        sev.get("MEDIUM", 0),
    }

def generate_txt_report(result):
    lines = ["=" * 55, "     SOC LOG ANALYZER - THREAT REPORT",
             f"     Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", "=" * 55, ""]
    lines += [f"Total Entries : {result['total_entries']}",
              f"Unique IPs    : {result['unique_ips']}",
              f"Total Alerts  : {result['total_alerts']}", ""]
    lines.append("ALERTS:\n" + "-" * 40)
    for i, a in enumerate(result["alerts"], 1):
        lines += [f"\n[ALERT #{i}]", f"  Type    : {a['type']}",
                  f"  Severity: {a['severity']}", f"  IP      : {a['ip']}",
                  f"  Detail  : {a['detail']}"]
    return "\n".join(lines)

def generate_json_report(result):
    return json.dumps({
        "generated": datetime.now().isoformat(),
        "summary": {
            "total_entries": result["total_entries"],
            "unique_ips": result["unique_ips"],
            "total_alerts": result["total_alerts"],
            "critical": result["critical"],
            "high": result["high"],
            "medium": result["medium"],
        },
        "alerts": result["alerts"]
    }, indent=2)

@app.route("/")
def index():
    return render_template("dashboard.html", default_settings=DEFAULT_SETTINGS)

@app.route("/analyze", methods=["POST"])
def analyze():
    settings_raw = request.form.get("settings", "{}")
    try:
        settings = json.loads(settings_raw)
    except:
        settings = DEFAULT_SETTINGS

    if "logfile" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400
    file = request.files["logfile"]
    content = file.read().decode("utf-8", errors="ignore")
    entries = [p for p in (parse_log_line(l.strip()) for l in content.splitlines()) if p]
    if not entries:
        return jsonify({"error": "No valid log entries found"}), 400
    result = analyze_logs(entries, settings)
    result["settings"] = settings
    return jsonify(result)

@app.route("/analyze-path", methods=["POST"])
def analyze_path():
    data = request.get_json()
    filepath = data.get("path", "")
    settings = data.get("settings", DEFAULT_SETTINGS)
    if not os.path.exists(filepath):
        return jsonify({"error": f"File not found: {filepath}"}), 400
    entries = []
    with open(filepath, "r", errors="ignore") as f:
        for line in f:
            p = parse_log_line(line.strip())
            if p: entries.append(p)
    if not entries:
        return jsonify({"error": "No valid log entries found"}), 400
    result = analyze_logs(entries, settings)
    result["settings"] = settings
    return jsonify(result)

@app.route("/export", methods=["POST"])
def export():
    from flask import Response
    data = request.get_json()
    result  = data.get("result", {})
    fmt     = data.get("format", "txt")
    if fmt == "json":
        content  = generate_json_report(result)
        mimetype = "application/json"
        filename = f"soc_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    else:
        content  = generate_txt_report(result)
        mimetype = "text/plain"
        filename = f"soc_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    return Response(content, mimetype=mimetype,
        headers={"Content-Disposition": f"attachment; filename={filename}"})

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
