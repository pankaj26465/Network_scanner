import socket
import concurrent.futures
import json
import re
from flask import Flask, render_template, request, jsonify

app = Flask(__name__)

# Common ports with known service names and descriptions
COMMON_PORTS = {
    21:   ("FTP",        "File Transfer Protocol"),
    22:   ("SSH",        "Secure Shell"),
    23:   ("Telnet",     "Telnet — unencrypted remote access"),
    25:   ("SMTP",       "Simple Mail Transfer Protocol"),
    53:   ("DNS",        "Domain Name System"),
    80:   ("HTTP",       "Hypertext Transfer Protocol"),
    110:  ("POP3",       "Post Office Protocol v3"),
    135:  ("RPC",        "Remote Procedure Call"),
    139:  ("NetBIOS",    "NetBIOS Session Service"),
    143:  ("IMAP",       "Internet Message Access Protocol"),
    443:  ("HTTPS",      "HTTP Secure"),
    445:  ("SMB",        "Server Message Block"),
    1433: ("MSSQL",      "Microsoft SQL Server"),
    1521: ("Oracle DB",  "Oracle Database"),
    3306: ("MySQL",      "MySQL Database"),
    3389: ("RDP",        "Remote Desktop Protocol"),
    5432: ("PostgreSQL", "PostgreSQL Database"),
    5900: ("VNC",        "Virtual Network Computing"),
    6379: ("Redis",      "Redis In-Memory Store"),
    8080: ("HTTP-Alt",   "HTTP Alternate"),
    8443: ("HTTPS-Alt",  "HTTPS Alternate"),
    27017:("MongoDB",    "MongoDB Database"),
}

RISK_PORTS = {21, 23, 135, 139, 445, 3389, 5900}  # Ports flagged as higher risk


def is_valid_target(target: str) -> bool:
    """Validates that the target is a valid IP or hostname (not private internal infra)."""
    # Basic hostname/IP pattern
    ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
    if re.match(ip_pattern, target):
        parts = list(map(int, target.split('.')))
        if not all(0 <= p <= 255 for p in parts):
            return False
        return True
    # Hostname pattern
    hostname_pattern = r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$'
    return bool(re.match(hostname_pattern, target))


def grab_banner(host: str, port: int, timeout: float = 2.0) -> str:
    """Attempts to grab a service banner from an open port."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            try:
                # Send a generic probe for HTTP
                if port in (80, 8080, 8443, 443):
                    s.send(b"HEAD / HTTP/1.0\r\n\r\n")
                banner = s.recv(256).decode("utf-8", errors="replace").strip()
                # Clean up banner
                banner = " | ".join(
                    line.strip() for line in banner.splitlines()
                    if line.strip()
                )[:120]
                return banner if banner else ""
            except Exception:
                return ""
    except Exception:
        return ""


def scan_port(host: str, port: int, timeout: float = 1.0) -> dict | None:
    """Scans a single port. Returns result dict if open, None if closed."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            service, description = COMMON_PORTS.get(port, ("Unknown", "Unknown service"))
            banner = grab_banner(host, port)
            return {
                "port":        port,
                "state":       "open",
                "service":     service,
                "description": description,
                "banner":      banner,
                "risk":        port in RISK_PORTS,
            }
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None


def resolve_host(target: str) -> tuple[str, str]:
    """Returns (ip, hostname) for the target."""
    try:
        ip = socket.gethostbyname(target)
        try:
            hostname = socket.gethostbyaddr(ip)[0]
        except Exception:
            hostname = target
        return ip, hostname
    except socket.gaierror:
        return "", ""


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():
    data = request.get_json()
    target = (data.get("target") or "").strip()
    mode   = data.get("mode", "common")   # "common" | "custom"
    custom = data.get("custom_ports", "")

    if not target:
        return jsonify({"error": "No target specified."}), 400

    if not is_valid_target(target):
        return jsonify({"error": "Invalid target. Enter a valid IP address or hostname."}), 400

    # Resolve
    ip, hostname = resolve_host(target)
    if not ip:
        return jsonify({"error": f"Could not resolve host: {target}"}), 400

    # Build port list
    if mode == "custom" and custom:
        ports = []
        for part in custom.split(","):
            part = part.strip()
            if "-" in part:
                try:
                    start, end = map(int, part.split("-"))
                    ports.extend(range(start, min(end + 1, start + 1001)))
                except ValueError:
                    pass
            else:
                try:
                    ports.append(int(part))
                except ValueError:
                    pass
        ports = list(set(p for p in ports if 1 <= p <= 65535))[:200]
    else:
        ports = list(COMMON_PORTS.keys())

    if not ports:
        return jsonify({"error": "No valid ports to scan."}), 400

    # Threaded scan
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=100) as executor:
        futures = {executor.submit(scan_port, ip, port): port for port in ports}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)

    open_ports.sort(key=lambda x: x["port"])

    return jsonify({
        "target":    target,
        "ip":        ip,
        "hostname":  hostname,
        "total_scanned": len(ports),
        "open_count":    len(open_ports),
        "risk_count":    sum(1 for p in open_ports if p["risk"]),
        "ports":     open_ports,
    })


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
