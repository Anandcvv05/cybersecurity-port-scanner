import socket
import threading
import io
import csv
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from flask import Flask, render_template, request, make_response

app = Flask(__name__)

SERVICES = {
    20: ("FTP-Data", "HIGH", "Unencrypted file transfer data channel"),
    21: ("FTP", "HIGH", "Brute-force and clear-text credentials possible"),
    22: ("SSH", "LOW", "Secure remote login service"),
    23: ("Telnet", "CRITICAL", "Clear-text remote access protocol"),
    25: ("SMTP", "MEDIUM", "Mail service; misconfiguration may allow abuse"),
    53: ("DNS", "MEDIUM", "DNS service; zone transfer misconfig possible"),
    67: ("DHCP", "MEDIUM", "DHCP service"),
    69: ("TFTP", "HIGH", "No authentication by default"),
    80: ("HTTP", "MEDIUM", "Unencrypted web service"),
    110: ("POP3", "HIGH", "Clear-text email retrieval"),
    111: ("RPC", "HIGH", "RPC service exposure"),
    135: ("MS-RPC", "HIGH", "Windows RPC exposure"),
    137: ("NetBIOS-NS", "HIGH", "Information disclosure possible"),
    138: ("NetBIOS-DGM", "HIGH", "NetBIOS datagram service"),
    139: ("NetBIOS-SSN", "HIGH", "SMB over NetBIOS exposure"),
    143: ("IMAP", "HIGH", "Email retrieval exposure"),
    161: ("SNMP", "HIGH", "Default community string risk"),
    389: ("LDAP", "HIGH", "Directory service exposure"),
    443: ("HTTPS", "LOW", "Encrypted web service"),
    445: ("SMB", "CRITICAL", "SMB exposure; legacy vulnerabilities possible"),
    465: ("SMTPS", "LOW", "Encrypted SMTP"),
    587: ("SMTP-Sub", "LOW", "Mail submission service"),
    631: ("IPP", "MEDIUM", "Printing service exposure"),
    993: ("IMAPS", "LOW", "Encrypted IMAP"),
    995: ("POP3S", "LOW", "Encrypted POP3"),
    1433: ("MSSQL", "HIGH", "Database exposure"),
    1521: ("Oracle-DB", "HIGH", "Database exposure"),
    1723: ("PPTP", "HIGH", "Weak VPN protocol"),
    3306: ("MySQL", "HIGH", "Database exposure"),
    3389: ("RDP", "HIGH", "Remote desktop exposure"),
    5432: ("PostgreSQL", "HIGH", "Database exposure"),
    5900: ("VNC", "HIGH", "Remote desktop exposure"),
    6379: ("Redis", "CRITICAL", "Often dangerous if unauthenticated"),
    8080: ("HTTP-Alt", "MEDIUM", "Alternate web service"),
    8443: ("HTTPS-Alt", "LOW", "Alternate HTTPS service"),
    8888: ("Jupyter", "HIGH", "Notebook service exposure"),
    9200: ("Elasticsearch", "CRITICAL", "Data exposure if unauthenticated"),
    27017: ("MongoDB", "CRITICAL", "Database exposure if unauthenticated"),
}

lock = threading.Lock()


def parse_ports(port_text):
    ports = set()

    if not port_text.strip():
        raise ValueError("Ports field cannot be empty.")

    for part in port_text.split(","):
        part = part.strip()
        if not part:
            continue

        if "-" in part:
            start, end = part.split("-", 1)
            start = int(start.strip())
            end = int(end.strip())

            if start < 1 or end > 65535 or start > end:
                raise ValueError(f"Invalid port range: {part}")

            for p in range(start, end + 1):
                ports.add(p)
        else:
            p = int(part)
            if p < 1 or p > 65535:
                raise ValueError(f"Invalid port: {p}")
            ports.add(p)

    if not ports:
        raise ValueError("No valid ports found.")

    return sorted(ports)


def grab_banner(host, port, timeout=1.0):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))

        if port in [80, 8080, 8000, 5000, 8888]:
            s.sendall(b"HEAD / HTTP/1.0\r\nHost: test\r\n\r\n")

        banner = s.recv(1024).decode(errors="ignore").strip()
        s.close()

        if banner:
            banner = " | ".join(banner.splitlines()[:2])
            return banner[:120]
        return ""
    except Exception:
        return ""


def scan_port(host, port, timeout=0.5, banner_grab=False):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        result = s.connect_ex((host, port))
        s.close()

        if result == 0:
            service, risk, note = SERVICES.get(
                port, ("Unknown", "UNKNOWN", "No specific service information available")
            )

            banner = ""
            if banner_grab:
                banner = grab_banner(host, port, timeout=timeout + 0.5)

            return {
                "port": port,
                "service": service,
                "risk": risk,
                "note": note,
                "banner": banner
            }
    except Exception:
        return None

    return None


def run_scan(target, ports, timeout=0.5, max_threads=100, banner_grab=False):
    results = []

    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        futures = [
            executor.submit(scan_port, target, port, timeout, banner_grab)
            for port in ports
        ]

        for future in as_completed(futures):
            result = future.result()
            if result:
                with lock:
                    results.append(result)

    results.sort(key=lambda x: x["port"])
    return results


@app.route("/", methods=["GET", "POST"])
def index():
    results = []
    message = None
    scan_data = None

    if request.method == "POST":
        target = request.form.get("target", "").strip()
        ports_input = request.form.get("ports", "").strip()
        timeout_input = request.form.get("timeout", "0.5").strip()
        threads_input = request.form.get("threads", "100").strip()
        banner_enabled = request.form.get("banner") == "on"

        try:
            if not target:
                raise ValueError("Target is required.")

            try:
                resolved_ip = socket.gethostbyname(target)
            except Exception:
                raise ValueError("Invalid host or IP address.")

            ports = parse_ports(ports_input)

            try:
                timeout = float(timeout_input)
            except ValueError:
                raise ValueError("Timeout must be a number.")

            try:
                max_threads = int(threads_input)
            except ValueError:
                raise ValueError("Max Threads must be an integer.")

            if timeout <= 0 or timeout > 10:
                raise ValueError("Timeout should be between 0.1 and 10 seconds.")

            if max_threads <= 0 or max_threads > 500:
                raise ValueError("Max Threads should be between 1 and 500.")

            results = run_scan(
                target=resolved_ip,
                ports=ports,
                timeout=timeout,
                max_threads=max_threads,
                banner_grab=banner_enabled
            )

            scan_data = {
                "target": target,
                "resolved_ip": resolved_ip,
                "ports_input": ports_input,
                "timeout": timeout,
                "threads": max_threads,
                "banner": banner_enabled
            }

            if results:
                message = f"Scan completed successfully for {target} ({resolved_ip}). Found {len(results)} open port(s)."
            else:
                message = f"Scan completed for {target} ({resolved_ip}). No open ports found in the given range."

        except Exception as e:
            message = f"Error: {str(e)}"

    return render_template(
        "index.html",
        results=results,
        message=message,
        scan_data=scan_data
    )


def get_scan_results_from_form():
    target = request.form.get("target", "").strip()
    ports_input = request.form.get("ports", "").strip()
    timeout = float(request.form.get("timeout", "0.5"))
    threads = int(request.form.get("threads", "100"))
    banner_enabled = request.form.get("banner") == "on"

    resolved_ip = socket.gethostbyname(target)
    ports = parse_ports(ports_input)
    results = run_scan(resolved_ip, ports, timeout, threads, banner_enabled)

    return target, resolved_ip, ports_input, timeout, threads, banner_enabled, results


@app.route("/download/txt", methods=["POST"])
def download_txt():
    target, resolved_ip, ports_input, timeout, threads, banner_enabled, results = get_scan_results_from_form()

    lines = []
    lines.append(f"Scan Results for {target} ({resolved_ip})")
    lines.append(f"Ports: {ports_input}")
    lines.append(f"Timeout: {timeout}")
    lines.append(f"Threads: {threads}")
    lines.append(f"Banner Grabbing: {'Enabled' if banner_enabled else 'Disabled'}")
    lines.append("=" * 60)

    for row in results:
        lines.append(f"Port    : {row['port']}")
        lines.append(f"Service : {row['service']}")
        lines.append(f"Risk    : {row['risk']}")
        lines.append(f"Note    : {row['note']}")
        lines.append(f"Banner  : {row['banner'] if row['banner'] else '-'}")
        lines.append("-" * 60)

    if not results:
        lines.append("No open ports found.")

    response = make_response("\n".join(lines))
    response.headers["Content-Disposition"] = f"attachment; filename=scan_results_{target}.txt"
    response.headers["Content-Type"] = "text/plain"
    return response


@app.route("/download/csv", methods=["POST"])
def download_csv():
    target, resolved_ip, ports_input, timeout, threads, banner_enabled, results = get_scan_results_from_form()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Port", "Service", "Risk", "Note", "Banner"])

    for row in results:
        writer.writerow([
            row["port"],
            row["service"],
            row["risk"],
            row["note"],
            row["banner"]
        ])

    response = make_response(output.getvalue())
    response.headers["Content-Disposition"] = f"attachment; filename=scan_results_{target}.csv"
    response.headers["Content-Type"] = "text/csv"
    return response


@app.route("/download/json", methods=["POST"])
def download_json():
    target, resolved_ip, ports_input, timeout, threads, banner_enabled, results = get_scan_results_from_form()

    payload = {
        "target": target,
        "resolved_ip": resolved_ip,
        "ports": ports_input,
        "timeout": timeout,
        "threads": threads,
        "banner_grabbing": banner_enabled,
        "results": results
    }

    response = make_response(json.dumps(payload, indent=2))
    response.headers["Content-Disposition"] = f"attachment; filename=scan_results_{target}.json"
    response.headers["Content-Type"] = "application/json"
    return response


if __name__ == "__main__":
    app.run(debug=True)