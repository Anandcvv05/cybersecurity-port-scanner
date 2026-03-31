import socket
import threading
import time
import queue
import sys
import csv
import json
import re
from datetime import datetime
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

APP_TITLE = "NetScan Pro — AICTE Cybersecurity Project"
APP_SUBTITLE = "Professional TCP Port Scanner for Educational & Authorized Security Testing"

SERVICES = {
    20: ("FTP-Data", "HIGH", "Unencrypted file transfer data channel"),
    21: ("FTP", "HIGH", "Brute-force, anonymous login, clear-text credentials"),
    22: ("SSH", "LOW", "Generally secure; verify version and hardening"),
    23: ("Telnet", "CRITICAL", "Clear-text remote login; replace with SSH"),
    25: ("SMTP", "MEDIUM", "Mail relay abuse or misconfiguration possible"),
    53: ("DNS", "MEDIUM", "Zone transfer and amplification risk"),
    67: ("DHCP", "MEDIUM", "Rogue DHCP attacks possible"),
    69: ("TFTP", "HIGH", "No authentication; file exposure risk"),
    80: ("HTTP", "MEDIUM", "Web attack surface; test for XSS, SQLi, auth issues"),
    110: ("POP3", "HIGH", "Clear-text email retrieval"),
    111: ("RPC", "HIGH", "Legacy remote procedure surface"),
    123: ("NTP", "MEDIUM", "Amplification misuse possible"),
    135: ("MS-RPC", "HIGH", "Windows RPC exposure"),
    137: ("NetBIOS-NS", "HIGH", "Information leakage"),
    138: ("NetBIOS-DGM", "HIGH", "Legacy Windows sharing exposure"),
    139: ("NetBIOS-SSN", "HIGH", "SMB over NetBIOS attack surface"),
    143: ("IMAP", "HIGH", "Credential attack surface"),
    161: ("SNMP", "HIGH", "Default community strings may expose device data"),
    389: ("LDAP", "HIGH", "Directory service exposure"),
    443: ("HTTPS", "LOW", "Encrypted web service"),
    445: ("SMB", "CRITICAL", "High-value Windows file-sharing target"),
    465: ("SMTPS", "LOW", "Encrypted SMTP"),
    587: ("SMTP-Submission", "LOW", "Check authentication enforcement"),
    631: ("IPP", "MEDIUM", "Printer/CUPS exposure"),
    636: ("LDAPS", "LOW", "Encrypted LDAP"),
    873: ("rsync", "HIGH", "Possible unauthenticated file access"),
    993: ("IMAPS", "LOW", "Encrypted IMAP"),
    995: ("POP3S", "LOW", "Encrypted POP3"),
    1433: ("MSSQL", "HIGH", "Database exposure and brute-force risk"),
    1521: ("Oracle-DB", "HIGH", "Database service exposure"),
    1723: ("PPTP", "HIGH", "Legacy VPN protocol; weak by modern standards"),
    2049: ("NFS", "HIGH", "Network file share exposure"),
    2375: ("Docker", "CRITICAL", "Unauthenticated Docker API can lead to host takeover"),
    3000: ("Dev-HTTP", "MEDIUM", "Development web service; should not be public"),
    3306: ("MySQL", "HIGH", "Database exposure"),
    3389: ("RDP", "HIGH", "Remote desktop brute-force risk"),
    5000: ("Dev-HTTP", "MEDIUM", "Common Flask development server port"),
    5432: ("PostgreSQL", "HIGH", "Database exposure"),
    5900: ("VNC", "HIGH", "Remote desktop service exposure"),
    5985: ("WinRM-HTTP", "HIGH", "Windows remote management exposure"),
    5986: ("WinRM-HTTPS", "MEDIUM", "Secure WinRM endpoint"),
    6379: ("Redis", "CRITICAL", "Misconfigured Redis can lead to compromise"),
    6443: ("Kubernetes-API", "HIGH", "Cluster control plane exposure"),
    8080: ("HTTP-Alt", "MEDIUM", "Alternate web/admin interface"),
    8443: ("HTTPS-Alt", "LOW", "Alternate secure web service"),
    8888: ("Jupyter", "HIGH", "Notebook exposure may allow code execution"),
    9200: ("Elasticsearch", "CRITICAL", "Unauthenticated access may expose indexed data"),
    27017: ("MongoDB", "CRITICAL", "Database may be exposed without auth"),
}

RISK_COLORS = {
    "CRITICAL": "#ff4d6d",
    "HIGH": "#ff9f1c",
    "MEDIUM": "#ffd166",
    "LOW": "#80ed99",
    "UNKNOWN": "#adb5bd",
}

DARK_BG = "#0b1220"
PANEL_BG = "#121a2b"
CARD_BG = "#182235"
ACCENT = "#4cc9f0"
ACCENT_2 = "#8b5cf6"
TEXT_PRIMARY = "#e5e7eb"
TEXT_MUTED = "#94a3b8"
SUCCESS = "#22c55e"
DANGER = "#ef4444"
BORDER = "#23314d"


def parse_ports(text: str):
    ports = set()
    for part in text.split(','):
        part = part.strip()
        if not part:
            continue
        if '-' in part:
            start_s, end_s = part.split('-', 1)
            start_p, end_p = int(start_s), int(end_s)
            if not (0 <= start_p <= 65535 and 0 <= end_p <= 65535 and start_p <= end_p):
                raise ValueError(f"Invalid range: {part}")
            ports.update(range(start_p, end_p + 1))
        else:
            p = int(part)
            if not (0 <= p <= 65535):
                raise ValueError(f"Invalid port: {p}")
            ports.add(p)
    if not ports:
        raise ValueError("No valid ports provided.")
    return sorted(ports)


def grab_banner(host: str, port: int, timeout: float = 1.2) -> str:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, port))
        if port in (80, 8080, 8000, 3000, 5000, 8888, 8443):
            sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
        banner = sock.recv(1024).decode(errors="replace").strip()
        sock.close()
        banner = " | ".join(banner.splitlines()[:2])
        return banner[:120]
    except Exception:
        return ""


class PortScanner:
    def __init__(self, target, ports, timeout=0.5, max_workers=300, banner_scan=False):
        self.target = target
        self.ports = ports
        self.timeout = timeout
        self.max_workers = max_workers
        self.banner_scan = banner_scan
        self.total_ports = len(ports)
        self.scanned_count = 0
        self.open_ports = []
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self.result_queue = queue.Queue()

    def stop(self):
        self._stop_event.set()

    def resolve_target(self):
        return socket.gethostbyname(self.target)

    def _scan_port(self, port):
        if self._stop_event.is_set():
            return
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((self.target, port))
            if result == 0:
                service, risk, note = SERVICES.get(port, ("Unknown", "UNKNOWN", "No mapped security note available"))
                banner = grab_banner(self.target, port, timeout=self.timeout + 0.7) if self.banner_scan else ""
                with self._lock:
                    self.open_ports.append((port, service, risk, note, banner))
                self.result_queue.put(("open", port, service, risk, note, banner))
            sock.close()
        except Exception:
            pass
        finally:
            with self._lock:
                self.scanned_count += 1
            self.result_queue.put(("progress", self.scanned_count, self.total_ports, None, None, None))

    def _worker(self, sem, port):
        try:
            self._scan_port(port)
        finally:
            sem.release()

    def run(self):
        sem = threading.Semaphore(self.max_workers)
        threads = []
        for port in self.ports:
            if self._stop_event.is_set():
                break
            sem.acquire()
            t = threading.Thread(target=self._worker, args=(sem, port), daemon=True)
            threads.append(t)
            t.start()
        for t in threads:
            t.join()
        self.result_queue.put(("done", None, None, None, None, None))


class ScannerGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1180x760")
        self.minsize(960, 650)
        self.configure(bg=DARK_BG)

        self.scanner = None
        self.scanner_thread = None
        self.start_time = None
        self.results = []

        self._setup_style()
        self._build_ui()

    def _setup_style(self):
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("TFrame", background=DARK_BG)
        style.configure("TLabel", background=DARK_BG, foreground=TEXT_PRIMARY, font=("Segoe UI", 10))
        style.configure("Treeview", background=CARD_BG, fieldbackground=CARD_BG, foreground=TEXT_PRIMARY, rowheight=24)
        style.configure("Treeview.Heading", background=PANEL_BG, foreground=ACCENT, font=("Segoe UI", 10, "bold"))
        style.map("Treeview", background=[("selected", ACCENT_2)])
        style.configure("Horizontal.TProgressbar", background=ACCENT, troughcolor=PANEL_BG, bordercolor=PANEL_BG)

    def _build_ui(self):
        header = tk.Frame(self, bg=PANEL_BG, height=60)
        header.pack(fill="x")
        header.pack_propagate(False)
        tk.Label(header, text="NetScan Pro", bg=PANEL_BG, fg=ACCENT, font=("Segoe UI", 18, "bold")).pack(side="left", padx=16, pady=12)
        tk.Label(header, text="AICTE Cybersecurity Internship Project", bg=PANEL_BG, fg=TEXT_MUTED, font=("Segoe UI", 10)).pack(side="left", pady=12)

        body = tk.Frame(self, bg=DARK_BG)
        body.pack(fill="both", expand=True, padx=14, pady=12)

        left = tk.Frame(body, bg=DARK_BG, width=320)
        left.pack(side="left", fill="y", padx=(0, 12))
        left.pack_propagate(False)

        right = tk.Frame(body, bg=DARK_BG)
        right.pack(side="left", fill="both", expand=True)

        self._build_controls(left)
        self._build_results(right)
        self._build_statusbar()

    def _card(self, parent, title):
        frame = tk.Frame(parent, bg=CARD_BG, padx=12, pady=10)
        frame.pack(fill="x", pady=(0, 10))
        tk.Label(frame, text=title, bg=CARD_BG, fg=ACCENT, font=("Segoe UI", 11, "bold")).pack(anchor="w", pady=(0, 8))
        return frame

    def _build_controls(self, parent):
        card1 = self._card(parent, "Target Configuration")
        tk.Label(card1, text="Host / IP Address", bg=CARD_BG, fg=TEXT_MUTED).pack(anchor="w")
        self.ent_target = tk.Entry(card1, bg="#0f172a", fg=TEXT_PRIMARY, insertbackground=ACCENT, relief="flat", font=("Consolas", 10), bd=8)
        self.ent_target.pack(fill="x", pady=(3, 8))
        self.ent_target.insert(0, "scanme.nmap.org")

        tk.Label(card1, text="Ports (examples: 1-1024 or 22,80,443)", bg=CARD_BG, fg=TEXT_MUTED).pack(anchor="w")
        self.ent_ports = tk.Entry(card1, bg="#0f172a", fg=TEXT_PRIMARY, insertbackground=ACCENT, relief="flat", font=("Consolas", 10), bd=8)
        self.ent_ports.pack(fill="x", pady=(3, 4))
        self.ent_ports.insert(0, "1-1024")

        preset_frame = tk.Frame(card1, bg=CARD_BG)
        preset_frame.pack(fill="x", pady=(6, 0))
        for label, value in [
            ("Top Ports", "21,22,23,25,53,80,110,139,143,443,445,3306,3389,5900,8080,8443,8888,9200,27017,6379"),
            ("Web", "80,443,8080,8443,3000,5000,8000,8888"),
            ("Quick", "20-100"),
        ]:
            tk.Button(preset_frame, text=label, command=lambda v=value: self._set_ports(v), bg=PANEL_BG, fg=ACCENT, relief="flat", cursor="hand2").pack(side="left", padx=2)

        card2 = self._card(parent, "Scan Options")
        tk.Label(card2, text="Timeout (seconds)", bg=CARD_BG, fg=TEXT_MUTED).pack(anchor="w")
        self.ent_timeout = tk.Entry(card2, bg="#0f172a", fg=TEXT_PRIMARY, insertbackground=ACCENT, relief="flat", font=("Consolas", 10), bd=8, width=12)
        self.ent_timeout.pack(anchor="w", pady=(3, 8))
        self.ent_timeout.insert(0, "0.5")

        tk.Label(card2, text="Max Threads", bg=CARD_BG, fg=TEXT_MUTED).pack(anchor="w")
        self.ent_threads = tk.Entry(card2, bg="#0f172a", fg=TEXT_PRIMARY, insertbackground=ACCENT, relief="flat", font=("Consolas", 10), bd=8, width=12)
        self.ent_threads.pack(anchor="w", pady=(3, 8))
        self.ent_threads.insert(0, "300")

        self.var_banner = tk.BooleanVar(value=False)
        tk.Checkbutton(card2, text="Enable banner grabbing", variable=self.var_banner, bg=CARD_BG, fg=TEXT_PRIMARY, selectcolor=ACCENT_2, activebackground=CARD_BG).pack(anchor="w")

        btn_frame = tk.Frame(parent, bg=DARK_BG)
        btn_frame.pack(fill="x")
        self.btn_start = tk.Button(btn_frame, text="▶ Start Scan", command=self.start_scan, bg=ACCENT, fg="#000", font=("Segoe UI", 10, "bold"), relief="flat", cursor="hand2", pady=8)
        self.btn_start.pack(fill="x", pady=(0, 4))
        self.btn_stop = tk.Button(btn_frame, text="⏹ Stop", command=self.stop_scan, state="disabled", bg=DANGER, fg="#fff", font=("Segoe UI", 10, "bold"), relief="flat", cursor="hand2", pady=8)
        self.btn_stop.pack(fill="x", pady=(0, 8))

        export_frame = tk.Frame(parent, bg=DARK_BG)
        export_frame.pack(fill="x")
        self.btn_txt = tk.Button(export_frame, text="Export TXT", command=self.export_txt, state="disabled", bg=CARD_BG, fg=TEXT_PRIMARY, relief="flat", cursor="hand2")
        self.btn_txt.pack(side="left", fill="x", expand=True, padx=(0, 2))
        self.btn_csv = tk.Button(export_frame, text="Export CSV", command=self.export_csv, state="disabled", bg=CARD_BG, fg=TEXT_PRIMARY, relief="flat", cursor="hand2")
        self.btn_csv.pack(side="left", fill="x", expand=True, padx=2)
        self.btn_json = tk.Button(export_frame, text="Export JSON", command=self.export_json, state="disabled", bg=CARD_BG, fg=TEXT_PRIMARY, relief="flat", cursor="hand2")
        self.btn_json.pack(side="left", fill="x", expand=True, padx=(2, 0))

        tk.Button(parent, text="Clear Results", command=self.clear_results, bg=PANEL_BG, fg=TEXT_MUTED, relief="flat", cursor="hand2").pack(fill="x", pady=(8, 0))

        stats = self._card(parent, "Scan Statistics")
        self.stat_open = self._stat_line(stats, "Open Ports")
        self.stat_critical = self._stat_line(stats, "Critical")
        self.stat_high = self._stat_line(stats, "High")
        self.stat_medium = self._stat_line(stats, "Medium")
        self.stat_low = self._stat_line(stats, "Low")
        self.stat_scanned = self._stat_line(stats, "Scanned")
        self.stat_elapsed = self._stat_line(stats, "Elapsed")

    def _stat_line(self, parent, label):
        row = tk.Frame(parent, bg=CARD_BG)
        row.pack(fill="x", pady=1)
        tk.Label(row, text=label, bg=CARD_BG, fg=TEXT_MUTED).pack(side="left")
        var = tk.StringVar(value="—")
        tk.Label(row, textvariable=var, bg=CARD_BG, fg=TEXT_PRIMARY, font=("Segoe UI", 10, "bold")).pack(side="right")
        return var

    def _build_results(self, parent):
        notebook = ttk.Notebook(parent)
        notebook.pack(fill="both", expand=True)

        tab1 = tk.Frame(notebook, bg=CARD_BG)
        tab2 = tk.Frame(notebook, bg=CARD_BG)
        notebook.add(tab1, text="Results Table")
        notebook.add(tab2, text="Live Log")

        cols = ("port", "service", "risk", "note", "banner")
        self.tree = ttk.Treeview(tab1, columns=cols, show="headings")
        for col, width in {"port": 70, "service": 120, "risk": 90, "note": 350, "banner": 280}.items():
            self.tree.heading(col, text=col.title())
            self.tree.column(col, width=width, anchor="w")
        self.tree.pack(fill="both", expand=True, side="left")
        ttk.Scrollbar(tab1, orient="vertical", command=self.tree.yview).pack(side="right", fill="y")
        self.tree.configure(yscrollcommand=lambda *args: None)
        for risk, color in RISK_COLORS.items():
            self.tree.tag_configure(risk, foreground=color)

        self.log = tk.Text(tab2, bg="#0f172a", fg=TEXT_PRIMARY, insertbackground=ACCENT, wrap="none", relief="flat", bd=8, font=("Consolas", 10))
        self.log.pack(fill="both", expand=True, side="left")
        ttk.Scrollbar(tab2, orient="vertical", command=self.log.yview).pack(side="right", fill="y")
        self.log.configure(state="disabled")

    def _build_statusbar(self):
        bar = tk.Frame(self, bg=PANEL_BG, height=38)
        bar.pack(fill="x", side="bottom")
        bar.pack_propagate(False)
        self.var_status = tk.StringVar(value="Ready")
        self.var_elapsed = tk.StringVar(value="")
        tk.Label(bar, textvariable=self.var_status, bg=PANEL_BG, fg=TEXT_PRIMARY).pack(side="left", padx=12, pady=8)
        self.progress = ttk.Progressbar(bar, orient="horizontal", mode="determinate", length=320)
        self.progress.pack(side="left", padx=12, pady=8)
        tk.Label(bar, textvariable=self.var_elapsed, bg=PANEL_BG, fg=ACCENT_2, font=("Consolas", 10)).pack(side="right", padx=12, pady=8)

    def _set_ports(self, value):
        self.ent_ports.delete(0, tk.END)
        self.ent_ports.insert(0, value)

    def _append_log(self, text, color=None):
        self.log.configure(state="normal")
        tag_name = color or "default"
        if color and not self.log.tag_names().__contains__(tag_name):
            self.log.tag_configure(tag_name, foreground=color)
        self.log.insert(tk.END, text + "\n", tag_name)
        self.log.see(tk.END)
        self.log.configure(state="disabled")

    def _update_stats(self):
        if not self.scanner:
            return
        risk_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for _, _, risk, _, _ in self.scanner.open_ports:
            risk_counts[risk] = risk_counts.get(risk, 0) + 1
        self.stat_open.set(str(len(self.scanner.open_ports)))
        self.stat_critical.set(str(risk_counts["CRITICAL"]))
        self.stat_high.set(str(risk_counts["HIGH"]))
        self.stat_medium.set(str(risk_counts["MEDIUM"]))
        self.stat_low.set(str(risk_counts["LOW"]))
        self.stat_scanned.set(f"{self.scanner.scanned_count}/{self.scanner.total_ports}")
        if self.start_time:
            elapsed = time.time() - self.start_time
            self.stat_elapsed.set(f"{elapsed:.2f}s")
            self.var_elapsed.set(f"Elapsed: {elapsed:.2f}s")

    def start_scan(self):
        if self.scanner_thread and self.scanner_thread.is_alive():
            messagebox.showinfo("Scanner Busy", "A scan is already running.")
            return
        target = self.ent_target.get().strip()
        if not target:
            messagebox.showerror("Input Error", "Enter a target host or IP address.")
            return
        try:
            ports = parse_ports(self.ent_ports.get().strip())
            timeout = float(self.ent_timeout.get().strip())
            threads = int(self.ent_threads.get().strip())
            if timeout <= 0:
                raise ValueError("Timeout must be greater than 0.")
            if threads <= 0:
                raise ValueError("Threads must be greater than 0.")
        except ValueError as exc:
            messagebox.showerror("Input Error", str(exc))
            return

        self.scanner = PortScanner(target, ports, timeout, threads, self.var_banner.get())
        try:
            resolved = self.scanner.resolve_target()
        except Exception as exc:
            messagebox.showerror("Resolution Error", f"Could not resolve target '{target}'.\n{exc}")
            self.scanner = None
            return

        self.results.clear()
        self.tree.delete(*self.tree.get_children())
        self.log.configure(state="normal")
        self.log.delete("1.0", tk.END)
        self.log.configure(state="disabled")
        self.progress.configure(maximum=max(len(ports), 1), value=0)
        self._toggle_export(False)

        self.btn_start.configure(state="disabled")
        self.btn_stop.configure(state="normal")
        self.var_status.set(f"Scanning {target}...")
        self.start_time = time.time()
        self._append_log("=" * 78, TEXT_MUTED)
        self._append_log(f"{APP_TITLE}", ACCENT)
        self._append_log(f"Target  : {target} ({resolved})", ACCENT)
        self._append_log(f"Ports   : {self.ent_ports.get().strip()}  |  Total: {len(ports)}", ACCENT)
        self._append_log(f"Timeout : {timeout}s  |  Threads: {threads}  |  Banner Grabbing: {'On' if self.var_banner.get() else 'Off'}", ACCENT)
        self._append_log("Only scan systems you own or have permission to test.", TEXT_MUTED)
        self._append_log("-" * 78, TEXT_MUTED)

        self.scanner_thread = threading.Thread(target=self.scanner.run, daemon=True)
        self.scanner_thread.start()
        self.after(40, self._poll_results)
        self._tick_elapsed()

    def _tick_elapsed(self):
        if self.start_time and self.scanner_thread and self.scanner_thread.is_alive():
            self._update_stats()
            self.after(250, self._tick_elapsed)

    def stop_scan(self):
        if self.scanner:
            self.scanner.stop()
            self.var_status.set("Stopping scan...")
            self._append_log("User requested stop.", DANGER)

    def _poll_results(self):
        if not self.scanner:
            return
        try:
            while True:
                msg_type, a, b, c, d, e = self.scanner.result_queue.get_nowait()
                if msg_type == "open":
                    port, service, risk, note, banner = a, b, c, d, e
                    self.tree.insert("", "end", values=(port, service, risk, note, banner or "—"), tags=(risk,))
                    self.results.append({"port": port, "service": service, "risk": risk, "note": note, "banner": banner})
                    icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢", "UNKNOWN": "⚪"}.get(risk, "⚪")
                    self._append_log(f"{icon} Open Port {port:<5} | {service:<16} | {risk:<8} | {note}", RISK_COLORS.get(risk, TEXT_PRIMARY))
                    if banner:
                        self._append_log(f"    Banner: {banner}", TEXT_MUTED)
                elif msg_type == "progress":
                    scanned, total = a, b
                    self.progress.configure(value=scanned, maximum=max(total, 1))
                    percent = int((scanned / max(total, 1)) * 100)
                    self.var_status.set(f"Scanning {self.scanner.target}... {scanned}/{total} ({percent}%)")
                elif msg_type == "done":
                    self._finish_scan()
                    return
        except queue.Empty:
            pass
        if self.scanner_thread and self.scanner_thread.is_alive():
            self.after(40, self._poll_results)
        else:
            self._finish_scan()

    def _finish_scan(self):
        if not self.scanner:
            return
        elapsed = time.time() - self.start_time if self.start_time else 0
        total_open = len(self.scanner.open_ports)
        self._append_log("-" * 78, TEXT_MUTED)
        self._append_log(f"Scan completed in {elapsed:.2f} seconds.", SUCCESS)
        self._append_log(f"Total open ports found: {total_open}", SUCCESS)
        self.var_status.set(f"Completed — {total_open} open ports found")
        self.var_elapsed.set(f"Elapsed: {elapsed:.2f}s")
        self.btn_start.configure(state="normal")
        self.btn_stop.configure(state="disabled")
        self._toggle_export(bool(self.results))
        self.start_time = None
        self._update_stats()

    def clear_results(self):
        self.results.clear()
        self.tree.delete(*self.tree.get_children())
        self.log.configure(state="normal")
        self.log.delete("1.0", tk.END)
        self.log.configure(state="disabled")
        self.progress.configure(value=0, maximum=1)
        self.var_status.set("Ready")
        self.var_elapsed.set("")
        for var in [self.stat_open, self.stat_critical, self.stat_high, self.stat_medium, self.stat_low, self.stat_scanned, self.stat_elapsed]:
            var.set("—")
        self._toggle_export(False)

    def _toggle_export(self, enabled):
        state = "normal" if enabled else "disabled"
        self.btn_txt.configure(state=state)
        self.btn_csv.configure(state=state)
        self.btn_json.configure(state=state)

    def _save_dialog(self, ext):
        name = re.sub(r"[^A-Za-z0-9_.-]", "_", self.ent_target.get().strip())[:30]
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        return filedialog.asksaveasfilename(defaultextension=f".{ext}", initialfile=f"netscan_{name}_{timestamp}.{ext}")

    def export_txt(self):
        path = self._save_dialog("txt")
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            f.write("NetScan Pro Report\n")
            f.write("=" * 70 + "\n")
            f.write(f"Target: {self.ent_target.get().strip()}\n")
            f.write(f"Ports : {self.ent_ports.get().strip()}\n")
            f.write(f"Date  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
            for item in sorted(self.results, key=lambda x: x['port']):
                f.write(f"Port {item['port']} | {item['service']} | {item['risk']} | {item['note']}\n")
                if item.get("banner"):
                    f.write(f"  Banner: {item['banner']}\n")
            f.write("\nUse only on authorized systems.\n")
        messagebox.showinfo("Saved", f"TXT report saved to:\n{path}")

    def export_csv(self):
        path = self._save_dialog("csv")
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["port", "service", "risk", "note", "banner"])
            writer.writeheader()
            writer.writerows(sorted(self.results, key=lambda x: x["port"]))
        messagebox.showinfo("Saved", f"CSV report saved to:\n{path}")

    def export_json(self):
        path = self._save_dialog("json")
        if not path:
            return
        payload = {
            "project": APP_TITLE,
            "target": self.ent_target.get().strip(),
            "port_spec": self.ent_ports.get().strip(),
            "generated_at": datetime.now().isoformat(),
            "open_ports": sorted(self.results, key=lambda x: x["port"]),
            "summary": {
                "total_open": len(self.results),
                "critical": sum(1 for r in self.results if r["risk"] == "CRITICAL"),
                "high": sum(1 for r in self.results if r["risk"] == "HIGH"),
                "medium": sum(1 for r in self.results if r["risk"] == "MEDIUM"),
                "low": sum(1 for r in self.results if r["risk"] == "LOW"),
            },
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        messagebox.showinfo("Saved", f"JSON report saved to:\n{path}")


def main():
    if sys.platform.startswith("win"):
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            kernel32.SetConsoleMode(kernel32.GetStdHandle(-10), 7)
        except Exception:
            pass
    app = ScannerGUI()
    app.mainloop()


if __name__ == "__main__":
    main()
