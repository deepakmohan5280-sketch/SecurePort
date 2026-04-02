import socket
import threading
import queue
import time
import subprocess
import platform
import json
import urllib.request
import string
import random
import math
import datetime
import os
import re
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

PORT_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 8080: "HTTP-Proxy",
    27017: "MongoDB", 6379: "Redis"
}

VULNDB = {
    21: {"name": "FTP Anon Login / Bounce", "cve": "CVE-1999-0082", "severity": "Medium", "recommendation": "Disable anonymous login, use SFTP"},
    22: {"name": "SSH Brute Force", "cve": "Multiple", "severity": "Low", "recommendation": "Use key-based auth, disable root login"},
    23: {"name": "Telnet Cleartext", "cve": "Multiple", "severity": "High", "recommendation": "Disable Telnet, use SSH"},
    25: {"name": "SMTP Open Relay", "cve": "CVE-1999-0512", "severity": "High", "recommendation": "Require authentication on SMTP"},
    53: {"name": "DNS Cache Poisoning", "cve": "CVE-2008-1447", "severity": "Medium", "recommendation": "Implement DNSSEC, patch DNS server"},
    80: {"name": "HTTP Cleartext", "cve": "Multiple", "severity": "Medium", "recommendation": "Force HTTPS redirection"},
    445: {"name": "SMB EternalBlue", "cve": "CVE-2017-0144", "severity": "Critical", "recommendation": "Apply MS17-010 patch, disable SMBv1"},
    3389: {"name": "RDP Brute Force/BlueKeep", "cve": "CVE-2019-0708", "severity": "Critical", "recommendation": "Enable NLA, use VPN for RDP access"},
    3306: {"name": "MySQL Remote Access", "cve": "Multiple", "severity": "Medium", "recommendation": "Bind to localhost, require strong auth"}
}


def analyze_vulnerabilities(open_ports):
    vulns = []
    for p in open_ports:
        port = p.get("port") if isinstance(p, dict) else p
        if port in VULNDB:
            vuln_info = VULNDB[port].copy()
            vuln_info["port"] = port
            vulns.append(vuln_info)
    return vulns

def calculate_risk(open_ports, vulnerabilities):
    score = 0
    score += len(open_ports) * 2

    severity_weights = {"Low": 5, "Medium": 15, "High": 30, "Critical": 50}
    for v in vulnerabilities:
        score += severity_weights.get(v.get("severity", "Low"), 5)
        
    score = min(score, 100)
    
    if score >= 75:
        level, color = "CRITICAL", "#ff4d4d"
    elif score >= 50:
        level, color = "HIGH", "#ffa64d"
    elif score >= 25:
        level, color = "MEDIUM", "#ffd24d"
    else:
        level, color = "LOW", "#4dff4d"
        
    scenarios = []
    if any(v["port"] in [445, 3389] for v in vulnerabilities):
        scenarios.append("High risk of ransomware propagation or unauthorized remote access.")
    if any(v["port"] in [21, 23, 80] for v in vulnerabilities):
        scenarios.append("Plaintext protocols detected. Credentials could be sniffed on the network.")
        
    return {"score": score, "level": level, "color": color, "scenarios": scenarios}



def ip_lookup(ip):
    try:
        url = f"http://ip-api.com/json/{ip}?fields=country,city,isp,org,as,query,status,message"
        req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=5) as response:
            data = json.loads(response.read().decode('utf-8'))
            if data.get('status') == 'success':
                return {"IP": data.get("query"), "Country": data.get("country"), "City": data.get("city"), "ISP": data.get("isp"), "Organization": data.get("org"), "AS": data.get("as")}
            else:
                return {"Error": data.get("message", "Lookup failed")}
    except Exception as e:
        return {"Error": str(e)}

def os_fingerprint(ip):
    system = platform.system().lower()
    try:
        if system == "windows":
            res = subprocess.Popen(["ping", "-n", "1", ip], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        else:
            res = subprocess.Popen(["ping", "-c", "1", "-W", "1", ip], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, _ = res.communicate(timeout=2)
        out = out.decode('utf-8', errors='ignore')
        ttl_match = re.search(r"ttl=(\d+)", out, re.IGNORECASE)
        if ttl_match:
            ttl = int(ttl_match.group(1))
            if ttl <= 64: return f"Linux/Unix/macOS (TTL: {ttl})"
            elif ttl <= 128: return f"Windows (TTL: {ttl})"
            else: return f"Network Device/Router (TTL: {ttl})"
    except: pass
    return "Unknown OS"



def calculate_entropy(password):
    if not password: return 0
    char_classes = 0
    if any(c.islower() for c in password): char_classes += 26
    if any(c.isupper() for c in password): char_classes += 26
    if any(c.isdigit() for c in password): char_classes += 10
    if any(c in string.punctuation for c in password): char_classes += len(string.punctuation)
    if char_classes == 0: return 0
    return len(password) * math.log2(char_classes)

def password_strength(password):
    entropy = calculate_entropy(password)
    length = len(password)
    if entropy < 40 or length < 8: return {"strength": "Weak", "color": "#ff4d4d", "entropy": entropy}
    elif entropy < 60 or length < 12: return {"strength": "Medium", "color": "#ffa64d", "entropy": entropy}
    elif entropy < 80: return {"strength": "Strong", "color": "#4dff4d", "entropy": entropy}
    else: return {"strength": "Very Strong", "color": "#4da6ff", "entropy": entropy}

def generate_strong_password(length=16):
    chars = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    return "".join(random.choice(chars) for _ in range(length))




def resolve_hostname(ip):
    try: return socket.gethostbyaddr(ip)[0]
    except: return "Unknown"

def discover_network():
    results = []
    system = platform.system().lower()
    try:
        out = subprocess.check_output(["arp", "-a"]).decode('utf-8', errors='ignore')
        for line in out.splitlines():
            if system == "windows" and ("dynamic" in line.lower() or "static" in line.lower()):
                parts = line.split()
                if len(parts) >= 2: results.append({"ip": parts[0], "mac": parts[1], "hostname": resolve_hostname(parts[0])})
            elif system != "windows":
                ip_match = re.search(r"\((.*?)\)", line)
                mac_match = re.search(r"at (([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2}))", line)
                if ip_match and mac_match: results.append({"ip": ip_match.group(1), "mac": mac_match.group(1), "hostname": resolve_hostname(ip_match.group(1))})
    except Exception as e: results.append({"error": str(e)})
    return results



def generate_txt_report(target, scan_results, risk_info, intel_info, filepath):
    with open(filepath, 'w') as f:
        f.write("="*50 + "\n ADVANCED CYBERSECURITY TOOLKIT REPORT\n" + "="*50 + "\n\n")
        f.write(f"Date: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\nTarget: {target}\n\n")
        f.write("[THREAT INTELLIGENCE & OS]\n")
        if isinstance(intel_info, dict):
            for k, v in intel_info.items(): f.write(f"{k}: {v}\n")
        else: f.write(f"{intel_info}\n")
        f.write("\n[OPEN PORTS & SERVICES]\n")
        for p in scan_results.get("ports", []): f.write(f"Port {p.get('port')}/TCP\t {p.get('service')} \t Banner: {p.get('banner')}\n")
        f.write("\n[VULNERABILITY ANALYSIS]\n")
        for v in scan_results.get("vulns", []): f.write(f"- Port {v['port']}: {v['name']} ({v['cve']}) | Severity: {v['severity']}\n  Recommendation: {v['recommendation']}\n")
        if risk_info:
            f.write("\n[RISK SCORE]\n")
            f.write(f"Score: {risk_info.get('score')}/100\nLevel: {risk_info.get('level')}\nScenarios:\n")
            for sc in risk_info.get('scenarios', []): f.write(f" - {sc}\n")

def generate_html_report(target, scan_results, risk_info, intel_info, filepath):
    html = f"<html><head><title>Report - {target}</title><style>body{{font-family:Arial;background:#f4f4f9;color:#333;margin:20px}} th,td{{border:1px solid #ddd;padding:8px}} th{{background:#2980b9;color:white}}</style></head><body><h1>Security Report: {target}</h1>"
    html += "<h2>Intelligence</h2><ul>"
    if isinstance(intel_info, dict):
        for k, v in intel_info.items(): html += f"<li><strong>{k}:</strong> {v}</li>"
    html += "</ul><h2>Open Ports</h2><table style='width:100%'><tr><th>Port</th><th>Service</th><th>Banner</th></tr>"
    for p in scan_results.get("ports", []): html += f"<tr><td>{p.get('port')}</td><td>{p.get('service')}</td><td>{p.get('banner')}</td></tr>"
    html += "</table><h2>Vulnerabilities</h2><ul>"
    for v in scan_results.get("vulns", []): html += f"<li><strong>Port {v['port']} {v['name']} ({v['cve']})</strong> - Sev: {v['severity']}<br>Rec: {v['recommendation']}</li>"
    html += "</ul><h2>Risk Assessment</h2>"
    if risk_info: html += f"<p>Score: <strong>{risk_info.get('score')}/100</strong> | Level: <strong>{risk_info.get('level')}</strong></p>"
    html += "</body></html>"
    with open(filepath, 'w') as f: f.write(html)



class AdvancedScanner:
    def __init__(self, target, start, end, threads=100):
        self.target = target
        self.start_port = start
        self.end_port = end
        self.threads = threads
        self.queue = queue.Queue()
        self.results_queue = queue.Queue()
        self.open_ports = []
        self.scan_event = threading.Event()
        self.total_scanned = 0
        self.total_ports = end - start + 1
        
    def banner_grab(self, ip, port):
        try:
            s = socket.socket()
            s.settimeout(0.5)
            s.connect((ip, port))
            if port in [80, 443, 8080]: s.send(b"HEAD / HTTP/1.0\r\n\r\n")
            else: s.send(b"\r\n")
            banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
            s.close()
            return banner[:50] if banner else "No banner"
        except: return "No banner"
            
    def _scan_worker(self):
        while not self.queue.empty() and not self.scan_event.is_set():
            port = self.queue.get()
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.5)
                res = s.connect_ex((self.target, port))
                if res == 0:
                    service = PORT_SERVICES.get(port, "Unknown")
                    banner = self.banner_grab(self.target, port)
                    self.open_ports.append({"port": port, "service": service, "banner": banner})
                    self.results_queue.put(f"[OPEN] Port {port} ({service}) | Banner: {banner}")
                s.close()
            except: pass
            finally:
                self.total_scanned += 1
                self.queue.task_done()

    def run(self, progress_callback=None, completion_callback=None):
        try: self.target_ip = socket.gethostbyname(self.target)
        except:
            self.results_queue.put("[ERROR] Invalid Host")
            if completion_callback: completion_callback()
            return

        self.scan_event.clear()
        for p in range(self.start_port, self.end_port + 1): self.queue.put(p)
            
        thread_list = []
        for _ in range(self.threads):
            t = threading.Thread(target=self._scan_worker, daemon=True)
            t.start()
            thread_list.append(t)
            
        def monitor():
            while any(t.is_alive() for t in thread_list) and not self.scan_event.is_set():
                if progress_callback: progress_callback(self.total_scanned, self.total_ports)
                time.sleep(0.1)
            
            if self.scan_event.is_set(): self.results_queue.put("[INFO] Scan cancelled.")
            else: self.results_queue.put("[INFO] Scan complete.")
                
            if progress_callback: progress_callback(self.total_ports, self.total_ports)
            if completion_callback: completion_callback()
                
        threading.Thread(target=monitor, daemon=True).start()

    def cancel(self):
        self.scan_event.set()
        with self.queue.mutex:
            self.queue.queue.clear()


class CustomText(tk.Text):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.config(bg="#1e1e1e", fg="#d4d4d4", insertbackground="white", 
                    font=("Consolas", 10), selectbackground="#264f78", borderwidth=0)

def configure_styles():
    style = ttk.Style()
    try: style.theme_use('clam')
    except: pass
    bg_color, frame_bg, fg_color, accent_color, border_color = "#252526", "#1e1e1e", "#ffffff", "#007acc", "#3e3e42"
    
    style.configure("TFrame", background=bg_color)
    style.configure("Card.TFrame", background=frame_bg, relief="flat")
    
    style.configure("TLabel", background=bg_color, foreground=fg_color, font=("Segoe UI", 10))
    style.configure("Card.TLabel", background=frame_bg, foreground=fg_color, font=("Segoe UI", 10))
    style.configure("Title.TLabel", font=("Segoe UI", 16, "bold"), background=bg_color, foreground=accent_color)
    style.configure("Subtitle.TLabel", font=("Segoe UI", 12, "bold"), background=bg_color, foreground=fg_color)
    style.configure("Header.TLabel", font=("Segoe UI", 10, "bold"), background=frame_bg, foreground=accent_color)
    
    style.configure("TButton", background="#333333", foreground=fg_color, font=("Segoe UI", 10), borderwidth=1, bordercolor=border_color, focuscolor=bg_color)
    style.map("TButton", background=[('active', '#3f3f46'), ('pressed', '#007acc')])
    
    style.configure("Accent.TButton", background=accent_color, foreground=fg_color, font=("Segoe UI", 10, "bold"), borderwidth=0)
    style.map("Accent.TButton", background=[('active', '#0098ff'), ('pressed', '#005a9e')])
    
    style.configure("TEntry", fieldbackground="#2d2d30", foreground=fg_color, insertcolor="white", borderwidth=1, lightcolor=border_color, darkcolor=border_color)
    
    style.configure("TNotebook", background=bg_color, borderwidth=0)
    style.configure("TNotebook.Tab", background="#2d2d30", foreground=fg_color, padding=[15, 8], font=("Segoe UI", 10), borderwidth=0)
    style.map("TNotebook.Tab", background=[('selected', '#1e1e1e')], foreground=[('selected', accent_color)])
    
    style.configure("Treeview", background="#1e1e1e", foreground=fg_color, fieldbackground="#1e1e1e", font=("Segoe UI", 10), rowheight=25, borderwidth=0)
    style.configure("Treeview.Heading", background="#333333", foreground=fg_color, font=("Segoe UI", 10, "bold"))
    style.map("Treeview", background=[('selected', '#264f78')])
    
    style.configure("Horizontal.TProgressbar", troughcolor="#2d2d30", background=accent_color, bordercolor=bg_color, lightcolor=accent_color, darkcolor=accent_color)



class SecurityToolkitApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Advanced Cybersecurity Toolkit")
        self.geometry("1100x700")
        self.configure(bg="#252526")
        
        configure_styles()
        self.scanner_instance = None
        self.scan_results = {}
        self.intel_info = {}
        self.risk_info = {}
        
        self.build_ui()

    def build_ui(self):
        main_frame = ttk.Frame(self)
        main_frame.pack(fill="both", expand=True, padx=10, pady=10)
        
        ttk.Label(main_frame, text="🛡️ ADVANCED CYBERSECURITY TOOLKIT", style="Title.TLabel").pack(anchor="w", pady=(0, 10))
        
        self.tabs = ttk.Notebook(main_frame)
        self.tabs.pack(fill="both", expand=True)
        
        self.tab_scan = ttk.Frame(self.tabs)
        self.tab_network = ttk.Frame(self.tabs)
        self.tab_intel = ttk.Frame(self.tabs)
        self.tab_analysis = ttk.Frame(self.tabs)
        self.tab_password = ttk.Frame(self.tabs)
        self.tab_report = ttk.Frame(self.tabs)
        
        self.tabs.add(self.tab_scan, text="📡 Scanner")
        self.tabs.add(self.tab_network, text="🖥️ Network Discovery")
        self.tabs.add(self.tab_intel, text="🌍 Threat Intel")
        self.tabs.add(self.tab_analysis, text="⚠️ Vulnerability Analysis")
        self.tabs.add(self.tab_password, text="🔑 Password Tools")
        self.tabs.add(self.tab_report, text="📄 Reports")
        
        self.build_scan_tab()
        self.build_network_tab()
        self.build_intel_tab()
        self.build_analysis_tab()
        self.build_password_tab()
        self.build_report_tab()

    # -- Scanner Tab --
    def build_scan_tab(self):
        f = self.tab_scan
        ctrl = ttk.Frame(f)
        ctrl.pack(fill="x", pady=10, padx=10)
        
        ttk.Label(ctrl, text="Target IP/Domain:").pack(side="left", padx=5)
        self.ent_target = ttk.Entry(ctrl, width=20)
        self.ent_target.pack(side="left", padx=5)
        self.ent_target.insert(0, "127.0.0.1")
        
        ttk.Label(ctrl, text="Ports:").pack(side="left", padx=5)
        self.ent_start = ttk.Entry(ctrl, width=6)
        self.ent_start.pack(side="left")
        self.ent_start.insert(0, "1")
        ttk.Label(ctrl, text="-").pack(side="left")
        self.ent_end = ttk.Entry(ctrl, width=6)
        self.ent_end.pack(side="left")
        self.ent_end.insert(0, "1024")
        
        self.btn_scan = ttk.Button(ctrl, text="Start Scan", style="Accent.TButton", command=self.start_scan)
        self.btn_scan.pack(side="left", padx=15)
        
        self.btn_cancel = ttk.Button(ctrl, text="Cancel", command=self.cancel_scan, state="disabled")
        self.btn_cancel.pack(side="left", padx=5)
        
        self.prog_scan = ttk.Progressbar(f, orient="horizontal", mode="determinate")
        self.prog_scan.pack(fill="x", padx=10, pady=5)
        self.lbl_prog = ttk.Label(f, text="Idle")
        self.lbl_prog.pack(anchor="e", padx=10)
        
        self.txt_scan = CustomText(f)
        self.txt_scan.pack(fill="both", expand=True, padx=10, pady=(0, 10))

    def start_scan(self):
        target = self.ent_target.get()
        start = int(self.ent_start.get())
        end = int(self.ent_end.get())
        
        self.btn_scan.config(state="disabled")
        self.btn_cancel.config(state="normal")
        self.txt_scan.delete(1.0, tk.END)
        self.txt_scan.insert(tk.END, f"[*] Initializing scan on {target} for ports {start}-{end}...\n")
        
        self.scanner_instance = AdvancedScanner(target, start, end)
        self.scanner_instance.run(progress_callback=self.update_progress, completion_callback=self.scan_complete)
        self.after(100, self.poll_scan_queue)

    def cancel_scan(self):
        if self.scanner_instance: self.scanner_instance.cancel()

    def update_progress(self, current, total):
        pct = (current / total) * 100
        self.prog_scan["value"] = pct
        self.lbl_prog.config(text=f"Scanned {current}/{total} ({pct:.1f}%)")

    def poll_scan_queue(self):
        if not self.scanner_instance: return
        while not self.scanner_instance.results_queue.empty():
            msg = self.scanner_instance.results_queue.get()
            self.txt_scan.insert(tk.END, msg + "\n")
            self.txt_scan.see(tk.END)
        if hasattr(self, "btn_scan") and self.btn_scan.instate(['disabled']):
            self.after(100, self.poll_scan_queue)

    def scan_complete(self):
        self.btn_scan.config(state="normal")
        self.btn_cancel.config(state="disabled")
        
        open_ports = self.scanner_instance.open_ports
        vulns = analyze_vulnerabilities(open_ports)
        risk = calculate_risk(open_ports, vulns)
        
        self.scan_results = {"target": self.scanner_instance.target, "ports": open_ports, "vulns": vulns}
        self.risk_info = risk
        
        self.txt_scan.insert(tk.END, f"\n[*] Scan Finished. Found {len(open_ports)} open ports.\n")
        self.txt_scan.see(tk.END)
        self.refresh_analysis_tab()

    # -- Network Discovery Tab --
    def build_network_tab(self):
        f = self.tab_network
        ctrl = ttk.Frame(f)
        ctrl.pack(fill="x", pady=10, padx=10)
        ttk.Button(ctrl, text="Discover Devices on Network", style="Accent.TButton", command=self.run_network_discovery).pack(side="left")
        
        cols = ("IP Address", "MAC Address", "Hostname")
        self.tv_net = ttk.Treeview(f, columns=cols, show="headings")
        for c in cols: self.tv_net.heading(c, text=c)
        self.tv_net.pack(fill="both", expand=True, padx=10, pady=10)

    def run_network_discovery(self):
        for row in self.tv_net.get_children(): self.tv_net.delete(row)
        devices = discover_network()
        for d in devices:
            if "error" in d: self.tv_net.insert("", "end", values=("Error", d["error"], ""))
            else: self.tv_net.insert("", "end", values=(d.get("ip"), d.get("mac"), d.get("hostname")))

    # -- Threat Intel Tab --
    def build_intel_tab(self):
        f = self.tab_intel
        ctrl = ttk.Frame(f)
        ctrl.pack(fill="x", pady=10, padx=10)
        ttk.Label(ctrl, text="IP Address:").pack(side="left", padx=5)
        self.ent_intel = ttk.Entry(ctrl, width=20)
        self.ent_intel.pack(side="left", padx=5)
        ttk.Button(ctrl, text="Analyze IP", style="Accent.TButton", command=self.run_intel).pack(side="left", padx=10)
        
        self.txt_intel = CustomText(f)
        self.txt_intel.pack(fill="both", expand=True, padx=10, pady=10)

    def run_intel(self):
        ip = self.ent_intel.get()
        self.txt_intel.delete(1.0, tk.END)
        self.txt_intel.insert(tk.END, f"[*] Fetching intelligence for {ip}...\n")
        self.update()
        
        geo = ip_lookup(ip)
        os_f = os_fingerprint(ip)
        
        self.intel_info = geo.copy()
        self.intel_info["Estimated OS"] = os_f
        
        self.txt_intel.insert(tk.END, f"\n[+] OS Fingerprint (Ping TTL): {os_f}\n\n[+] Geolocation & ASN Data:\n")
        for k, v in geo.items():
            self.txt_intel.insert(tk.END, f"    {k}: {v}\n")

    # -- Analysis Tab --
    def build_analysis_tab(self):
        f = self.tab_analysis
        
        self.lbl_risk_score = ttk.Label(f, text="Risk Score: N/A", font=("Segoe UI", 24, "bold"))
        self.lbl_risk_score.pack(pady=20)
        
        cols = ("Port", "Vulnerability", "Severity", "Recommendation")
        self.tv_vulns = ttk.Treeview(f, columns=cols, show="headings")
        self.tv_vulns.column("Port", width=50)
        self.tv_vulns.column("Severity", width=80)
        for c in cols: self.tv_vulns.heading(c, text=c)
        self.tv_vulns.pack(fill="both", expand=True, padx=10, pady=10)

    def refresh_analysis_tab(self):
        if not self.risk_info: return
        self.lbl_risk_score.config(text=f"Risk Score: {self.risk_info['score']}/100 ({self.risk_info['level']})", foreground=self.risk_info['color'])
        for row in self.tv_vulns.get_children(): self.tv_vulns.delete(row)
        for v in self.scan_results.get("vulns", []):
            self.tv_vulns.insert("", "end", values=(v["port"], f"{v['name']} ({v['cve']})", v["severity"], v["recommendation"]))

    # -- Password Tools Tab --
    def build_password_tab(self):
        f = self.tab_password
        card = ttk.Frame(f, style="Card.TFrame")
        card.pack(fill="x", padx=20, pady=20)
        
        ttk.Label(card, text="Password Strength Analyzer", style="Subtitle.TLabel").pack(pady=10)
        self.ent_pass = ttk.Entry(card, width=40, show="*")
        self.ent_pass.pack(pady=5)
        ttk.Button(card, text="Check Strength", command=self.check_password).pack(pady=5)
        
        self.lbl_pass_res = ttk.Label(card, text="", font=("Segoe UI", 12))
        self.lbl_pass_res.pack(pady=10)
        
        card2 = ttk.Frame(f, style="Card.TFrame")
        card2.pack(fill="x", padx=20, pady=10)
        ttk.Label(card2, text="Strong Password Generator", style="Subtitle.TLabel").pack(pady=10)
        ttk.Button(card2, text="Generate", style="Accent.TButton", command=self.gen_password).pack(pady=5)
        self.ent_gen = ttk.Entry(card2, width=40)
        self.ent_gen.pack(pady=5)

    def check_password(self):
        p = self.ent_pass.get()
        res = password_strength(p)
        self.lbl_pass_res.config(text=f"Strength: {res['strength']} (Entropy: {res['entropy']:.1f} bits)", foreground=res['color'])

    def gen_password(self):
        self.ent_gen.delete(0, tk.END)
        self.ent_gen.insert(0, generate_strong_password(16))

    # -- Report Tab --
    def build_report_tab(self):
        f = self.tab_report
        ctrl = ttk.Frame(f)
        ctrl.pack(pady=20)
        ttk.Label(f, text="Export Comprehensive Security Report", style="Subtitle.TLabel").pack(pady=10)
        ttk.Button(f, text="Save as TXT", style="Accent.TButton", command=lambda: self.save_report("txt")).pack(pady=5)
        ttk.Button(f, text="Save as HTML", style="Accent.TButton", command=lambda: self.save_report("html")).pack(pady=5)

    def save_report(self, fmt):
        if not self.scan_results:
            messagebox.showwarning("Warning", "No scan data available. Please run a scan first.")
            return
        ext = f".{fmt}"
        path = filedialog.asksaveasfilename(defaultextension=ext, filetypes=[(f"{fmt.upper()} Files", f"*{ext}")])
        if not path: return
        
        target = self.scan_results.get("target", "Unknown")
        if fmt == "txt": generate_txt_report(target, self.scan_results, self.risk_info, self.intel_info, path)
        else: generate_html_report(target, self.scan_results, self.risk_info, self.intel_info, path)
        messagebox.showinfo("Success", f"Report saved to {path}!")

if __name__ == "__main__":
    app = SecurityToolkitApp()
    app.mainloop()