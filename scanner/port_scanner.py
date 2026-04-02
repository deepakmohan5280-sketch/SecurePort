import socket
import threading
import queue
import time
import subprocess
import platform

PORT_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 8080: "HTTP-Proxy",
    27017: "MongoDB", 6379: "Redis"
}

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
            if port in [80, 443, 8080]:
                s.send(b"HEAD / HTTP/1.0\r\n\r\n")
            else:
                s.send(b"\r\n")
            banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
            s.close()
            return banner[:50] if banner else "No banner"
        except:
            return "No banner"
            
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
            except:
                pass
            finally:
                self.total_scanned += 1
                self.queue.task_done()

    def run(self, progress_callback=None, completion_callback=None):
        try:
            self.target_ip = socket.gethostbyname(self.target)
        except socket.gaierror:
            self.results_queue.put("[ERROR] Invalid Host")
            if completion_callback: completion_callback()
            return

        self.scan_event.clear()
        for p in range(self.start_port, self.end_port + 1):
            self.queue.put(p)
            
        thread_list = []
        for _ in range(self.threads):
            t = threading.Thread(target=self._scan_worker)
            t.daemon = True
            t.start()
            thread_list.append(t)
            
        def monitor():
            while any(t.is_alive() for t in thread_list) and not self.scan_event.is_set():
                if progress_callback:
                    progress_callback(self.total_scanned, self.total_ports)
                time.sleep(0.1)
            
            if self.scan_event.is_set():
                self.results_queue.put("[INFO] Scan cancelled.")
            else:
                self.results_queue.put("[INFO] Scan complete.")
                
            if progress_callback:
                progress_callback(self.total_ports, self.total_ports)
                
            if completion_callback:
                completion_callback()
                
        threading.Thread(target=monitor, daemon=True).start()

    def cancel(self):
        self.scan_event.set()
        with self.queue.mutex:
            self.queue.queue.clear()
