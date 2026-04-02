import subprocess
import re
import platform

def discover_network(progress_callback=None):
    results = []
    system = platform.system().lower()
    
    try:
        if system == "windows":
            out = subprocess.check_output(["arp", "-a"]).decode('utf-8', errors='ignore')
            for line in out.splitlines():
                if "dynamic" in line.lower() or "static" in line.lower():
                    parts = line.split()
                    if len(parts) >= 2:
                        ip = parts[0]
                        mac = parts[1]
                        results.append({"ip": ip, "mac": mac, "hostname": resolve_hostname(ip)})
        else:
            out = subprocess.check_output(["arp", "-a"]).decode('utf-8', errors='ignore')
            for line in out.splitlines():
                ip_match = re.search(r"\((.*?)\)", line)
                mac_match = re.search(r"at (([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2}))", line)
                if ip_match and mac_match:
                    ip = ip_match.group(1)
                    mac = mac_match.group(1)
                    results.append({"ip": ip, "mac": mac, "hostname": resolve_hostname(ip)})
    except Exception as e:
        results.append({"error": str(e)})
        
    return results

def resolve_hostname(ip):
    import socket
    try:
        return socket.gethostbyaddr(ip)[0]
    except:
        return "Unknown"
