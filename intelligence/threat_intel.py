import subprocess
import json
import urllib.request

def ip_lookup(ip):
    try:
        url = f"http://ip-api.com/json/{ip}?fields=country,city,isp,org,as,query,status,message"
        req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=5) as response:
            data = json.loads(response.read().decode('utf-8'))
            if data.get('status') == 'success':
                return {
                    "IP": data.get("query"),
                    "Country": data.get("country"),
                    "City": data.get("city"),
                    "ISP": data.get("isp"),
                    "Organization": data.get("org"),
                    "AS": data.get("as")
                }
            else:
                return {"Error": data.get("message", "Lookup failed")}
    except Exception as e:
        return {"Error": str(e)}

def os_fingerprint(ip):
    import platform
    import re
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
            if ttl <= 64:
                return f"Linux/Unix/macOS (TTL: {ttl})"
            elif ttl <= 128:
                return f"Windows (TTL: {ttl})"
            else:
                return f"Network Device/Router (TTL: {ttl})"
    except:
        pass
    return "Unknown OS"
