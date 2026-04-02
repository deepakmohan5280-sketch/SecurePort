import datetime
import os

def generate_txt_report(target, scan_results, risk_info, intel_info, filepath):
    with open(filepath, 'w') as f:
        f.write("="*50 + "\n")
        f.write(" ADVANCED CYBERSECURITY TOOLKIT REPORT\n")
        f.write("="*50 + "\n\n")
        
        f.write(f"Date: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Target: {target}\n\n")
        
        f.write("[THREAT INTELLIGENCE & OS IDENTIFICATION]\n")
        if isinstance(intel_info, dict):
            for k, v in intel_info.items():
                f.write(f"{k}: {v}\n")
        elif isinstance(intel_info, str):
             f.write(f"{intel_info}\n")
        f.write("\n")
        
        f.write("[OPEN PORTS & SERVICES]\n")
        if not scan_results.get("ports"):
            f.write("No open ports found.\n")
        else:
            for p in scan_results["ports"]:
                f.write(f"Port {p.get('port')}/TCP\t {p.get('service')} \t Banner: {p.get('banner')}\n")
        f.write("\n")
        
        f.write("[VULNERABILITY ANALYSIS]\n")
        if not scan_results.get("vulns"):
            f.write("No known port-based vulnerabilities detected.\n")
        else:
            for v in scan_results.get("vulns", []):
                f.write(f"- Port {v['port']}: {v['name']} ({v['cve']}) | Severity: {v['severity']}\n")
                f.write(f"  Recommendation: {v['recommendation']}\n")
        f.write("\n")
        
        f.write("[RISK SCORE]\n")
        risk = risk_info
        if risk:
            f.write(f"Score: {risk.get('score')}/100\n")
            f.write(f"Level: {risk.get('level')}\n")
            f.write("Scenarios:\n")
            for sc in risk.get('scenarios', []):
                f.write(f" - {sc}\n")
                
    return filepath

def generate_html_report(target, scan_results, risk_info, intel_info, filepath):
    html = f"""
    <html>
    <head>
        <title>Cybersecurity Report - {target}</title>
        <style>
            body {{ font-family: Arial, sans-serif; background-color: #f4f4f9; color: #333; margin: 20px; }}
            h1, h2 {{ color: #2c3e50; }}
            table {{ border-collapse: collapse; width: 100%; margin-bottom: 20px; }}
            th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
            th {{ background-color: #2980b9; color: white; }}
            .risk-CRITICAL {{ color: red; font-weight: bold; }}
            .risk-HIGH {{ color: darkorange; font-weight: bold; }}
            .risk-MEDIUM {{ color: goldenrod; font-weight: bold; }}
            .risk-LOW {{ color: green; font-weight: bold; }}
        </style>
    </head>
    <body>
        <h1>Cybersecurity Toolkit Report</h1>
        <p><strong>Target:</strong> {target}</p>
        <p><strong>Date:</strong> {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        
        <h2>Intelligence</h2>
        <ul>
    """
    if isinstance(intel_info, dict):
        for k, v in intel_info.items():
            html += f"<li><strong>{k}:</strong> {v}</li>"
    else:
        html += f"<li>{intel_info}</li>"
        
    html += "</ul><h2>Open Ports</h2><table><tr><th>Port</th><th>Service</th><th>Banner</th></tr>"
    for p in scan_results.get("ports", []):
        html += f"<tr><td>{p.get('port')}</td><td>{p.get('service')}</td><td>{p.get('banner')}</td></tr>"
    
    html += "</table><h2>Vulnerabilities</h2><ul>"
    for v in scan_results.get("vulns", []):
         html += f"<li><strong>Port {v['port']} {v['name']} ({v['cve']})</strong> - Severity: {v['severity']}<br>Recommendation: {v['recommendation']}</li>"
         
    risk = risk_info
    html += f"</ul><h2>Risk Assessment</h2>"
    if risk:
        html += f"<p>Score: <strong>{risk.get('score')}/100</strong></p>"
        html += f"<p>Level: <span class='risk-{risk.get('level')}'>{risk.get('level')}</span></p>"
        html += "<ul>"
        for sc in risk.get('scenarios', []):
             html += f"<li>{sc}</li>"
        html += "</ul>"
        
    html += "</body></html>"
    
    with open(filepath, 'w') as f:
        f.write(html)
        
    return filepath
