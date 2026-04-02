def calculate_risk(open_ports, vulnerabilities):
    score = 0
    score += len(open_ports) * 2  # Baseline risk for open ports

    severity_weights = {"Low": 5, "Medium": 15, "High": 30, "Critical": 50}
    
    for v in vulnerabilities:
        score += severity_weights.get(v.get("severity", "Low"), 5)
        
    score = min(score, 100)
    
    if score >= 75:
        level = "CRITICAL"
        color = "red"
    elif score >= 50:
        level = "HIGH"
        color = "orange"
    elif score >= 25:
        level = "MEDIUM"
        color = "yellow"
    else:
        level = "LOW"
        color = "green"
        
    scenarios = []
    if any(v["port"] in [445, 3389] for v in vulnerabilities):
        scenarios.append("High risk of ransomware propagation or unauthorized remote access.")
    if any(v["port"] in [21, 23, 80] for v in vulnerabilities):
        scenarios.append("Plaintext protocols detected. Credentials could be sniffed on the network.")
        
    return {"score": score, "level": level, "color": color, "scenarios": scenarios}
