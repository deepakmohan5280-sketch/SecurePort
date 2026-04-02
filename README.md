# 🛡️ Advanced Cybersecurity Toolkit

The **Advanced Cybersecurity Toolkit** is a powerful, standalone, and comprehensive security analysis application written entirely in Python. It provides a professional dark-mode GUI to perform high-speed network port scanning, network discovery, threat intelligence gathering, vulnerability analysis, and password strength evaluation.

## ✨ Features

- **🚀 High-Speed Multithreaded Port Scanner**
  Perform fast TCP-connect scans across custom port ranges. Features active progress visualization, cancel support, banner grabbing, and standard service detection.
- **🖥️ Network Discovery**
  Discover active devices on your local network. Automatically resolves IP addresses, MAC addresses, and hostnames seamlessly using cross-platform ARP lookups.
- **🌍 Threat Intelligence & OS Fingerprinting**
  Query public IPs to gather geographic location, ISP, and Organization data via external intelligence APIs. Includes basic OS fingerprinting estimating the host's operating system based on Ping TTLs.
- **⚠️ Vulnerability Analysis Engine**
  Automatically maps open ports to known threats and CVEs. Calculates a dynamic, color-coded Risk Score (0-100) and outlines specific attack scenarios and actionable mitigation recommendations.
- **🔑 Password Tools**
  A robust password strength analyzer rooted in entropy calculations. Includes a built-in strong password generator to swiftly create secure strings.
- **📄 Comprehensive Reporting**
  Generate actionable and styled security reports detailing all discovered targets, threats, and recommendations. Export findings easily in **TXT** or **HTML** formats.
- **🎨 Professional UI**
  A fully customized, modern dark-mode interface built using Tkinter for a frictionless user experience across platforms without heavy external UI dependencies.

## 🛠️ Installation

This application relies on built-in Python libraries to maintain portability. No complex dependency installations are required!

1. Ensure you have **Python 3.x** installed.
2. Clone or download this project folder.
3. You're ready to go!

*(Note: Active internet connection required for the Threat Intelligence geographic lookups).*

## 💻 Usage

Run the script directly from your terminal or command prompt:

```bash
python portscanergui.py
```

### Navigating the Toolkit

1. **Scanner**: Enter a Target IP or Hostname, define your port range, and hit "Start Scan". Live results, including recognized services and grabbed banners, populate instantly.
2. **Network Discovery**: Instantly map out your local subnet to spot connected devices and unknown MAC addresses.
3. **Threat Intel**: Input an external IP to trace its origins, ISP, and country.
4. **Vulnerability Analysis**: Review a summarized threat model, risk score, and real-world vulnerabilities derived from your most recent scan.
5. **Password Tools**: Test the mathematical entropy of passwords or generate new robust ones securely.
6. **Reports**: Save your comprehensive scan data as an organized HTML or text document for archiving and auditing.

## ⚠️ Disclaimer

**For Educational and Authorized Testing Use Only!**

This toolkit is designed strictly for learning cybersecurity concepts, network administration, and authorized vulnerability scanning. **Do not** use this tool to scan networks, systems, or IP addresses that you do not own or have explicit, written permission to test. Unauthorized port scanning can be considered a cyber attack under various jurisdictions. The developers and contributors are not responsible for any misuse, damage, or illegal activities performed with this application.
