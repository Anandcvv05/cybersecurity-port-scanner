# NetScan Pro — AICTE Cybersecurity Internship Project

NetScan Pro is a **professional Python-based TCP port scanner** with a modern **Tkinter GUI**. It is designed as an internship-ready cybersecurity project for the **AICTE Cybersecurity Internship** and demonstrates practical concepts such as port scanning, service identification, banner grabbing, threading, reporting, and risk awareness.

## Project Objective

The goal of this project is to scan a target host for open TCP ports, identify common services, show a basic risk level for well-known ports, and export the results in professional report formats.

## Features

- Modern dark-themed GUI
- TCP port scanning using Python sockets
- Custom port list and port range support
- Multi-threaded scanning for speed
- Service name mapping for common ports
- Risk tagging: Critical, High, Medium, Low, Unknown
- Optional banner grabbing
- Live scan log with results table
- Export reports in TXT, CSV, and JSON
- Input validation and friendly error handling
- Internship-ready project structure and documentation

## Technologies Used

- Python 3
- socket
- threading
- queue
- tkinter
- csv
- json
- datetime

## Folder Structure

```bash
NetScan_Pro_Project/
│── netscan_pro.py
│── README.md
│── requirements.txt
```

## How It Works

1. The user enters a target host or IP address.
2. The user specifies a port range or list.
3. The scanner resolves the target IP address.
4. Multiple threads test TCP connections to the selected ports.
5. Open ports are displayed with service name, risk, note, and optional banner.
6. Results can be exported as TXT, CSV, or JSON reports.

## Installation

### 1. Install Python
Install Python 3.9 or later.

### 2. Clone or download the project
Extract the folder and open it in VS Code.

### 3. Install dependencies
This project uses only Python standard library modules.

```bash
pip install -r requirements.txt
```

## Run the Project

```bash
python netscan_pro.py
```

## Example Test Targets

Use **only authorized systems** for testing.

- `scanme.nmap.org`
- `127.0.0.1`
- Your own lab machine or VM

Example port inputs:

- `1-1024`
- `22,80,443`
- `20-100,443,8080`

## Example Output

- Open Port 22 → SSH → Low Risk
- Open Port 80 → HTTP → Medium Risk
- Open Port 443 → HTTPS → Low Risk

## Cybersecurity Concepts Demonstrated

- Port scanning fundamentals
- TCP connect scan
- Service enumeration basics
- Security risk awareness by port type
- Report generation and result handling
- Defensive learning and asset visibility

## Important Ethical Disclaimer

This tool must be used **only for educational purposes** and **only on systems that you own or are explicitly authorized to test**. Unauthorized scanning may violate laws, policies, or organizational rules.

## Internship Viva / Explanation Points

### Problem Statement
Organizations need a way to quickly identify exposed network services on systems so they can understand their security posture.

### Proposed Solution
This project provides a GUI-based TCP port scanner that checks selected ports, identifies common services, shows simple risk notes, and generates exportable reports.

### Advantages

- Easy to use for beginners
- Useful for security labs and demos
- Gives structured output for reports
- Demonstrates core cybersecurity and Python concepts

### Limitations

- TCP connect scan only
- No UDP scanning
- Basic service/risk mapping
- Banner grabbing depends on service response

## Future Enhancements

- UDP scanning support
- OS fingerprinting hints
- PDF report export
- Scan history database
- Vulnerability API integration
- CLI version with arguments
- HTML dashboard reports

## Author Section for Report

**Project Title:** NetScan Pro — Network Port Scanner  
**Domain:** Cybersecurity  
**Internship:** AICTE Cybersecurity Internship  
**Language Used:** Python  
**Interface:** Tkinter GUI

