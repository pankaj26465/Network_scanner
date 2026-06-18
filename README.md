# NetworkScanner — Port & Service Detection Tool

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=flat&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.0-000000?style=flat&logo=flask)
![License](https://img.shields.io/badge/MIT-License-green?style=flat)

I built this after studying for my CEH to actually understand what happens
during a port scan at the socket level — not just run Nmap and read output.

## What it does

Scans TCP ports on any IP or hostname, identifies running services, grabs
banners to detect software versions, and flags ports that are commonly
exploited (RDP, Telnet, SMB, VNC). Results show up in a browser UI and
can be exported as JSON.

Supports both quick scans (27 common ports) and custom ranges like `8080-8090`.

## Why I built it this way

Most port scanner projects just wrap subprocess calls to Nmap. I wanted to
understand the actual socket mechanics — how TCP connect scans work, why
threading matters (scanning 27 ports sequentially vs 100 concurrent workers
is a real difference), and how service banners leak version info that attackers
use for targeting.

Flask felt right for the UI because I didn't want to hide the logic behind a
heavy framework — every part of this is readable.

## Tech

Python · Flask · socket · ThreadPoolExecutor · Vanilla JS

## Run it

```bash
git clone https://github.com/YOUR_USERNAME/Networkscanner
cd Networkscanner
pip install -r requirements.txt
python app.py
```

Visit `http://localhost:5000`

## What I'd add next

- SYN scan support (needs raw sockets / root)
- OS fingerprinting via TTL analysis
- SQLite scan history
- Nmap integration for deeper service detection

## Legal

Only scan systems you own or have explicit permission to test.
Unauthorized port scanning may violate laws in your jurisdiction
(India IT Act 2000, CFAA, etc.).