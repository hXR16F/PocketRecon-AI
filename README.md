# 📡 PocketRecon-AI

<p align="center">
    <picture>
        <img src="https://raw.githubusercontent.com/hXR16F/PocketRecon-AI/refs/heads/main/assets/banner.png" alt="PocketRecon-AI">
    </picture>
</p>

<p align="center">
  <strong>Lightweight MCP server for local AI-powered cybersecurity reconnaissance</strong>
</p>

<p align="center">
  <a href="https://www.python.org/downloads/">
    <img src="https://img.shields.io/badge/python-3.10+-blue.svg" alt="Python 3.10+">
  </a>

  <a href="https://opensource.org/license/MIT">
      <img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="MIT License">
  </a>

  <a href="https://www.raspberrypi.org/">
    <img src="https://img.shields.io/badge/Raspberry%20Pi-Compatible-green.svg" alt="Raspberry Pi Compatible">
  </a>
</p>

---

## Overview

**PocketRecon-AI** is a **Model Context Protocol (MCP) server** that enables Large Language Models (LLMs) to perform cybersecurity reconnaissance tasks directly within conversational interfaces. Built for **low-power devices** like Raspberry Pi and local PCs. PocketRecon-AI connects AI agents with powerful security tools including **Nmap, Netcat, WhatWeb, Curl, and more**.

The system uses a **two-tier architecture**: an MCP server that communicates with your LLM (LM Studio, VS Code, Cursor, etc.), and a Flask-based backend API that executes the actual system commands.

PocketRecon-AI is **cross-platform**, and runs on both **Linux and Windows** environments.

---

## Features

### Network Reconnaissance
- **ICMP Ping** – Reachability testing with configurable packet counts
- **Traceroute** – Network path analysis to destinations
- **Nmap Scanning** – Port scanning, OS detection, NSE script execution and more
- **Netcat** – TCP connectivity testing and raw socket interaction

### Web Analysis
- **Directory Brute-forcing** – Web directory enumeration using [dirb wordlist](https://salsa.debian.org/pkg-security-team/dirb/-/blob/debian/master/wordlists/common.txt?ref_type=heads)
- **Technology Fingerprinting** – CMS and framework detection
- **HTTP Security Auditing** – Header analysis (HSTS, CSP, etc.)
- **Web Content Extraction** – Structured data extraction from webpages
- **Cookie Auditing** – Set-Cookie flags, prefixes, domain scope and lifetime on every redirect hop
- **CORS Testing** – Origin reflection, null origin and preflight misconfiguration checks
- **Third-party & SRI Inventory** – External resource map with Subresource Integrity coverage
- **security.txt** – RFC 9116 discovery, contact harvesting and expiry validation
- **Browser-like Requests** – every outbound HTTP call picks a fresh randomized desktop or mobile User-Agent

### Intelligence Gathering
- **WHOIS Lookup** – Domain registration data retrieval, with an RDAP fallback for registries that do not answer on port 43 (such as `.dev`)
- **DNS Enumeration** – Subdomain discovery and A/AAAA/MX/NS/TXT/CAA/SOA analysis
- **Email Authentication** – SPF, DMARC, DKIM, MTA-STS, TLS-RPT and DNSSEC posture
- **CVE Lookup** – Passive vulnerability search via NVD
- **IP Reputation** – AbuseIPDB integration for threat intelligence
- **Web Search** – Lightweight DuckDuckGo searching

### LLM Integration
- **MCP Server** – Native Model Context Protocol support
- **Works with**: LM Studio, VS Code, Cursor, Ollama, and any MCP-compatible client
- **Agent Playbook** – Step-by-step tool guidance, output analysis rules and a report template
- **Automated security workflows** via conversational interface

### Safety & Control
- **Scope Allowlist** – Operator-defined host/CIDR allowlist enforced on every active tool
- **Read-only Tool Hints** – MCP annotations mark which tools can modify remote state
- **Health Checks** – Backend status, endpoint inventory and active scope state

---

## Technical Comparison

Comparison of AI-powered cybersecurity reconnaissance platforms, autonomous pentesting assistants, and MCP-based offensive security tooling.

| Feature | [**PocketRecon-AI**](https://github.com/hXR16F/PocketRecon-AI) | [**mcp-kali-server**](https://www.kali.org/tools/mcp-kali-server/) | [**PentAGI**](https://pentagi.com/) | [**HexStrike-AI**](https://www.hexstrike.com/) |
|---------|--------------------|---------------------|-------------|------------------|
| **Weight** | 🟢 Extremely Lightweight | 🟡 Moderate | 🔴 Very Heavy | 🟡 Moderate |
| **Safety** | 🟢 Abstracted wrapper-based execution | 🔴 Direct shell command execution | 🟢 Containerized sandbox execution | 🔴 Direct shell command execution |
| **Dependencies** | 🟢 Python + Nmap | 🟡 Kali Linux environment | 🔴 20+ GB stack + API keys | 🟠 150+ external tools |
| **Setup Complexity** | 🟢 Minimal | 🟡 Moderate | 🔴 High | 🟡 Moderate |
| **System Requirements** | 🟢 Runs on a Potato | 🟡 Low-end PC | 🔴 4+ GB RAM recommended | 🟡 Low-end PC |
| **Capability Scope** | 🟡 Reconnaissance & scanning | 🟢 Full Kali ecosystem | 🟢 Autonomous pentesting framework | 🟢 Broad offensive tooling |

---

## Architecture

PocketRecon-AI uses a **two-component architecture** that separates the LLM interface from the command execution:

| Component | Role | File |
|-----------|------|------|
| **MCP Server (client)** | MCP-compatible server, communicates with LLM | `pocket_recon_mcp.py` |
| **Backend API (server)** | Flask server that executes commands | `pocket_recon_server.py` |

The **MCP Server (client)** exposes tools to your LLM and forwards requests to the **Backend API (server)**, which runs the actual security tools on your system.

---

## Installation & Setup

### Prerequisites

- **Python 3.10+**
- **Docker** (optional, for containerized deployment)
- **System Tools** (must be installed on the backend API server):
  - `curl`
  - `ping`
  - `traceroute`
  - `netcat`
  - `nmap`

---

### Option 1: Local Installation (Recommended for Raspberry Pi)

#### Step 1: Clone repository
```bash
git clone https://github.com/hXR16F/PocketRecon-AI
cd PocketRecon-AI
```

#### Step 2: Create virtual environment
```bash
python -m venv venv
source venv/bin/activate    # On Windows: venv\Scripts\activate
```

#### Step 3: Install dependencies
```bash
pip install -r requirements.txt
sudo apt install nmap    # On Windows: install from https://nmap.org/download#windows
```

#### Step 4: Run backend API Server
```bash
python pocket_recon_server.py --host 0.0.0.0 --port 5005
```

---

### Option 2: Docker Deployment

#### Build Image
```bash
docker build -t pocket-recon .
```

#### Run Container
```bash
docker run -d \
  --name pocket-recon \
  -p 5005:5005 \
  --cap-add=NET_ADMIN \
  --cap-add=NET_RAW \
  pocket-recon
```

---

## Connecting to your LLM

### [LM Studio](https://lmstudio.ai/)

1. Open LM Studio and edit `mcp.json`.
2. Configure as follows:
```json
{
  "mcpServers": {
    "PocketRecon-AI": {
      "command": "python",
      "args": [
        "/path/to/pocket_recon_mcp.py",
        "--server",
        "http://localhost:5005"
      ],
      "timeout": 900000
    }
  }
}
```

---

## Agent Playbook

[`PLAYBOOK.md`](PLAYBOOK.md) is the operating guide for the model and is written
for smaller local models: it explains which tool to call for each question,
what to read in every output, how to separate confirmed findings from
inference, the standard workflows, when to stop and ask, and how to report.

The playbook is loaded at startup and sent as the MCP `instructions` field. It
is also exposed as the MCP resource `pocketrecon://playbook`, so a client can
re-read it if the context is trimmed. Keep `PLAYBOOK.md` next to
`pocket_recon_mcp.py`; if it is missing, the server falls back to a short
built-in version.

For models with a very small context window, start the MCP server with
`--compact-instructions`: it sends the short safety and operating-loop guide
instead, while the full playbook remains available as the resource.

---

## Available Tools

All tools are exposed to your LLM via the MCP protocol and map to backend API endpoints:

| Tool | Description | Parameters | API Endpoint |
|------|-------------|------------|--------------|
| `ping` | ICMP echo requests for reachability testing | `target`, `count` | `POST /api/ping` |
| `nmap` | Network scanning (ports, OS detection, NSE scripts, etc.) | `target`, `ports`, `scan_type`, `scripts`, `os_detection`, `service_detection`, `script_scan`, `script_args`, `top_ports_count`, `timing`, `extra_args` | `POST /api/nmap` |
| `netcat` | TCP connectivity and raw socket interaction | `target`, `port`, `data` | `POST /api/netcat` |
| `traceroute` | Trace network route to destination | `target` | `POST /api/traceroute` |
| `whois` | Retrieve domain registration data (WHOIS, RDAP fallback) | `domain` | `POST /api/whois` |
| `curl` | Perform customizable HTTP requests using curl | `url`, `method`, `data`, `json_body`, `headers`, `query_params`, `cookies`, `follow_redirects`, `timeout`, `connect_timeout`, `verbose`, `extra_args` | `POST /api/curl` |
| `dirbuster` | Web directory brute-force enumeration | `target` | `POST /api/dirbuster` |
| `http_request` | Advanced HTTP interaction with redirect control | `method`, `url`, `headers`, `params`, `data`, `json`, `follow_redirects`, `max_redirects` | `POST /api/http_request` |
| `whatweb` | Technology fingerprinting (CMS, frameworks) | `target` | `POST /api/whatweb` |
| `dns_enum` | DNS record analysis and subdomain discovery | `domain` | `POST /api/dns_enum` |
| `header_security_audit` | Security header audit (HSTS, CSP, etc.) | `url`, `method` | `POST /api/header_security_audit` |
| `cve_lookup` | Passive CVE lookup via NVD keyword search | `product`, `version` | `POST /api/cve_lookup` |
| `abuseipdb_checker` | IP reputation check using AbuseIPDB | `ip` | `POST /api/abuseipdb_checker` |
| `visit_website` | Extract structured content from webpage | `url`, `max_links`, `content_limit`, `timeout` | `POST /api/visit_website` |
| `web_search` | Lightweight web search using DuckDuckGo | `query`, `limit` | `POST /api/web_search` |
| `cookie_audit` | Audit Set-Cookie flags, prefixes, scope and lifetime | `url`, `timeout` | `POST /api/cookies` |
| `cors_test` | Probe origin reflection, null origin and preflight handling | `url`, `timeout` | `POST /api/cors` |
| `email_security` | SPF, DMARC, DKIM, MTA-STS, TLS-RPT and DNSSEC posture | `domain` | `POST /api/email_security` |
| `security_txt` | Discover and validate RFC 9116 security.txt | `url`, `timeout` | `POST /api/security_txt` |
| `thirdparty_inventory` | Third-party resource and SRI inventory | `url`, `max_resources`, `timeout` | `POST /api/thirdparty` |
| `health_check` | Backend status, version, endpoints and scope state | – | `GET /api/health` |
| `scope_check` | Check whether a target is inside the allowlist | `target` | `POST /api/scope/check` |
| `scope_list` | Read the active allowlist (read-only) | – | `GET /api/scope/list` |

---

## Scope Enforcement

Active tools can be constrained to an operator-defined allowlist. The model can
check and read the allowlist, but no MCP tool can widen it.

Create a rules file (one entry per line, `#` comments allowed):

```text
example.com
*.corp.example
10.0.0.0/8
203.0.113.7
```

Start the backend with it:

```bash
python pocket_recon_server.py --scope-file scope.txt
```

or set `POCKETRECON_SCOPE` (comma-separated) or `POCKETRECON_SCOPE_FILE`.
A bare domain also matches its subdomains; prefix `=` for an exact host.
Targets for CIDR scans must be fully contained in an allowed network.
When no allowlist is configured, enforcement stays off and the previous
behaviour is unchanged. Out-of-scope requests receive HTTP 403 before the
tool runs.

The built-in HTTP tools re-check every redirect hop and stop when a hop
leaves the allowlist. `curl` with `follow_redirects=true` is the exception:
redirects are delegated to the curl binary, so use `http_request` with
`follow_redirects=false` when strict scope matters.

For a network MCP endpoint instead of stdio:

```bash
python pocket_recon_mcp.py --transport http --host 127.0.0.1 --port 8765
```

---

## Testing

The offline suite uses only the Python standard library; no network access is required:

```bash
python -m unittest discover -s tests -t .
```

It covers the new tools against local fixture servers, the scope matcher, the
backend HTTP contract and the MCP tool registration/annotations.

---

## Security Best Practices

1. **Network Isolation**: Run PocketRecon-AI in an isolated network segment
2. **Access Control**: Restrict backend API to localhost or trusted IPs
3. **Scope Allowlist**: Use `--scope-file` so no tool can leave authorized targets
4. **Logging**: Enable audit logging for all tool executions
5. **Updates**: Keep system tools (Nmap, etc.) updated regularly

---

## Safety & Ethics Warning

> **FOR AUTHORIZED CYBERSECURITY PROFESSIONALS AND EDUCATIONAL USE ONLY**

- **Unauthorized Scanning**: Do NOT use this tool to scan networks, systems, or domains you do not own or have explicit written permission to test.
- **Legal Compliance**: Ensure all usage complies with local laws and ethical guidelines.

---

*Built with 💙*
