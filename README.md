# PocketRecon-AI

<p align="center">
    <picture>
        <img src="https://raw.githubusercontent.com/hXR16F/PocketRecon-AI/refs/heads/main/assets/banner.png" alt="PocketRecon-AI">
    </picture>
</p>

<p align="center">
  <strong>A lightweight MCP server for local, AI-assisted cybersecurity reconnaissance</strong>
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

> [!WARNING]
> **For authorized security professionals and educational use only.** Do not scan networks, systems, or domains unless you own them or have explicit written permission to test them. Ensure that all use complies with applicable laws and ethical guidelines.

---

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Architecture](#architecture)
- [Installation](#installation)
- [Connecting an LLM Client](#connecting-an-llm-client)
- [Agent Playbook](#agent-playbook)
- [Tool Reference](#tool-reference)
- [Scope Enforcement](#scope-enforcement)
- [Testing](#testing)
- [Security Best Practices](#security-best-practices)
- [Comparison](#comparison)
- [License](#license)

---

## Overview

**PocketRecon-AI** is a [Model Context Protocol](https://modelcontextprotocol.io/) (MCP) server that enables large language models (LLMs) to perform cybersecurity reconnaissance directly from a conversational interface. It connects AI agents to established security tools, including **Nmap, Netcat, WhatWeb, and curl**.

The project is designed for local PCs and low-power devices such as the Raspberry Pi, and runs on both **Linux and Windows**.

It uses a two-tier architecture: an MCP server communicates with the LLM client (such as LM Studio, VS Code, or Cursor), while a Flask-based backend API executes the underlying system commands.

---

## Features

### Network Reconnaissance

| Capability | Description |
|------------|-------------|
| ICMP ping | Reachability testing with a configurable packet count |
| Traceroute | Network path analysis |
| Nmap scanning | Port scanning, OS detection, NSE script execution, and more |
| Netcat | TCP connectivity testing and raw socket interaction |

### Web Analysis

| Capability | Description |
|------------|-------------|
| Directory brute-forcing | Web directory enumeration using the [dirb wordlist](https://salsa.debian.org/pkg-security-team/dirb/-/blob/debian/master/wordlists/common.txt?ref_type=heads) |
| Technology fingerprinting | CMS and framework detection |
| HTTP security auditing | Security header analysis (HSTS, CSP, and others) |
| Web content extraction | Structured data extraction from web pages |
| Cookie auditing | `Set-Cookie` flags, prefixes, domain scope, and lifetime on every redirect hop |
| CORS testing | Origin reflection, null origin, and preflight misconfiguration checks |
| Third-party and SRI inventory | External resource mapping with Subresource Integrity coverage |
| security.txt | RFC 9116 discovery, contact collection, and expiry validation |
| Browser-like requests | A randomized desktop or mobile User-Agent for every outbound HTTP call |

### Intelligence Gathering

| Capability | Description |
|------------|-------------|
| WHOIS lookup | Domain registration data, with RDAP fallback for registries that do not answer on port 43 (such as `.dev`) |
| DNS enumeration | Checks for ten common subdomains and analysis of A, AAAA, MX, NS, TXT, CAA, and SOA records |
| Email authentication | SPF, DMARC, DKIM, MTA-STS, TLS-RPT, and DNSSEC posture |
| CVE lookup | Passive vulnerability search through the NVD |
| IP reputation | Lookup against a downloaded public blocklist; the queried IP is not sent to a third party |
| Web search | Lightweight search through DuckDuckGo |

### LLM Integration

- **Native MCP support**, compatible with LM Studio, VS Code, Cursor, Ollama, and any MCP-compatible client
- **Agent playbook** with step-by-step tool guidance, output analysis rules, and a report template
- **Automated security workflows** through a conversational interface

### Safety and Control

- **Scope allowlist:** operator-defined hosts and CIDR ranges, enforced on every active tool when configured
- **Read-only tool hints:** MCP annotations identify which tools can modify remote state
- **Health checks:** backend status, endpoint inventory, active scope state, and external tool availability

---

## Architecture

PocketRecon-AI separates the LLM interface from command execution:

| Component | Role | File |
|-----------|------|------|
| **MCP server** (client) | Exposes tools to the LLM and forwards requests to the backend | `pocket_recon_mcp.py` |
| **Backend API** (server) | Flask application that runs the security tools on the host system | `pocket_recon_server.py` |

---

## Installation

### Prerequisites

- **Python 3.10 or later**
- **Docker** (optional, for containerized deployment)
- The following **system tools**, installed on the backend API host:
  - `curl`
  - `ping`
  - `traceroute`
  - `netcat`
  - `nmap`

These binaries are optional per tool: the backend and the remaining tools still start if one is missing, and `/api/health` reports which ones are available.

### Option 1: Local Installation (Recommended for Raspberry Pi)

**1. Clone the repository**

```bash
git clone https://github.com/hXR16F/PocketRecon-AI
cd PocketRecon-AI
```

**2. Create and activate a virtual environment**

```bash
python -m venv venv
source venv/bin/activate    # On Windows: venv\Scripts\activate
```

**3. Install dependencies**

```bash
pip install -r requirements.txt
sudo apt install nmap    # On Windows: install from https://nmap.org/download#windows
```

**4. Start the backend API server**

```bash
python pocket_recon_server.py --host 0.0.0.0 --port 5005
```

> [!CAUTION]
> `--host 0.0.0.0` exposes the API on all network interfaces. If the MCP server runs on the same machine, use `--host 127.0.0.1`. Otherwise, restrict access to trusted IP addresses.

### Option 2: Docker Deployment

**1. Build the image**

```bash
docker build -t pocket-recon .
```

**2. Run the container**

```bash
docker run -d \
  --name pocket-recon \
  -p 5005:5005 \
  --cap-add=NET_ADMIN \
  --cap-add=NET_RAW \
  pocket-recon
```

> [!CAUTION]
> `-p 5005:5005` publishes the port on all host interfaces by default. For local-only access, use `-p 127.0.0.1:5005:5005`.

The image includes a health check against `/api/health`; `docker ps` reports `healthy` once the server is ready.

### Minimal Environments (LXC, containers)

The Python dependencies do not require a compiler or a desktop environment. On a minimal host, install only the system tools you need: a tool whose binary is absent returns a clear error instead of crashing the backend. `GET /api/health` (and the `health_check` MCP tool) reports detected binaries and lists `missing_tools`.

---

## Connecting an LLM Client

### LM Studio

1. Open [LM Studio](https://lmstudio.ai/) and edit `mcp.json`.
2. Add the following configuration, replacing the path with the location of your copy:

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

### HTTP Transport

To expose a network MCP endpoint instead of using stdio:

```bash
python pocket_recon_mcp.py --transport http --host 127.0.0.1 --port 8765
```

---

## Agent Playbook

[`PLAYBOOK.md`](PLAYBOOK.md) is the operating guide for the model, written with smaller local models in mind. It covers:

- Authorization requirements, activity classes, and safety rules
- Which tool to call for each question
- What to read in each tool's output
- How to separate confirmed findings from inference
- Standard workflows
- When to stop and ask the operator
- How to report results

The playbook is loaded at startup and sent in the MCP `instructions` field. It is also exposed as the MCP resource `pocketrecon://playbook`, so a client can re-read it if the context is trimmed.

Keep `PLAYBOOK.md` in the same directory as `pocket_recon_mcp.py`. If the file is missing, the server falls back to a short built-in version.

For models with a very small context window, start the MCP server with `--compact-instructions`. This sends a short safety and operating-loop guide, while the full playbook remains available as a resource.

---

## Tool Reference

Each MCP tool maps to a backend API endpoint.

| Tool | Description | Parameters | API Endpoint |
|------|-------------|------------|--------------|
| `ping` | ICMP echo requests for reachability testing | `target`, `count` | `POST /api/ping` |
| `nmap` | Network scanning (ports, OS detection, NSE scripts, and more) | `target`, `ports`, `scan_type`, `scripts`, `os_detection`, `service_detection`, `script_scan`, `script_args`, `top_ports_count`, `timing`, `extra_args` | `POST /api/nmap` |
| `netcat` | TCP connectivity and raw socket interaction | `target`, `port`, `data` | `POST /api/netcat` |
| `traceroute` | Network route tracing | `target` | `POST /api/traceroute` |
| `whois` | Domain registration data (WHOIS with RDAP fallback) | `domain` | `POST /api/whois` |
| `curl` | Customizable HTTP requests using curl | `url`, `method`, `data`, `json_body`, `headers`, `query_params`, `cookies`, `follow_redirects`, `timeout`, `connect_timeout`, `verbose`, `extra_args` | `POST /api/curl` |
| `dirbuster` | Web directory brute-force enumeration | `target` | `POST /api/dirbuster` |
| `http_request` | Advanced HTTP interaction with redirect control | `method`, `url`, `headers`, `params`, `data`, `json`, `follow_redirects`, `max_redirects` | `POST /api/http_request` |
| `whatweb` | Technology fingerprinting (CMS, frameworks) | `target` | `POST /api/whatweb` |
| `dns_enum` | DNS record analysis and common subdomain checks | `domain` | `POST /api/dns_enum` |
| `header_security_audit` | Security header audit (HSTS, CSP, and others) | `url`, `method` | `POST /api/header_security_audit` |
| `cve_lookup` | Passive CVE lookup through NVD keyword search | `product`, `version` | `POST /api/cve_lookup` |
| `abuseipdb_checker` | IP check against a downloaded public blocklist | `ip` | `POST /api/abuseipdb_checker` |
| `visit_website` | Structured content extraction from a web page | `url`, `max_links`, `content_limit`, `timeout` | `POST /api/visit_website` |
| `web_search` | Lightweight web search through DuckDuckGo | `query`, `limit` | `POST /api/web_search` |
| `cookie_audit` | Audit of `Set-Cookie` flags, prefixes, scope, and lifetime | `url`, `timeout` | `POST /api/cookies` |
| `cors_test` | Origin reflection, null origin, and preflight handling probes | `url`, `timeout` | `POST /api/cors` |
| `email_security` | SPF, DMARC, DKIM, MTA-STS, TLS-RPT, and DNSSEC posture | `domain` | `POST /api/email_security` |
| `security_txt` | Discovery and validation of RFC 9116 security.txt | `url`, `timeout` | `POST /api/security_txt` |
| `thirdparty_inventory` | Third-party resource and SRI inventory | `url`, `max_resources`, `timeout` | `POST /api/thirdparty` |
| `health_check` | Backend status, version, endpoints, scope state, and external tool availability | None | `GET /api/health` |
| `scope_check` | Check whether a target is within the allowlist | `target` | `POST /api/scope/check` |
| `scope_list` | Read the active allowlist (read-only) | None | `GET /api/scope/list` |

---

## Scope Enforcement

Active tools can be restricted to an operator-defined allowlist. The model can check and read the allowlist, but no MCP tool can widen it.

> [!IMPORTANT]
> Scope enforcement is **disabled** when no allowlist is configured.

### Configuration

Create a rules file with one entry per line. Comments beginning with `#` are allowed.

```text
example.com
*.corp.example
10.0.0.0/8
203.0.113.7
```

Start the backend with the file:

```bash
python pocket_recon_server.py --scope-file scope.txt
```

Alternatively, set the `POCKETRECON_SCOPE` (comma-separated entries) or `POCKETRECON_SCOPE_FILE` environment variable.

### Matching and Enforcement Rules

- A bare domain also matches its subdomains. Prefix it with `=` to match the exact host only.
- CIDR scan targets must be fully contained within an allowed network.
- Out-of-scope requests receive HTTP 403 before the tool runs.
- Built-in HTTP tools re-check every redirect hop and stop when a hop leaves the allowlist.

> [!WARNING]
> `curl` with `follow_redirects=true` is an exception to per-hop checking because redirects are delegated to the curl binary. When strict scope matters, use `http_request` with `follow_redirects=false`.

---

## Testing

The offline test suite uses only the Python standard library and requires no network access:

```bash
python -m unittest discover -s tests -t .
```

It covers the new tools against local fixture servers, the scope matcher, the backend HTTP contract, and MCP tool registration and annotations.

---

## Security Best Practices

1. **Network isolation:** Run PocketRecon-AI in an isolated network segment.
2. **Access control:** Restrict the backend API to localhost or trusted IP addresses.
3. **Scope allowlist:** Use `--scope-file` to limit tools to authorized targets, noting the [redirect exception](#matching-and-enforcement-rules).
4. **Logging:** Enable audit logging for all tool executions.
5. **Updates:** Keep system tools such as Nmap up to date.

---

## Comparison

How PocketRecon-AI compares with other AI-assisted security and MCP-based offensive tooling.

**Legend:** ![Favorable](https://img.shields.io/badge/Favorable-brightgreen) ![Moderate](https://img.shields.io/badge/Moderate-yellow) ![Demanding](https://img.shields.io/badge/Demanding-orange) ![Least favorable](https://img.shields.io/badge/Least_favorable-red)

| Criterion | [**PocketRecon-AI**](https://github.com/hXR16F/PocketRecon-AI) | [**mcp-kali-server**](https://www.kali.org/tools/mcp-kali-server/) | [**PentAGI**](https://pentagi.com/) | [**HexStrike-AI**](https://www.hexstrike.com/) |
|:----------|:---:|:---:|:---:|:---:|
| **Footprint** | ![Very light](https://img.shields.io/badge/Very_light-brightgreen) | ![Moderate](https://img.shields.io/badge/Moderate-yellow) | ![Very heavy](https://img.shields.io/badge/Very_heavy-red) | ![Moderate](https://img.shields.io/badge/Moderate-yellow) |
| **Execution model** | ![Wrapper-based](https://img.shields.io/badge/Wrapper--based-brightgreen) | ![Direct shell](https://img.shields.io/badge/Direct_shell-red) | ![Containerized sandbox](https://img.shields.io/badge/Containerized_sandbox-brightgreen) | ![Direct shell](https://img.shields.io/badge/Direct_shell-red) |
| **Dependencies** | ![Python and system tools](https://img.shields.io/badge/Python_and_system_tools-brightgreen) | ![Kali Linux](https://img.shields.io/badge/Kali_Linux-yellow) | ![20+ GB stack, API keys](https://img.shields.io/badge/20%2B_GB_stack%2C_API_keys-red) | ![150+ external tools](https://img.shields.io/badge/150%2B_external_tools-orange) |
| **Setup complexity** | ![Minimal](https://img.shields.io/badge/Minimal-brightgreen) | ![Moderate](https://img.shields.io/badge/Moderate-yellow) | ![High](https://img.shields.io/badge/High-red) | ![Moderate](https://img.shields.io/badge/Moderate-yellow) |
| **System requirements** | ![Potato](https://img.shields.io/badge/Potato-brightgreen) | ![Low-end PC](https://img.shields.io/badge/Low--end_PC-yellow) | ![4+ GB RAM recommended](https://img.shields.io/badge/4%2B_GB_RAM_recommended-red) | ![Low-end PC](https://img.shields.io/badge/Low--end_PC-yellow) |
| **Capability scope** | ![Recon and scanning](https://img.shields.io/badge/Recon_and_scanning-yellow) | ![Full Kali ecosystem](https://img.shields.io/badge/Full_Kali_ecosystem-brightgreen) | ![Autonomous pentesting](https://img.shields.io/badge/Autonomous_pentesting-brightgreen) | ![Broad offensive tooling](https://img.shields.io/badge/Broad_offensive_tooling-brightgreen) |

---

## License

Distributed under the [MIT License](https://opensource.org/license/MIT).
