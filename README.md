# IDOR Finder

Advanced **request-centric, ownership-aware IDOR (Insecure Direct Object Reference) scanner** designed to assist security researchers and bug bounty hunters in efficiently discovering IDOR vulnerabilities across web applications and APIs.

---

## ⚠️ Legal Notice

**IMPORTANT — USE RESPONSIBLY**

By using IDOR Finder, you agree that:

- You are authorized to test the target system.
- Unauthorized scanning is illegal and may result in civil and criminal penalties.
- You have explicit written permission before testing systems you do not own.
- The authors assume **no liability** for misuse of this tool.

---

## 🎯 What IDOR Finder Is (and Is Not)

### ✔ What It Is
- A **candidate discovery engine** for IDOR vulnerabilities
- A **time-saving recon tool** for bug bounty hunters
- A **request-based analyzer**, not just a URL fuzzer
- Ownership-aware with **false-positive suppression**
- Designed to surface **high-quality IDOR candidates** for manual validation

### ❌ What It Is Not
- Not a guarantee that every endpoint is vulnerable
- Not a replacement for manual verification
- Not a blind parameter brute-forcer

---

## 🧠 Core Design Philosophy

Modern IDOR vulnerabilities are rarely obvious.

Real-world IDORs often:
- Return HTTP 200 for both authorized and unauthorized objects
- Maintain identical response structures
- Silently leak other users’ data
- Exist behind authentication
- Appear only in API or JSON responses

**IDOR Finder is built to handle these realities.**

---

## 🏗 Architecture Overview

### 1️⃣ Request-Centric Discovery
Instead of crawling pages only, IDOR Finder discovers **requests** from:

- URLs with ID-like parameters
- Forms (GET / POST)
- JavaScript (`fetch`, hardcoded paths)
- API path heuristics (`/api`, `/v1`, `/graphql`)
- Headers containing ID-like values

### 2️⃣ Ownership Baseline
For each discovered request:
- A baseline request is sent
- The response becomes the ownership reference

### 3️⃣ Intelligent Mutation Engine
ID-like values are mutated using:
- Sequential numeric neighbors
- Random realistic ranges
- Heuristic guessing

### 4️⃣ Ownership-Aware Analysis
Responses are compared using:
- JSON object identity extraction
- Owner/user/account field comparison
- Sensitive data detection
- Semantic comparison (not just status codes)

### 5️⃣ Confidence-Based Reporting
Findings include:
- Severity (low / medium / high)
- Confidence score
- Evidence snippet
- Parameter and tested value

---

## 🚀 Installation

### 1. Create and activate a virtual environment

```bash
python -m venv venv

# Windows
venv\Scripts\activate

# Linux / macOS
source venv/bin/activate
```

---

### 2. Install dependencies

```bash
pip install -r requirements.txt
```
or install as editable package:

```bash
pip install -e .
```

---

### 🖥 CLI Usage

#### Basic scan
```bash
python -m IDOR_Finder --target https://example.com
```

#### Scan with concurrency control
```bash
python -m IDOR_Finder --target https://example.com --concurrency 5
```

#### Authenticated scan (cookies)
```bash
python -m IDOR_Finder --target https://example.com --cookie "PHPSESSID=abcd1234"
```

#### Custom headers (JWT, API keys, etc.)
```bash
python -m IDOR_Finder --target https://example.com --header "Authorization: Bearer TOKEN"
```

---

### 🖼 GUI Usage

#### Launch the GUI:
```bash
python -c "from IDOR_Finder.gui.app import run_gui; run_gui()"
```

#### GUI Features

- Non-blocking threaded scanning
- Real-time output
- Same engine as CLI
- Safe defaults for concurrency

---

### 🧪 Testing Expectations (Very Important)

#### When the scanner reports NO IDOR vulnerabilities

#### This can mean:

- Ownership is correctly enforced
- The endpoint does not expose sensitive data
- The application masks unauthorized access
- The lab is intentionally safe
- This is correct behavior

🔎 When a finding IS reported

You must:

- Manually replay the request
- Confirm access to another user’s object
- Validate sensitive data exposure
- Only then report the vulnerability

#### IDOR Finder is designed to reduce testing time, not replace human judgment.

--- 

### 📌 Typical Use Case for Bug Bounty Hunters

- Provide main domain or authenticated entry point
- Let IDOR Finder discover request candidates
- Review reported candidates
- Manually verify
- Submit high-confidence reports

---
### 📂 Project Structure
```bash
IDOR_Finder/
├── auth/              # HTTP session handling
├── core/              # Discovery, detection, ownership logic
├── gui/               # CustomTkinter GUI
├── cli/               # Command-line interface
├── utils/             # Helpers and configuration
├── reporting/         # Reserved for future exporters
```

---

### 🛡 Safe Defaults

- Low concurrency by default
- No aggressive brute forcing
- Sensitive data redaction in logs
- Designed to avoid DoS behavior

---

### 🔮 Future Enhancements (Planned)

- Burp / ZAP traffic import
- GraphQL IDOR detection
- Object relationship inference
- HTML & JSON diff visualizer
- Report export (JSON / HTML / SARIF)

---
## License 📜

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details. ⚖️

---
