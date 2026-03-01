# 📱 Mobile App Vulnerability Scanner

> A cross-platform security tool (CLI + Android UI) that scans installed apps on Android devices for common vulnerabilities — excessive permissions, outdated SDKs, insecure network configs, and more.

## 📚 Additional Docs
- [Progress Readme](docs/PROGRESS_README.md)
- [Setup Readme](docs/SETUP_README.md)

## 📌 Current Status

**Project phase:** MVP in progress  
**What exists now:** README + working CLI scaffold (`scanner`, `extractor`, `analyzer`, `reporter`) with JSON/HTML output  
**Next milestone:** Replace heuristic extraction with real APK manifest/string parsing and richer ADB extraction

---

## 🧩 Problem Statement

Modern Android users install dozens of apps without understanding the security risks they carry. Many apps request far more permissions than they need, ship with outdated SDKs containing known vulnerabilities, and communicate over insecure HTTP channels — often without the user's knowledge.

**The Challenge:**
Build a tool (cross-platform CLI + Android UI) that scans installed apps on an Android device for common security issues like excessive permissions, outdated SDKs, or insecure hardcoded URLs — and presents a clear, actionable security report.

**Key Features:**
- List installed apps with a full permission summary
- Flag risky permissions (SMS, Contacts, Camera, Location, Call Logs)
- Detect outdated or vulnerable SDK versions
- Identify insecure network patterns (HTTP URLs, hardcoded IPs)
- Suggest secure alternatives and mitigations for every finding
- Output a readable, shareable security assessment report

---

## 🏗️ Architecture Overview

```
┌──────────────────────────────────────────────────────────────┐
│                        INPUT LAYER                           │
│         Android Device via ADB  |  Local APK files           │
└───────────────────────┬──────────────────────────────────────┘
                        │
┌───────────────────────▼──────────────────────────────────────┐
│                    EXTRACTION LAYER                          │
│                                                              │
│   CLI (Python)                    Android UI (Kotlin)        │
│   • ADB shell + pure-python-adb   • PackageManager API       │
│   • androguard APK parsing        • UsageStatsManager        │
│   • aapt2 resource extraction     • Intent / query API       │
└───────────────────────┬──────────────────────────────────────┘
                        │
┌───────────────────────▼──────────────────────────────────────┐
│                    ANALYSIS ENGINE                           │
│                                                              │
│   Permission Analyzer    │   SDK Version Checker             │
│   Network/URL Scanner    │   Behavior Heuristics             │
│   Risk Scorer (0–100)    │   AI-Powered Insight Engine       │
└───────────────────────┬──────────────────────────────────────┘
                        │
┌───────────────────────▼──────────────────────────────────────┐
│                      REPORT LAYER                            │
│   Terminal (rich)  |  JSON  |  HTML Export  |  Android Cards │
└──────────────────────────────────────────────────────────────┘
```

---

## 🛠️ Tech Stack

### CLI (Python)
| Library | Purpose |
|---|---|
| `androguard` | APK parsing, manifest extraction, string analysis |
| `pure-python-adb` | Programmatic ADB communication |
| `rich` | Colored terminal output, tables, progress bars |
| `Jinja2` | HTML report generation |
| `requests` | AI API integration (OpenAI / Gemini) |
| `aapt2` | Resource and URL extraction from APKs |
| `argparse` | CLI argument handling |

### Android App (Kotlin)
| Library/API | Purpose |
|---|---|
| Jetpack Compose | Modern declarative UI |
| PackageManager API | Installed app + permission data (no root needed) |
| Retrofit | REST calls to AI analysis backend |
| Gson | JSON parsing for scan results |
| Material3 | UI components and theming |
| ViewModel + StateFlow | State management |

### AI & Intelligence Layer
| Service | Purpose |
|---|---|
| OpenAI GPT-4o / Gemini Pro | Natural language risk explanations & mitigations |
| Custom Rules Engine (JSON) | Permission weights, SDK version table, known CVEs |

---

## 📋 Requirements

### System Requirements (CLI)
```
Python >= 3.9
ADB (Android Debug Bridge) installed and in PATH
Android device with USB Debugging enabled
OR local .apk files for offline analysis
```

### Python Dependencies
```
pip install -r cli/requirements.txt
```

### Android App Requirements
```
Android 8.0+ (API 26+)
No root required
USB or network ADB connection for CLI bridge mode
JDK 17
Android Studio (latest stable) with Android SDK + platform tools
```

### API Keys (Optional but Recommended)
```
OPENAI_API_KEY     → for GPT-4o powered risk summaries
GEMINI_API_KEY     → alternative: Google Gemini Pro
```

### Notes
- Core scanning works without AI keys.
- AI keys only enable natural-language explanations and mitigation narratives.
- CLI auto-loads `.env` from project root when available.

### Secure Local Key Setup (.env)
```bash
# From project root:
cp .env.example .env
# Edit .env and set OPENAI_API_KEY
```

Security note:
- `.env` is gitignored by default. Do not commit real keys.

---

## 🗓️ Work Plan (24-Hour Hackathon)

### ⏱️ Hour 0–2 | Setup & Foundation
- [ ] Initialize repo with CLI and Android project structure
- [ ] Define shared data models: `AppScanResult`, `PermissionFlag`, `RiskScore`
- [ ] Set up permissions rules JSON and SDK version lookup table
- [ ] Write base CLI entry point with argument parsing

### ⏱️ Hour 2–6 | Extraction Layer
- [ ] CLI: ADB shell `pm list packages -f`, pull APK, parse with androguard
- [ ] CLI: Extract declared permissions, minSDK, targetSDK, string resources
- [ ] Android: PackageManager `getInstalledPackages(GET_PERMISSIONS)`
- [ ] Test against 5 real installed apps and validate data accuracy

### ⏱️ Hour 6–10 | Analysis Engine (Core)
- [ ] Build permission risk scorer with weighted dangerous permission groups
- [ ] SDK version checker vs hardcoded safe-minimum table
- [ ] Regex-based URL/IP scanner on extracted string resources
- [ ] Combo heuristics: e.g. CAMERA + INTERNET + no HTTPS = spyware flag
- [ ] Final risk score calculation (0–100) per app

### ⏱️ Hour 10–14 | Report Layer
- [ ] CLI: `rich` terminal output with color-coded severity badges
- [ ] CLI: JSON export of full scan results
- [ ] CLI: HTML report via Jinja2 template
- [ ] Android: Compose UI with per-app risk cards, color-coded by severity
- [ ] Android: Detail screen showing per-permission breakdown

### ⏱️ Hour 14–18 | AI Integration
- [ ] Integrate OpenAI / Gemini API for natural language risk summaries
- [ ] Per-app AI explanation: "Why is this risky and what should you do?"
- [ ] AI-generated mitigation suggestions per flagged permission combo
- [ ] Fallback to static mitigation strings if API unavailable

### ⏱️ Hour 18–22 | Integration & Polish
- [ ] Wire CLI JSON output → Android UI (file share or local server)
- [ ] Edge case handling: system apps, zero-permission apps, APK parse failures
- [ ] Pick 3 demo apps with interesting risk profiles (games work great)
- [ ] Clean up terminal output and Android UI spacing/color

### ⏱️ Hour 22–24 | Demo Prep
- [ ] Record screen capture of CLI scan + Android report
- [ ] Polish README with screenshots
- [ ] Prepare 3-minute pitch: Problem → Approach → Demo → Impact

---

## 🔬 Risk Scoring Model

Each app gets a **Risk Score from 0 to 100:**

```
DANGEROUS PERMISSIONS          → up to 40 pts
  READ_SMS / SEND_SMS          → 15 pts each
  READ_CONTACTS                → 10 pts
  CAMERA + RECORD_AUDIO        → 10 pts combined
  ACCESS_FINE_LOCATION         → 10 pts
  READ_CALL_LOG                → 15 pts

SDK ISSUES                     → up to 30 pts
  minSDK < API 21 (Android 5)  → 20 pts
  targetSDK < API 30           → 10 pts

NETWORK ISSUES                 → up to 20 pts
  http:// URLs detected        → 10 pts
  Hardcoded IP addresses       → 10 pts

COMBO PENALTIES                → up to 10 pts
  CAMERA + INTERNET + no HTTPS → +10 pts (potential exfiltration)
  LOCATION + BACKGROUND + SMS  → +10 pts (stalkerware pattern)
```

**Severity Bands:**
| Score | Level | Color |
|---|---|---|
| 0–25 | Low Risk | 🟢 Green |
| 26–50 | Moderate Risk | 🟡 Yellow |
| 51–75 | High Risk | 🟠 Orange |
| 76–100 | Critical Risk | 🔴 Red |

---

## 💡 Areas of Innovation

### 1. 🤖 AI-Powered Risk Narration
Instead of just showing raw permission flags, integrate **GPT-4o or Gemini Pro** to generate plain-English explanations of why a particular combination of permissions is dangerous, tailored to the specific app category. A flashlight app with SMS access gets a very different explanation than a messaging app with the same permission.

### 2. 🧠 Behavioral Combo Heuristics
Go beyond single-permission flags. Detect **suspicious permission patterns** that individually seem fine but together are red flags:
- `CAMERA + INTERNET + no HTTPS` → potential image exfiltration
- `LOCATION + READ_CONTACTS + BACKGROUND` → stalkerware pattern
- `READ_SMS + RECEIVE_BOOT_COMPLETED` → persistent SMS interception

### 3. 📊 App Category Benchmarking
Compare an app's permissions against what's **typical for its Play Store category**. A game asking for microphone access is far more suspicious than a video call app doing the same. Use a prebuilt category → expected permissions mapping to generate an "over-permission score."

### 4. 🕵️ CVE-Aware SDK Checking
Map the app's `targetSDK` and embedded library versions against a **known CVE database** (NVD / OSV). Flag apps using library versions with publicly disclosed vulnerabilities — not just old SDKs, but specifically vulnerable ones.

### 5. 🌐 Network Traffic Pattern Analysis (Bonus)
If time allows, integrate with Android's VpnService or parse `network_security_config.xml` from the APK to detect whether the app enforces certificate pinning, allows cleartext traffic, or trusts user-added CAs — all meaningful security signals.

### 6. 📤 Shareable HTML Report
Generate a **self-contained HTML report** the user can share with friends, IT teams, or post online. Include a visual risk dashboard, per-app breakdown, and one-click mitigation checklists. Makes the tool feel production-ready, not just a prototype.

### 7. 🔄 Continuous Monitoring Mode (Stretch Goal)
A background service on Android that **alerts the user when a newly installed app** exceeds a risk threshold — turning the scanner from a one-time tool into an ongoing security companion.

---

## 📁 Project Structure

```
mobile-vuln-scanner/
├── cli/
│   ├── scanner.py              # Entry point
│   ├── extractor.py            # ADB + androguard logic
│   ├── analyzer.py             # Risk scoring engine
│   ├── reporter.py             # rich terminal + HTML output
│   ├── ai_insights.py          # OpenAI / Gemini integration
│   ├── templates/
│   │   └── report.html.j2      # Jinja2 HTML report template
│   └── rules/
│       ├── permissions.json    # Permission risk weights
│       ├── sdk_versions.json   # Safe SDK minimums
│       └── cve_index.json      # Known vulnerable library versions
│
├── android-app/
│   └── app/src/main/
│       ├── MainActivity.kt
│       ├── scanner/
│       │   ├── PackageScanner.kt
│       │   └── RiskAnalyzer.kt
│       ├── ui/
│       │   ├── AppListScreen.kt
│       │   ├── AppDetailScreen.kt
│       │   └── ReportScreen.kt
│       └── model/
│           ├── AppScanResult.kt
│           └── PermissionFlag.kt
│
├── shared/
│   └── schema.json             # Shared JSON schema for CLI ↔ Android
│
└── README.md
```

---

## 🚀 Quick Start

```bash
# Clone the repo
git clone <your-repo-url>
cd mobile-vuln-scanner

# Install CLI dependencies
pip install -r cli/requirements.txt

# Optional: configure AI key
cp .env.example .env

# Start local web dashboard (recommended)
python3 cli/webapp.py
# Open http://127.0.0.1:8000

# Dashboard report list is filtered to the currently connected ADB device.

# Connect Android device with USB debugging enabled
adb devices

# Run a full ADB scan
python cli/scanner.py --scan-all --json-out reports/scan.json --html-out reports/scan.html
# Default behavior scans user-installed apps only.
# Add --include-system-apps if you want preinstalled apps too.

# Scan a specific APK
python cli/scanner.py --apk /path/to/app.apk --json-out reports/app.json --html-out reports/app.html

# Scan with AI-powered insights
python cli/scanner.py --scan-all --ai-insights
# Include system apps (optional)
python cli/scanner.py --scan-all --include-system-apps
```

## 🧪 Example Usage + Expected Output

```bash
# Full device scan with machine-readable output
python cli/scanner.py --scan-all --json-out reports/scan.json --html-out reports/scan.html

# APK-only scan (offline)
python cli/scanner.py --apk samples/app.apk --json-out reports/app.json
```

Expected terminal summary format:

```text
Scanned apps: 42
Critical: 3 | High: 8 | Moderate: 17 | Low: 14
Top risky app: com.example.foo (Risk: 82, Critical)
Reports written: reports/scan.json, reports/scan.html
```

## ✅ Validation and Testing

```bash
# CLI tests
pytest -q cli/tests

# CLI lint (example)
ruff check cli

# Android tests
cd android-app
./gradlew test
./gradlew connectedAndroidTest
```

Minimum validation pass before demo:
- Scan at least 5 real installed apps.
- Scan at least 2 local APK files.
- Verify JSON schema compatibility with `shared/schema.json`.
- Confirm HTML report opens correctly in a browser.

## 🔒 Privacy and Data Handling

- Offline scan mode: permissions, manifest fields, SDK info, and extracted URLs/IPs are analyzed locally.
- If `--ai-insights` is enabled, selected findings (permission/network/sdk signals) may be sent to the configured AI provider.
- Do not enable AI mode for sensitive environments unless data-sharing policy is approved.

---

## 👥 Team
> Add your team members here

---

## 📄 License
MIT License — built for educational and security research purposes.
