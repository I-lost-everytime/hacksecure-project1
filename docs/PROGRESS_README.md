# Mobile Vulnerability Scanner - Progress Readme

## Current Project Status
This document summarizes what has been built so far and what should be built next.

## What Is Completed

### 1. Core Scanner Pipeline
- CLI scanner entrypoint is implemented.
- Supports scan sources:
  - Connected Android device via ADB (`--scan-all`)
  - Single local APK (`--apk`)
  - APK directory (`--apk-dir`)
- Unified scan pipeline writes:
  - JSON report
  - HTML report
  - Terminal summary

### 2. Extraction Layer
- ADB device detection is implemented.
- ADB scan is serial-aware (`adb -s <serial>`).
- Default ADB behavior scans user-installed apps only (`pm list packages -3`).
- Optional system-app scan is supported via `--include-system-apps`.
- APK extraction supports:
  - `androguard` (preferred)
  - `aapt/aapt2` fallback
  - heuristic fallback
- URL/IP signal extraction from APK content is implemented.

### 3. Analysis Engine
- Risk scoring model (0-100) implemented with severity bands.
- Scoring includes:
  - dangerous permission weights
  - SDK penalties
  - network penalties
  - combo heuristics
- Structured finding output per app is available.

### 4. AI Insights
- Optional AI summaries are integrated with `--ai-insights`.
- Uses `OPENAI_API_KEY` from environment.
- Supports model/base URL env overrides.
- Graceful fallback to static summaries on missing key or request failure.

### 5. Reporting
- JSON report structure with metadata (`meta.source`, `meta.device_serial`, `meta.include_system_apps`).
- HTML report template via Jinja.
- Report table includes:
  - search
  - severity filter
  - risk sort
  - pagination
  - expandable findings and AI summary cells

### 6. Web App
- Flask dashboard implemented (`cli/webapp.py`).
- Can run scans from browser.
- Can view generated reports from browser.
- Dashboard report list is filtered to currently connected ADB device only.

### 7. Security and Config Hygiene
- `.env` auto-loading is implemented.
- `.env.example` provided.
- `.gitignore` covers `.env`, caches, and report outputs.

### 8. Test Coverage
- Unit tests exist for:
  - analyzer scoring
  - extractor parsing and fallback flows
  - AI summary behavior
  - reporter output
  - webapp routes
- Current baseline: all tests passing locally.

## Recommended Next Advancements

### High Priority
1. Delta scan comparison for same device (new risks vs previous scan).
2. Pull installed APKs from device for deeper analysis (not only dumpsys data).
3. User/system app split as dashboard toggles and summary chips.

### Medium Priority
1. Whitelist/suppress findings workflow (with expiry and reason).
2. Background scan jobs with progress updates in web UI.
3. Stronger evidence rendering per finding (why it was flagged).

### Stretch
1. Category-aware risk baselines.
2. CI/security-gate mode (`--fail-on-high`).
3. Export integrations (CSV/PDF/SARIF, webhooks).

## Definition of "Demo Ready" (Current)
- Device can be connected via ADB.
- Scanner run from CLI or web app.
- JSON + HTML reports generated.
- AI summaries optional and resilient to API failures.
- UI supports filtering/sorting/paging for practical review.
