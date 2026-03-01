# Mobile Vulnerability Scanner - Setup Readme

This guide covers setup from zero to first successful scan, including Android Developer Mode and WSL device passthrough.

## 1. Prerequisites

### System
- Python 3.9+
- Git
- Android phone + USB cable
- ADB (platform-tools)

### Python packages
From project root:

```bash
pip install -r cli/requirements.txt
```

## 2. Clone Project

```bash
git clone https://github.com/I-lost-everytime/hacksecure-project1.git
cd hacksecure-project1
```

## 3. Enable Android Developer Mode (Phone)

1. Open `Settings -> About phone`.
2. Tap `Build number` 7 times.
3. Go to `Settings -> Developer options`.
4. Enable:
   - `Developer options`
   - `USB debugging`

When prompted after connecting USB, accept:
- `Allow USB debugging`
- optionally `Always allow from this computer`

## 4. ADB Setup by Environment

### Option A: Native Linux

```bash
sudo apt update
sudo apt install -y adb
adb version
adb devices
```

### Option B: Windows PowerShell

Install platform-tools and verify:

```powershell
adb version
adb devices
```

If not recognized, add your `platform-tools` folder to PATH, reopen PowerShell, and retry.

### Option C: WSL2 (recommended for this project)

WSL cannot directly use Windows USB devices without passthrough. Use `usbipd-win`.

#### On Windows (Admin PowerShell)

```powershell
winget install dorssel.usbipd-win
usbipd --version
usbipd list
```

Find your phone busid (example: `2-1`).

```powershell
usbipd bind --busid <BUSID> --force
usbipd attach --wsl --busid <BUSID>
```

#### On WSL

```bash
sudo apt update
sudo apt install -y adb
adb kill-server
adb start-server
adb devices
```

Expected device status:
- `device` (good)
- `unauthorized` (unlock phone and accept prompt)
- empty list (reattach with usbipd)

## 5. Optional: Fix WSL USB Permission Issues

If WSL shows `no permissions (missing udev rules?)`:

```bash
sudo usermod -aG plugdev $USER
echo 'SUBSYSTEM=="usb", ATTR{idVendor}=="2d95", MODE="0666", GROUP="plugdev"' | sudo tee /etc/udev/rules.d/51-android.rules
sudo chmod 644 /etc/udev/rules.d/51-android.rules
sudo udevadm control --reload-rules
sudo udevadm trigger
```

Then on Windows:

```powershell
wsl --shutdown
```

Reopen WSL, reattach phone with `usbipd attach --wsl --busid <BUSID>`, then run `adb devices`.

## 6. Configure Environment Variables

From project root:

```bash
cp .env.example .env
```

Edit `.env` and set:
- `OPENAI_API_KEY=<your-key>` (optional, for AI summaries)
- `OPENAI_MODEL=gpt-4o-mini` (optional)

## 7. Run Scanner (CLI)

### ADB scan (user-installed apps only, default)

```bash
python3 cli/scanner.py --scan-all --max-apps 30 --json-out reports/adb.json --html-out reports/adb.html
```

### ADB scan including system apps

```bash
python3 cli/scanner.py --scan-all --include-system-apps --max-apps 30 --json-out reports/adb-all.json --html-out reports/adb-all.html
```

### ADB scan with AI summaries

```bash
python3 cli/scanner.py --scan-all --ai-insights --json-out reports/adb-ai.json --html-out reports/adb-ai.html
```

### Single APK scan

```bash
python3 cli/scanner.py --apk samples/social-legacy-http.apk --json-out reports/apk.json --html-out reports/apk.html
```

## 8. Run Scanner Web App

```bash
python3 cli/webapp.py
```

Open browser:
- `http://127.0.0.1:8000`

If running in WSL, open from Linux shell:

```bash
explorer.exe http://127.0.0.1:8000
```

## 9. View Generated HTML Reports

From WSL:

```bash
explorer.exe "$(wslpath -w ~/appproject/reports/adb.html)"
```

Or browse from Windows File Explorer:
- `\\wsl$\<DistroName>\home\<user>\appproject\reports\`

## 10. Run Tests

```bash
pytest -q cli/tests
```

## 11. Common Troubleshooting

### `adb: command not found`
- Install adb in current environment (Linux/WSL is separate from Windows).

### Device shows `unauthorized`
- Unlock phone and accept USB debugging prompt.
- Retry: `adb kill-server && adb start-server && adb devices`

### Device is busy during `usbipd attach`
- Stop Windows adb first:

```powershell
adb kill-server
taskkill /F /IM adb.exe
```

Then re-run attach with `--force` if needed.

### `No Android device available via ADB`
- Run `adb devices` in the same environment where scanner runs.
- Confirm status is `device`.
- Reattach with `usbipd` if in WSL.
