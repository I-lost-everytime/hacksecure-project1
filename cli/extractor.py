"""Data extraction for scanner inputs (ADB-installed apps and local APKs)."""

from __future__ import annotations

import re
import shutil
import subprocess
import zipfile
from pathlib import Path
from typing import Any


def _run(cmd: list[str]) -> str:
    result = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return result.stdout


def _list_connected_adb_devices() -> list[str]:
    raw = _run(["adb", "devices"])
    devices: list[str] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.lower().startswith("list of devices"):
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            devices.append(parts[0])
    return devices


def get_primary_adb_device_serial() -> str:
    try:
        devices = _list_connected_adb_devices()
    except FileNotFoundError as exc:
        raise RuntimeError("ADB not found in PATH.") from exc
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f"ADB command failed: {exc}") from exc

    if not devices:
        raise RuntimeError("No Android device available via ADB.")
    return devices[0]


def _load_androguard_apk_class() -> Any | None:
    try:
        from androguard.core.apk import APK  # type: ignore
    except Exception:
        return None
    return APK


def _extract_network_indicators_from_text(text: str) -> dict[str, list[str]]:
    url_regex = re.compile(r"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+")
    ip_regex = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

    urls = set(url_regex.findall(text))
    ips: set[str] = set()
    for ip in ip_regex.findall(text):
        octets = ip.split(".")
        if len(octets) == 4 and all(0 <= int(part) <= 255 for part in octets):
            ips.add(ip)
    return {"urls": sorted(urls)[:100], "ips": sorted(ips)[:100]}


def _mock_signals_from_name(name: str) -> dict[str, Any]:
    # MVP heuristic: infer sample risk signals from package/file names.
    lowered = name.lower()
    permissions: list[str] = []
    urls: list[str] = []
    ips: list[str] = []

    if any(token in lowered for token in ("sms", "message")):
        permissions.extend(
            ["android.permission.READ_SMS", "android.permission.SEND_SMS"]
        )
    if any(token in lowered for token in ("camera", "photo", "video")):
        permissions.extend(
            ["android.permission.CAMERA", "android.permission.RECORD_AUDIO"]
        )
    if any(token in lowered for token in ("maps", "location", "travel", "ride")):
        permissions.append("android.permission.ACCESS_FINE_LOCATION")
    if any(token in lowered for token in ("social", "chat", "browser", "web")):
        permissions.append("android.permission.INTERNET")
    if "legacy" in lowered or "old" in lowered:
        target_sdk = 28
        min_sdk = 19
    else:
        target_sdk = 33
        min_sdk = 24
    if "http" in lowered or "insecure" in lowered:
        urls.append("http://example.test/api")
    if "ip" in lowered:
        ips.append("192.168.1.10")

    if not permissions:
        permissions = ["android.permission.INTERNET"]

    # Deduplicate while preserving order.
    permissions = list(dict.fromkeys(permissions))
    return {
        "permissions": permissions,
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
        "urls": urls,
        "ips": ips,
    }


def _extract_network_indicators_from_apk(apk_path: Path) -> dict[str, list[str]]:
    # MVP approach: scrape printable strings from APK members and match URL/IP regexes.
    url_regex = re.compile(rb"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+")
    ip_regex = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    found_urls: set[str] = set()
    found_ips: set[str] = set()

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                # Skip very large assets for speed in MVP mode.
                if info.file_size > 2_000_000:
                    continue
                try:
                    data = zf.read(info)
                except Exception:
                    continue

                for match in url_regex.findall(data):
                    try:
                        found_urls.add(match.decode("utf-8", errors="ignore"))
                    except Exception:
                        continue
                for match in ip_regex.findall(data):
                    try:
                        ip = match.decode("utf-8", errors="ignore")
                    except Exception:
                        continue
                    octets = ip.split(".")
                    if len(octets) == 4 and all(0 <= int(part) <= 255 for part in octets):
                        found_ips.add(ip)
    except (zipfile.BadZipFile, OSError):
        return {"urls": [], "ips": []}

    return {
        "urls": sorted(found_urls)[:100],
        "ips": sorted(found_ips)[:100],
    }


def _parse_aapt_badging(apk_path: Path) -> dict[str, Any] | None:
    tool = shutil.which("aapt2") or shutil.which("aapt")
    if not tool:
        return None

    try:
        if tool.endswith("aapt2"):
            # aapt2 uses "dump badging" as well on most SDK installs.
            output = _run([tool, "dump", "badging", str(apk_path)])
        else:
            output = _run([tool, "dump", "badging", str(apk_path)])
    except Exception:
        return None

    package_name = apk_path.stem
    app_name = package_name
    permissions: list[str] = []
    min_sdk = 24
    target_sdk = 33

    for line in output.splitlines():
        if line.startswith("package:"):
            match = re.search(r"name='([^']+)'", line)
            if match:
                package_name = match.group(1)
        elif line.startswith("application-label:"):
            match = re.search(r"application-label:'([^']+)'", line)
            if match:
                app_name = match.group(1)
        elif line.startswith("uses-permission:"):
            match = re.search(r"name='([^']+)'", line)
            if match:
                permissions.append(match.group(1))
        elif line.startswith("sdkVersion:"):
            match = re.search(r"sdkVersion:'(\d+)'", line)
            if match:
                min_sdk = int(match.group(1))
        elif line.startswith("targetSdkVersion:"):
            match = re.search(r"targetSdkVersion:'(\d+)'", line)
            if match:
                target_sdk = int(match.group(1))

    permissions = list(dict.fromkeys(permissions))
    return {
        "app_name": app_name,
        "package_name": package_name,
        "permissions": permissions,
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
    }


def _parse_androguard_apk(
    apk_path: Path,
    apk_cls: Any | None = None,
) -> dict[str, Any] | None:
    if apk_cls is None:
        apk_cls = _load_androguard_apk_class()
    if apk_cls is None:
        return None

    try:
        apk = apk_cls(str(apk_path))
    except Exception:
        return None

    try:
        package_name = str(apk.get_package() or apk_path.stem)
    except Exception:
        package_name = apk_path.stem
    try:
        app_name = str(apk.get_app_name() or package_name)
    except Exception:
        app_name = package_name
    try:
        permissions = list(dict.fromkeys(apk.get_permissions() or []))
    except Exception:
        permissions = []
    try:
        min_sdk_raw = apk.get_min_sdk_version()
        min_sdk = int(min_sdk_raw) if min_sdk_raw is not None else 24
    except Exception:
        min_sdk = 24
    try:
        target_sdk_raw = apk.get_target_sdk_version()
        target_sdk = int(target_sdk_raw) if target_sdk_raw is not None else 33
    except Exception:
        target_sdk = 33

    return {
        "app_name": app_name,
        "package_name": package_name,
        "permissions": permissions,
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
    }


def _parse_dumpsys_package(package_name: str, device_serial: str) -> dict[str, Any] | None:
    try:
        output = _run(
            ["adb", "-s", device_serial, "shell", "dumpsys", "package", package_name]
        )
    except Exception:
        return None

    min_sdk = None
    target_sdk = None
    permissions: list[str] = []

    for line in output.splitlines():
        stripped = line.strip()

        target_match = re.search(r"targetSdk(?:Version)?[=\s:]+(\d+)", stripped)
        if target_match:
            target_sdk = int(target_match.group(1))

        min_match = re.search(r"minSdk(?:Version)?[=\s:]+(\d+)", stripped)
        if min_match:
            min_sdk = int(min_match.group(1))

        # Common dumpsys pattern: android.permission.XYZ: granted=true
        perm_match = re.match(r"^(android\.permission\.[A-Z0-9_]+)", stripped)
        if perm_match:
            permissions.append(perm_match.group(1))

    permissions = list(dict.fromkeys(permissions))
    network = _extract_network_indicators_from_text(output)

    if min_sdk is None and target_sdk is None and not permissions and not network["urls"]:
        return None

    return {
        "permissions": permissions,
        "min_sdk": min_sdk if min_sdk is not None else 24,
        "target_sdk": target_sdk if target_sdk is not None else 33,
        "urls": network["urls"],
        "ips": network["ips"],
    }


def extract_from_apk(apk_path: Path) -> dict[str, Any]:
    if not apk_path.exists():
        raise FileNotFoundError(f"APK not found: {apk_path}")
    if apk_path.suffix.lower() != ".apk":
        raise ValueError(f"Not an APK file: {apk_path}")

    parsed = _parse_androguard_apk(apk_path)
    if parsed is not None:
        parsed["extraction_mode"] = "androguard"
    else:
        parsed = _parse_aapt_badging(apk_path)

    if parsed is None:
        package_name = apk_path.stem
        parsed = {
            "app_name": package_name,
            "package_name": package_name,
            "extraction_mode": "heuristic",
            **_mock_signals_from_name(package_name),
        }
    else:
        parsed.setdefault("extraction_mode", "aapt")
        if not parsed.get("permissions"):
            # Fallback to basic inferred permissions if badging output is sparse.
            parsed["permissions"] = _mock_signals_from_name(
                parsed["package_name"]
            )["permissions"]

    network = _extract_network_indicators_from_apk(apk_path)
    if network["urls"]:
        parsed["urls"] = network["urls"]
    else:
        parsed.setdefault("urls", [])
    if network["ips"]:
        parsed["ips"] = network["ips"]
    else:
        parsed.setdefault("ips", [])

    return {
        "source": str(apk_path),
        **parsed,
    }


def extract_from_adb(
    max_apps: int = 100,
    device_serial: str | None = None,
    include_system_apps: bool = False,
) -> list[dict[str, Any]]:
    serial = device_serial or get_primary_adb_device_serial()
    pm_cmd = ["adb", "-s", serial, "shell", "pm", "list", "packages"]
    if not include_system_apps:
        pm_cmd.append("-3")
    try:
        raw = _run(pm_cmd)
    except FileNotFoundError as exc:
        raise RuntimeError("ADB not found in PATH.") from exc
    except subprocess.CalledProcessError as exc:
        stderr = (exc.stderr or "").strip()
        if "device" in stderr.lower():
            raise RuntimeError("No Android device available via ADB.") from exc
        raise RuntimeError(f"ADB command failed: {stderr or exc}") from exc

    packages = []
    for line in raw.splitlines():
        match = re.match(r"^package:(?P<name>[a-zA-Z0-9._]+)$", line.strip())
        if not match:
            continue
        packages.append(match.group("name"))
        if len(packages) >= max_apps:
            break

    if not packages:
        raise RuntimeError("No packages found from ADB.")

    extracted: list[dict[str, Any]] = []
    for pkg in packages:
        parsed = _parse_dumpsys_package(pkg, serial)
        if parsed is None:
            parsed = _mock_signals_from_name(pkg)
            extraction_mode = "heuristic"
        else:
            fallback = _mock_signals_from_name(pkg)
            if not parsed.get("permissions"):
                parsed["permissions"] = fallback["permissions"]
            parsed.setdefault("urls", [])
            parsed.setdefault("ips", [])
            extraction_mode = "dumpsys"
        extracted.append(
            {
                "app_name": pkg.split(".")[-1],
                "package_name": pkg,
                "source": "adb",
                "device_serial": serial,
                "extraction_mode": extraction_mode,
                **parsed,
            }
        )
    return extracted
