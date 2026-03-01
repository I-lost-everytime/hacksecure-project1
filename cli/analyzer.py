"""Risk scoring logic for extracted app signals."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


RULES_PATH = Path(__file__).parent / "rules" / "permissions.json"
SDK_PATH = Path(__file__).parent / "rules" / "sdk_versions.json"


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _severity(score: int) -> str:
    if score <= 25:
        return "Low"
    if score <= 50:
        return "Moderate"
    if score <= 75:
        return "High"
    return "Critical"


def analyze_app(app: dict[str, Any]) -> dict[str, Any]:
    permission_rules = _load_json(RULES_PATH)
    sdk_rules = _load_json(SDK_PATH)
    permission_weights: dict[str, int] = permission_rules["weights"]

    permission_score = 0
    triggered: list[dict[str, Any]] = []
    for perm in app.get("permissions", []):
        pts = permission_weights.get(perm, 0)
        if pts <= 0:
            continue
        permission_score += pts
        triggered.append({"type": "permission", "signal": perm, "points": pts})
    permission_score = min(permission_score, 40)

    sdk_score = 0
    min_sdk = int(app.get("min_sdk", 0))
    target_sdk = int(app.get("target_sdk", 0))
    if min_sdk < int(sdk_rules["minimum_safe_min_sdk"]):
        pts = int(sdk_rules["min_sdk_penalty"])
        sdk_score += pts
        triggered.append({"type": "sdk", "signal": f"min_sdk={min_sdk}", "points": pts})
    if target_sdk < int(sdk_rules["minimum_safe_target_sdk"]):
        pts = int(sdk_rules["target_sdk_penalty"])
        sdk_score += pts
        triggered.append(
            {"type": "sdk", "signal": f"target_sdk={target_sdk}", "points": pts}
        )
    sdk_score = min(sdk_score, 30)

    network_score = 0
    urls = app.get("urls", [])
    ips = app.get("ips", [])
    if any(url.startswith("http://") for url in urls):
        network_score += 10
        triggered.append({"type": "network", "signal": "http_url_detected", "points": 10})
    if ips:
        network_score += 10
        triggered.append({"type": "network", "signal": "hardcoded_ip_detected", "points": 10})
    network_score = min(network_score, 20)

    combo_score = 0
    permissions = set(app.get("permissions", []))
    has_camera = "android.permission.CAMERA" in permissions
    has_internet = "android.permission.INTERNET" in permissions
    has_https = any(url.startswith("https://") for url in urls)
    if has_camera and has_internet and not has_https:
        combo_score += 10
        triggered.append(
            {
                "type": "combo",
                "signal": "camera_internet_without_https",
                "points": 10,
            }
        )
    combo_score = min(combo_score, 10)

    total = min(permission_score + sdk_score + network_score + combo_score, 100)
    return {
        "app_name": app.get("app_name"),
        "package_name": app.get("package_name"),
        "source": app.get("source"),
        "extraction_mode": app.get("extraction_mode", "unknown"),
        "risk_score": total,
        "severity": _severity(total),
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
        "permissions": app.get("permissions", []),
        "urls": urls,
        "ips": ips,
        "findings": triggered,
    }
