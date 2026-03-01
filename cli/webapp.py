#!/usr/bin/env python3
"""Flask web app for running scans and viewing reports."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import Flask, redirect, render_template, request, send_from_directory, url_for

from extractor import get_primary_adb_device_serial
from scanner import ScanOptions, load_env_files, run_scan

APP_ROOT = Path(__file__).parent
PROJECT_ROOT = APP_ROOT.parent
REPORTS_DIR = PROJECT_ROOT / "reports"

app = Flask(__name__, template_folder=str(APP_ROOT / "templates"))


def _safe_name(stem: str) -> str:
    return "".join(ch if ch.isalnum() or ch in ("-", "_") else "-" for ch in stem)


def _report_paths(report_id: str) -> tuple[Path, Path]:
    return REPORTS_DIR / f"{report_id}.json", REPORTS_DIR / f"{report_id}.html"


def _current_device_serial() -> str | None:
    try:
        return get_primary_adb_device_serial()
    except Exception:
        return None


def _list_reports(limit: int = 20, device_serial: str | None = None) -> list[dict[str, Any]]:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    entries: list[dict[str, Any]] = []
    for json_file in sorted(REPORTS_DIR.glob("*.json"), reverse=True):
        report_id = json_file.stem
        html_file = REPORTS_DIR / f"{report_id}.html"
        try:
            payload = json.loads(json_file.read_text(encoding="utf-8"))
            scanned = int(payload.get("scanned_apps", 0))
            meta = payload.get("meta", {}) if isinstance(payload, dict) else {}
            source = str(meta.get("source", "unknown"))
            report_serial = meta.get("device_serial")
        except Exception:
            scanned = 0
            source = "unknown"
            report_serial = None

        if source != "adb":
            continue
        if not device_serial or report_serial != device_serial:
            continue
        entries.append(
            {
                "id": report_id,
                "json_exists": True,
                "html_exists": html_file.exists(),
                "scanned_apps": scanned,
                "source": source,
                "device_serial": report_serial or "-",
                "updated_at": datetime.fromtimestamp(
                    json_file.stat().st_mtime, tz=timezone.utc
                ).strftime("%Y-%m-%d %H:%M:%S UTC"),
            }
        )
        if len(entries) >= limit:
            break
    return entries


@app.get("/")
def index():
    device_serial = _current_device_serial()
    return render_template(
        "dashboard.j2",
        reports=_list_reports(device_serial=device_serial),
        error=None,
        device_serial=device_serial,
    )


@app.post("/scan")
def run_scan_route():
    load_env_files()
    source = request.form.get("source", "adb")
    max_apps = int(request.form.get("max_apps", "30") or 30)
    ai_insights = request.form.get("ai_insights") == "on"
    include_system_apps = request.form.get("include_system_apps") == "on"
    apk_path_raw = (request.form.get("apk_path") or "").strip()
    apk_dir_raw = (request.form.get("apk_dir") or "").strip()

    ts = datetime.now(tz=timezone.utc).strftime("%Y%m%d-%H%M%S")
    suffix = _safe_name(source)
    report_id = f"web-{ts}-{suffix}"
    json_out, html_out = _report_paths(report_id)

    options = ScanOptions(
        scan_all=source == "adb",
        apk=Path(apk_path_raw) if source == "apk" and apk_path_raw else None,
        apk_dir=Path(apk_dir_raw) if source == "apkdir" and apk_dir_raw else None,
        max_apps=max_apps,
        ai_insights=ai_insights,
        include_system_apps=include_system_apps,
        json_out=json_out,
        html_out=html_out,
    )

    try:
        run_scan(options)
    except Exception as exc:
        device_serial = _current_device_serial()
        return render_template(
            "dashboard.j2",
            reports=_list_reports(device_serial=device_serial),
            error=str(exc),
            device_serial=device_serial,
        )
    return redirect(url_for("view_report", report_id=report_id))


@app.get("/reports/<report_id>")
def view_report(report_id: str):
    json_path, html_path = _report_paths(report_id)
    if not json_path.exists():
        return redirect(url_for("index"))

    payload = json.loads(json_path.read_text(encoding="utf-8"))
    return render_template(
        "report_page.j2",
        payload=payload,
        report_id=report_id,
        html_download=url_for("raw_report_file", filename=html_path.name),
        json_download=url_for("raw_report_file", filename=json_path.name),
    )


@app.get("/raw/<path:filename>")
def raw_report_file(filename: str):
    return send_from_directory(REPORTS_DIR, filename, as_attachment=False)


if __name__ == "__main__":
    load_env_files()
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    app.run(host="127.0.0.1", port=8000, debug=False)
