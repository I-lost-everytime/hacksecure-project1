#!/usr/bin/env python3
"""CLI entry point for the mobile vulnerability scanner MVP."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ai_insights import enrich_results_with_ai
from analyzer import analyze_app
from extractor import extract_from_adb, extract_from_apk, get_primary_adb_device_serial
from reporter import build_terminal_summary, render_html_report


def load_env_files() -> None:
    """Load .env from project root/current dir when python-dotenv is available."""
    try:
        from dotenv import load_dotenv
    except Exception:
        return

    project_root = Path(__file__).resolve().parents[1]
    load_dotenv(project_root / ".env", override=False)
    load_dotenv(Path.cwd() / ".env", override=False)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Scan Android apps for basic security risk signals."
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--scan-all",
        action="store_true",
        help="Scan installed apps via ADB (requires connected Android device).",
    )
    source.add_argument(
        "--apk",
        type=Path,
        help="Scan one local APK file.",
    )
    source.add_argument(
        "--apk-dir",
        type=Path,
        help="Scan all APK files in a local directory.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=Path("reports/scan.json"),
        help="Path to write JSON report.",
    )
    parser.add_argument(
        "--html-out",
        type=Path,
        default=Path("reports/scan.html"),
        help="Path to write HTML report.",
    )
    parser.add_argument(
        "--max-apps",
        type=int,
        default=100,
        help="Max apps to scan in ADB mode.",
    )
    parser.add_argument(
        "--ai-insights",
        action="store_true",
        help="Generate AI summaries (uses OPENAI_API_KEY if set).",
    )
    parser.add_argument(
        "--include-system-apps",
        action="store_true",
        help="Include preinstalled/system apps in ADB scans.",
    )
    return parser.parse_args()


def ensure_parent(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)


@dataclass
class ScanOptions:
    scan_all: bool = False
    apk: Path | None = None
    apk_dir: Path | None = None
    max_apps: int = 100
    ai_insights: bool = False
    include_system_apps: bool = False
    json_out: Path = Path("reports/scan.json")
    html_out: Path = Path("reports/scan.html")


def run_scan(options: ScanOptions) -> dict[str, Any]:
    device_serial: str | None = None
    if options.scan_all:
        device_serial = get_primary_adb_device_serial()
        extracted = extract_from_adb(
            max_apps=options.max_apps,
            device_serial=device_serial,
            include_system_apps=options.include_system_apps,
        )
    elif options.apk is not None:
        extracted = [extract_from_apk(options.apk)]
    elif options.apk_dir is not None:
        apk_paths = sorted(options.apk_dir.glob("*.apk"))
        if not apk_paths:
            raise ValueError(f"No APK files found in: {options.apk_dir}")
        extracted = [extract_from_apk(path) for path in apk_paths]
    else:
        raise ValueError("No scan source selected.")

    analyzed = [analyze_app(app) for app in extracted]
    analyzed.sort(key=lambda item: item["risk_score"], reverse=True)
    analyzed = enrich_results_with_ai(analyzed, enabled=options.ai_insights)

    source = "adb" if options.scan_all else ("apk" if options.apk is not None else "apkdir")
    json_payload = {
        "meta": {
            "source": source,
            "device_serial": device_serial,
            "include_system_apps": options.include_system_apps,
        },
        "scanned_apps": len(analyzed),
        "results": analyzed,
    }
    ensure_parent(options.json_out)
    options.json_out.write_text(json.dumps(json_payload, indent=2), encoding="utf-8")
    ensure_parent(options.html_out)
    options.html_out.write_text(render_html_report(json_payload), encoding="utf-8")
    return json_payload


def main() -> int:
    load_env_files()
    args = parse_args()
    options = ScanOptions(
        scan_all=args.scan_all,
        apk=args.apk,
        apk_dir=args.apk_dir,
        max_apps=args.max_apps,
        ai_insights=args.ai_insights,
        include_system_apps=args.include_system_apps,
        json_out=args.json_out,
        html_out=args.html_out,
    )

    try:
        json_payload = run_scan(options)
    except Exception as exc:  # pragma: no cover - top-level UX handling
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(build_terminal_summary(json_payload, options.json_out, options.html_out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
