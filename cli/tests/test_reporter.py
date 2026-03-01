from __future__ import annotations

from reporter import build_terminal_summary, render_html_report


def _sample_payload() -> dict:
    return {
        "scanned_apps": 2,
        "results": [
            {
                "app_name": "Alpha",
                "package_name": "com.example.alpha",
                "extraction_mode": "dumpsys",
                "risk_score": 88,
                "severity": "Critical",
                "findings": [{"signal": "http_url_detected"}],
                "ai_summary": "This app is risky because of cleartext traffic.",
            },
            {
                "app_name": "Beta",
                "package_name": "com.example.beta",
                "extraction_mode": "androguard",
                "risk_score": 12,
                "severity": "Low",
                "findings": [],
                "ai_summary": "Low risk overall.",
            },
        ],
    }


def test_terminal_summary_includes_mode_breakdown(tmp_path) -> None:
    payload = _sample_payload()
    summary = build_terminal_summary(
        payload, tmp_path / "scan.json", tmp_path / "scan.html"
    )

    assert "Scanned apps: 2" in summary
    assert "Critical: 1" in summary
    assert "Low: 1" in summary
    assert "Extraction modes:" in summary
    assert "androguard=1" in summary
    assert "dumpsys=1" in summary


def test_render_html_report_contains_table_data() -> None:
    payload = _sample_payload()
    html = render_html_report(payload)

    assert "<!doctype html>" in html.lower()
    assert "Mobile Vulnerability Scanner Report" in html
    assert "com.example.alpha" in html
    assert "http_url_detected" in html
    assert "AI Summary" in html
    assert "This app is risky because of cleartext traffic." in html
