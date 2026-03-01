from __future__ import annotations

import json
from pathlib import Path

import webapp


def test_index_page_loads(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(webapp, "REPORTS_DIR", tmp_path)
    client = webapp.app.test_client()

    response = client.get("/")
    assert response.status_code == 200
    assert b"Mobile Vulnerability Scanner" in response.data


def test_scan_route_redirects_to_report(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(webapp, "REPORTS_DIR", tmp_path)

    def fake_run_scan(options) -> dict:
        payload = {"scanned_apps": 1, "results": []}
        options.json_out.parent.mkdir(parents=True, exist_ok=True)
        options.json_out.write_text(json.dumps(payload), encoding="utf-8")
        options.html_out.write_text("<html></html>", encoding="utf-8")
        return payload

    monkeypatch.setattr(webapp, "run_scan", fake_run_scan)
    client = webapp.app.test_client()

    response = client.post(
        "/scan",
        data={"source": "adb", "max_apps": "5", "ai_insights": "on"},
        follow_redirects=False,
    )
    assert response.status_code in (302, 303)
    assert "/reports/" in response.headers["Location"]


def test_report_page_loads(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(webapp, "REPORTS_DIR", tmp_path)
    report_id = "web-test"
    (tmp_path / f"{report_id}.json").write_text(
        json.dumps(
            {
                "scanned_apps": 1,
                "results": [
                    {
                        "app_name": "alpha",
                        "package_name": "com.example.alpha",
                        "extraction_mode": "heuristic",
                        "risk_score": 10,
                        "severity": "Low",
                        "findings": [],
                        "ai_summary": "ok",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / f"{report_id}.html").write_text("<html></html>", encoding="utf-8")

    client = webapp.app.test_client()
    response = client.get(f"/reports/{report_id}")
    assert response.status_code == 200
    assert b"Scan Report" in response.data
    assert b"com.example.alpha" in response.data

