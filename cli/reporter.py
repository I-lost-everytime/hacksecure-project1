"""Report rendering for terminal and HTML outputs."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

TEMPLATE_PATH = Path(__file__).parent / "templates" / "report.html.j2"


def build_terminal_summary(
    payload: dict[str, Any], json_out: Path, html_out: Path
) -> str:
    results = payload["results"]
    counts = Counter(item["severity"] for item in results)
    mode_counts = Counter(item.get("extraction_mode", "unknown") for item in results)
    top = results[0] if results else None
    lines = [
        f"Scanned apps: {payload['scanned_apps']}",
        (
            f"Critical: {counts.get('Critical', 0)} | High: {counts.get('High', 0)} | "
            f"Moderate: {counts.get('Moderate', 0)} | Low: {counts.get('Low', 0)}"
        ),
    ]
    if top is not None:
        lines.append(
            f"Top risky app: {top['package_name']} "
            f"(Risk: {top['risk_score']}, {top['severity']})"
        )
    lines.append(
        "Extraction modes: "
        + ", ".join(f"{mode}={count}" for mode, count in sorted(mode_counts.items()))
    )
    lines.append(f"Reports written: {json_out}, {html_out}")
    return "\n".join(lines)


def _fallback_html(payload: dict[str, Any]) -> str:
    rows = []
    for item in payload["results"]:
        findings = ", ".join(f["signal"] for f in item["findings"]) or "none"
        rows.append(
            "<tr>"
            f"<td>{item['app_name']}</td>"
            f"<td>{item['package_name']}</td>"
            f"<td>{item.get('extraction_mode', 'unknown')}</td>"
            f"<td>{item['risk_score']}</td>"
            f"<td>{item['severity']}</td>"
            f"<td>{findings}</td>"
            f"<td>{item.get('ai_summary', '')}</td>"
            "</tr>"
        )
    table_rows = "\n".join(rows)
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Mobile Vulnerability Scanner Report</title>
</head>
<body>
  <h1>Mobile Vulnerability Scanner Report</h1>
  <p>Scanned apps: {payload['scanned_apps']}</p>
  <table border="1" cellpadding="6" cellspacing="0">
    <thead>
      <tr>
        <th>App</th>
        <th>Package</th>
        <th>Extraction</th>
        <th>Risk Score</th>
        <th>Severity</th>
        <th>Findings</th>
        <th>AI Summary</th>
      </tr>
    </thead>
    <tbody>
      {table_rows}
    </tbody>
  </table>
</body>
</html>"""


def render_html_report(payload: dict[str, Any]) -> str:
    try:
        from jinja2 import Environment, FileSystemLoader, select_autoescape
    except Exception:
        return _fallback_html(payload)

    env = Environment(
        loader=FileSystemLoader(TEMPLATE_PATH.parent),
        autoescape=select_autoescape(["html", "xml"]),
    )
    template = env.get_template(TEMPLATE_PATH.name)
    return template.render(payload=payload)
