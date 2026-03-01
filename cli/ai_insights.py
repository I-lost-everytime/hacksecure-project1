"""AI insights integration with graceful fallback."""

from __future__ import annotations

import os
from typing import Any


def _static_summary(app_result: dict[str, Any]) -> str:
    severity = app_result.get("severity", "Unknown")
    score = app_result.get("risk_score", 0)
    findings = [f.get("signal", "unknown") for f in app_result.get("findings", [])]
    top = ", ".join(findings[:3]) if findings else "no major findings"
    return (
        f"Risk level is {severity} (score {score}). "
        f"Primary signals: {top}. "
        "Review permissions and network config before trusting this app."
    )


def _build_prompt(app_result: dict[str, Any]) -> str:
    package_name = app_result.get("package_name", "unknown.package")
    severity = app_result.get("severity", "Unknown")
    score = app_result.get("risk_score", 0)
    findings = [f.get("signal", "unknown") for f in app_result.get("findings", [])]
    findings_text = ", ".join(findings) if findings else "none"
    return (
        "You are a mobile app security reviewer. "
        "Write 2-3 concise sentences with practical user guidance.\n"
        f"Package: {package_name}\n"
        f"Severity: {severity}\n"
        f"Risk Score: {score}\n"
        f"Findings: {findings_text}\n"
        "Output plain text only."
    )


def generate_ai_summary(
    app_result: dict[str, Any],
    requester: Any | None = None,
    timeout_sec: int = 12,
) -> str:
    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        return _static_summary(app_result)

    if requester is None:
        import requests

        requester = requests.post

    endpoint = os.getenv("OPENAI_API_BASE_URL", "https://api.openai.com/v1/chat/completions")
    model = os.getenv("OPENAI_MODEL", "gpt-4o-mini")

    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": "You explain app security findings for end users."},
            {"role": "user", "content": _build_prompt(app_result)},
        ],
        "temperature": 0.2,
        "max_tokens": 180,
    }

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }

    try:
        response = requester(endpoint, headers=headers, json=payload, timeout=timeout_sec)
        response.raise_for_status()
        body = response.json()
        content = (
            body.get("choices", [{}])[0]
            .get("message", {})
            .get("content", "")
            .strip()
        )
        return content or _static_summary(app_result)
    except Exception:
        return _static_summary(app_result)


def enrich_results_with_ai(
    results: list[dict[str, Any]],
    enabled: bool,
    requester: Any | None = None,
) -> list[dict[str, Any]]:
    enriched: list[dict[str, Any]] = []
    for item in results:
        copy = dict(item)
        if enabled:
            copy["ai_summary"] = generate_ai_summary(copy, requester=requester)
        else:
            copy["ai_summary"] = _static_summary(copy)
        enriched.append(copy)
    return enriched
