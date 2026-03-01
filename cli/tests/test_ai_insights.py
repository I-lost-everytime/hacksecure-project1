from __future__ import annotations

import ai_insights


def _sample_result() -> dict:
    return {
        "package_name": "com.example.alpha",
        "severity": "High",
        "risk_score": 74,
        "findings": [{"signal": "http_url_detected"}],
    }


def test_generate_ai_summary_without_key_returns_static(monkeypatch) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    summary = ai_insights.generate_ai_summary(_sample_result())
    assert "Risk level is High" in summary
    assert "Primary signals: http_url_detected" in summary


def test_generate_ai_summary_with_key_uses_requester(monkeypatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")

    class FakeResponse:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict:
            return {
                "choices": [
                    {"message": {"content": "AI generated recommendation text."}}
                ]
            }

    def fake_post(_url, headers=None, json=None, timeout=None):
        assert headers is not None
        assert "Authorization" in headers
        assert json["model"]
        assert timeout == 12
        return FakeResponse()

    summary = ai_insights.generate_ai_summary(_sample_result(), requester=fake_post)
    assert summary == "AI generated recommendation text."


def test_generate_ai_summary_falls_back_on_request_error(monkeypatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")

    def fake_post(_url, headers=None, json=None, timeout=None):
        raise RuntimeError("network failure")

    summary = ai_insights.generate_ai_summary(_sample_result(), requester=fake_post)
    assert "Risk level is High" in summary


def test_enrich_results_with_ai_disabled_adds_static_summary() -> None:
    out = ai_insights.enrich_results_with_ai([_sample_result()], enabled=False)
    assert len(out) == 1
    assert "ai_summary" in out[0]
    assert "Risk level is High" in out[0]["ai_summary"]

