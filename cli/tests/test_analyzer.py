from __future__ import annotations

from analyzer import analyze_app


def test_analyze_app_low_risk_defaults() -> None:
    result = analyze_app(
        {
            "app_name": "safe-app",
            "package_name": "com.example.safe",
            "source": "apk",
            "permissions": ["android.permission.INTERNET"],
            "min_sdk": 24,
            "target_sdk": 33,
            "urls": ["https://example.com"],
            "ips": [],
        }
    )

    assert result["risk_score"] == 0
    assert result["severity"] == "Low"
    assert result["findings"] == []


def test_analyze_app_caps_and_combo_to_critical() -> None:
    result = analyze_app(
        {
            "app_name": "risky-app",
            "package_name": "com.example.risky",
            "source": "apk",
            "permissions": [
                "android.permission.READ_SMS",
                "android.permission.SEND_SMS",
                "android.permission.READ_CONTACTS",
                "android.permission.CAMERA",
                "android.permission.RECORD_AUDIO",
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.READ_CALL_LOG",
                "android.permission.INTERNET",
            ],
            "min_sdk": 19,
            "target_sdk": 28,
            "urls": ["http://bad.example/api"],
            "ips": ["10.0.0.1"],
        }
    )

    assert result["risk_score"] == 100
    assert result["severity"] == "Critical"
    signals = {finding["signal"] for finding in result["findings"]}
    assert "camera_internet_without_https" in signals
    assert "min_sdk=19" in signals
    assert "target_sdk=28" in signals
    assert "http_url_detected" in signals
    assert "hardcoded_ip_detected" in signals

