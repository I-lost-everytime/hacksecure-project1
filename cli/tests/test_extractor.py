from __future__ import annotations

import subprocess
from pathlib import Path

import extractor


def test_extract_network_indicators_from_text_filters_invalid_ips() -> None:
    text = """
    connect http://one.example/path and https://two.example
    candidate ips 10.0.0.1 255.255.255.255 999.2.3.4
    """
    parsed = extractor._extract_network_indicators_from_text(text)

    assert "http://one.example/path" in parsed["urls"]
    assert "https://two.example" in parsed["urls"]
    assert "10.0.0.1" in parsed["ips"]
    assert "255.255.255.255" in parsed["ips"]
    assert "999.2.3.4" not in parsed["ips"]


def test_parse_dumpsys_package_parses_sdk_permissions_and_network(
    monkeypatch,
) -> None:
    output = """
      targetSdk=31
      minSdk=23
      android.permission.CAMERA: granted=true
      android.permission.INTERNET: granted=true
      endpoint=http://example.internal/api
      host=192.168.1.4
    """

    monkeypatch.setattr(extractor, "_run", lambda _cmd: output)
    parsed = extractor._parse_dumpsys_package("com.example.app", "SER123")

    assert parsed is not None
    assert parsed["target_sdk"] == 31
    assert parsed["min_sdk"] == 23
    assert "android.permission.CAMERA" in parsed["permissions"]
    assert "android.permission.INTERNET" in parsed["permissions"]
    assert "http://example.internal/api" in parsed["urls"]
    assert "192.168.1.4" in parsed["ips"]


def test_parse_dumpsys_package_returns_none_on_command_error(monkeypatch) -> None:
    def raiser(_cmd: list[str]) -> str:
        raise subprocess.CalledProcessError(returncode=1, cmd=["adb"])

    monkeypatch.setattr(extractor, "_run", raiser)
    assert extractor._parse_dumpsys_package("com.example.app", "SER123") is None


def test_extract_from_apk_placeholder_uses_heuristic(tmp_path: Path) -> None:
    apk = tmp_path / "social-legacy-http.apk"
    apk.write_text("not-a-real-apk", encoding="utf-8")

    parsed = extractor.extract_from_apk(apk)

    assert parsed["extraction_mode"] == "heuristic"
    assert parsed["package_name"] == "social-legacy-http"
    assert parsed["min_sdk"] == 19
    assert parsed["target_sdk"] == 28
    assert "http://example.test/api" in parsed["urls"]


def test_extract_from_adb_uses_dumpsys_when_available(monkeypatch) -> None:
    def fake_run(cmd: list[str]) -> str:
        if cmd[:8] == ["adb", "-s", "SER123", "shell", "pm", "list", "packages", "-3"]:
            return "package:com.example.one\npackage:com.example.two\n"
        raise AssertionError(f"Unexpected command: {cmd}")

    def fake_parse(package_name: str, device_serial: str):
        assert device_serial == "SER123"
        if package_name == "com.example.one":
            return {
                "permissions": ["android.permission.CAMERA"],
                "min_sdk": 23,
                "target_sdk": 31,
                "urls": [],
                "ips": [],
            }
        return None

    monkeypatch.setattr(extractor, "_run", fake_run)
    monkeypatch.setattr(extractor, "_parse_dumpsys_package", fake_parse)

    parsed = extractor.extract_from_adb(max_apps=2, device_serial="SER123")

    assert len(parsed) == 2
    first, second = parsed
    assert first["package_name"] == "com.example.one"
    assert first["device_serial"] == "SER123"
    assert first["extraction_mode"] == "dumpsys"
    assert first["permissions"] == ["android.permission.CAMERA"]
    assert second["package_name"] == "com.example.two"
    assert second["extraction_mode"] == "heuristic"
    assert "android.permission.INTERNET" in second["permissions"]


def test_extract_from_adb_include_system_apps_uses_full_package_list(monkeypatch) -> None:
    seen_cmds: list[list[str]] = []

    def fake_run(cmd: list[str]) -> str:
        seen_cmds.append(cmd)
        return "package:com.android.settings\n"

    monkeypatch.setattr(extractor, "_run", fake_run)
    monkeypatch.setattr(extractor, "_parse_dumpsys_package", lambda _pkg, _serial: None)

    parsed = extractor.extract_from_adb(
        max_apps=1,
        device_serial="SER123",
        include_system_apps=True,
    )

    assert parsed[0]["package_name"] == "com.android.settings"
    assert ["adb", "-s", "SER123", "shell", "pm", "list", "packages"] in seen_cmds


def test_parse_androguard_apk_with_fake_class(tmp_path: Path) -> None:
    apk = tmp_path / "fake.apk"
    apk.write_text("placeholder", encoding="utf-8")

    class FakeAPK:
        def __init__(self, _path: str) -> None:
            pass

        def get_package(self) -> str:
            return "com.example.real"

        def get_app_name(self) -> str:
            return "Real App"

        def get_permissions(self) -> list[str]:
            return ["android.permission.CAMERA", "android.permission.INTERNET"]

        def get_min_sdk_version(self) -> str:
            return "21"

        def get_target_sdk_version(self) -> str:
            return "34"

    parsed = extractor._parse_androguard_apk(apk, apk_cls=FakeAPK)

    assert parsed is not None
    assert parsed["package_name"] == "com.example.real"
    assert parsed["app_name"] == "Real App"
    assert parsed["permissions"] == [
        "android.permission.CAMERA",
        "android.permission.INTERNET",
    ]
    assert parsed["min_sdk"] == 21
    assert parsed["target_sdk"] == 34


def test_extract_from_apk_prefers_androguard(monkeypatch, tmp_path: Path) -> None:
    apk = tmp_path / "demo.apk"
    apk.write_text("placeholder", encoding="utf-8")

    monkeypatch.setattr(
        extractor,
        "_parse_androguard_apk",
        lambda _apk_path: {
            "app_name": "Demo",
            "package_name": "com.example.demo",
            "permissions": ["android.permission.INTERNET"],
            "min_sdk": 24,
            "target_sdk": 34,
        },
    )
    monkeypatch.setattr(extractor, "_parse_aapt_badging", lambda _apk_path: None)
    monkeypatch.setattr(
        extractor, "_extract_network_indicators_from_apk", lambda _apk_path: {"urls": [], "ips": []}
    )

    parsed = extractor.extract_from_apk(apk)

    assert parsed["extraction_mode"] == "androguard"
    assert parsed["package_name"] == "com.example.demo"
