from pathlib import Path
from typing import Any

import pytest

import app as app_entrypoint


def configure_frontend_paths(monkeypatch: pytest.MonkeyPatch, project_root: Path) -> None:
    dist_directory = project_root / "dist"
    monkeypatch.setattr(app_entrypoint, "PROJECT_ROOT", project_root)
    monkeypatch.setattr(app_entrypoint, "DIST_DIRECTORY", dist_directory)
    monkeypatch.setattr(app_entrypoint, "DIST_INDEX", dist_directory / "index.html")
    monkeypatch.setattr(
        app_entrypoint,
        "FRONTEND_BUILD_STAMP",
        dist_directory / ".build-fingerprint",
    )


def write_frontend_sources(project_root: Path) -> None:
    (project_root / "src").mkdir()
    (project_root / "public").mkdir()
    (project_root / "index.html").write_text("<div id='root'></div>", encoding="utf-8")
    (project_root / "package.json").write_text('{"scripts": {}}', encoding="utf-8")
    (project_root / "src" / "main.tsx").write_text("export {}", encoding="utf-8")
    (project_root / "public" / "favicon.svg").write_text("<svg />", encoding="utf-8")


def test_frontend_fingerprint_tracks_sources_public_assets_and_vite_environment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    configure_frontend_paths(monkeypatch, tmp_path)
    write_frontend_sources(tmp_path)
    monkeypatch.delenv("VITE_API_BASE_URL", raising=False)

    initial = app_entrypoint.frontend_build_fingerprint()
    (tmp_path / "public" / "favicon.svg").write_text("<svg>changed</svg>", encoding="utf-8")
    public_changed = app_entrypoint.frontend_build_fingerprint()
    monkeypatch.setenv("VITE_API_BASE_URL", "https://api.example.test")
    environment_changed = app_entrypoint.frontend_build_fingerprint()

    assert public_changed != initial
    assert environment_changed != public_changed


def test_prepare_frontend_rebuilds_changed_inputs_and_records_them(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    configure_frontend_paths(monkeypatch, tmp_path)
    write_frontend_sources(tmp_path)
    monkeypatch.setattr(app_entrypoint.shutil, "which", lambda executable: "/usr/bin/npm")
    build_calls: list[tuple[list[str], dict[str, Any]]] = []

    def fake_run(command: list[str], **kwargs: Any) -> None:
        build_calls.append((command, kwargs))
        app_entrypoint.DIST_DIRECTORY.mkdir(exist_ok=True)
        app_entrypoint.DIST_INDEX.write_text("<!doctype html>", encoding="utf-8")

    monkeypatch.setattr(app_entrypoint.subprocess, "run", fake_run)

    app_entrypoint.prepare_frontend()
    app_entrypoint.prepare_frontend()
    (tmp_path / "src" / "main.tsx").write_text("export const changed = true", encoding="utf-8")
    app_entrypoint.prepare_frontend()
    app_entrypoint.prepare_frontend()

    assert build_calls == [
        (["npm", "run", "build"], {"cwd": tmp_path, "check": True}),
        (["npm", "run", "build"], {"cwd": tmp_path, "check": True}),
    ]
    assert app_entrypoint.FRONTEND_BUILD_STAMP.read_text(encoding="utf-8").strip() == (
        app_entrypoint.frontend_build_fingerprint()
    )


def test_prepare_frontend_requires_npm_when_bundle_is_missing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    configure_frontend_paths(monkeypatch, tmp_path)
    write_frontend_sources(tmp_path)
    monkeypatch.setattr(app_entrypoint.shutil, "which", lambda executable: None)

    with pytest.raises(RuntimeError, match="npm is required"):
        app_entrypoint.prepare_frontend()


@pytest.mark.parametrize("value", ["", "not-a-number"])
def test_runtime_port_rejects_non_integer_values(
    value: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PORT", value)

    with pytest.raises(RuntimeError, match="PORT must be an integer"):
        app_entrypoint.runtime_port()


@pytest.mark.parametrize("value", ["0", "-1", "65536"])
def test_runtime_port_rejects_values_outside_tcp_range(
    value: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PORT", value)

    with pytest.raises(RuntimeError, match="PORT must be between 1 and 65535"):
        app_entrypoint.runtime_port()


def test_runtime_port_uses_default_and_valid_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PORT", raising=False)
    assert app_entrypoint.runtime_port() == 8000

    monkeypatch.setenv("PORT", "4312")
    assert app_entrypoint.runtime_port() == 4312


def test_runtime_host_defaults_to_loopback_and_accepts_an_explicit_override(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("HOST", raising=False)
    assert app_entrypoint.runtime_host() == "127.0.0.1"

    monkeypatch.setenv("HOST", "0.0.0.0")
    assert app_entrypoint.runtime_host() == "0.0.0.0"


def test_runtime_host_rejects_an_empty_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOST", "  ")

    with pytest.raises(RuntimeError, match="HOST must not be empty"):
        app_entrypoint.runtime_host()
