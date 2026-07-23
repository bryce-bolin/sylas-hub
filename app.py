"""Single-process entry point for the Sylas Hub application.

Run with ``python app.py``. The React bundle is rebuilt when its source or
build-time environment changes, then FastAPI serves both the UI and API routes.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from hashlib import sha256
from pathlib import Path
from typing import Iterable

import uvicorn

from backend.main import create_app


PROJECT_ROOT = Path(__file__).resolve().parent
DIST_DIRECTORY = PROJECT_ROOT / "dist"
DIST_INDEX = DIST_DIRECTORY / "index.html"
FRONTEND_BUILD_STAMP = DIST_DIRECTORY / ".build-fingerprint"

FRONTEND_CONFIG_FILES = (
    "index.html",
    "package.json",
    "package-lock.json",
    "vite.config.ts",
    "tsconfig.json",
    "tsconfig.app.json",
    "tsconfig.node.json",
)
VITE_ENVIRONMENT_FILES = (
    ".env",
    ".env.local",
    ".env.production",
    ".env.production.local",
)


def frontend_source_files() -> Iterable[Path]:
    """Yield files that should trigger a new frontend production build."""

    for relative_path in (*FRONTEND_CONFIG_FILES, *VITE_ENVIRONMENT_FILES):
        path = PROJECT_ROOT / relative_path
        if path.is_file():
            yield path

    for directory_name in ("public", "src"):
        source_directory = PROJECT_ROOT / directory_name
        if source_directory.is_dir():
            yield from sorted(
                (path for path in source_directory.rglob("*") if path.is_file()),
                key=lambda path: path.as_posix(),
            )


def frontend_build_fingerprint() -> str:
    """Hash known inputs that can affect the browser bundle.

    File timestamps alone are unreliable after copying or checking out a project.
    Vite exposes ``VITE_*`` values to browser code at build time, so their values
    are included in the digest without writing them to disk.
    """

    digest = sha256()
    for path in frontend_source_files():
        relative_path = path.relative_to(PROJECT_ROOT).as_posix()
        digest.update(b"file\0")
        digest.update(relative_path.encode("utf-8"))
        digest.update(b"\0")
        with path.open("rb") as source_file:
            for chunk in iter(lambda: source_file.read(64 * 1024), b""):
                digest.update(chunk)
        digest.update(b"\0")

    for name, value in sorted(
        (name, value) for name, value in os.environ.items() if name.startswith("VITE_")
    ):
        digest.update(b"environment\0")
        digest.update(name.encode("utf-8"))
        digest.update(b"\0")
        digest.update(value.encode("utf-8"))
        digest.update(b"\0")

    return digest.hexdigest()


def frontend_build_required(fingerprint: str | None = None) -> bool:
    if not DIST_INDEX.is_file():
        return True

    expected_fingerprint = fingerprint or frontend_build_fingerprint()
    try:
        recorded_fingerprint = FRONTEND_BUILD_STAMP.read_text(encoding="utf-8").strip()
    except OSError:
        # Support a bundle produced directly by ``npm run build``. Once the app
        # starts, ``prepare_frontend`` records a content fingerprint for future
        # checks.
        build_timestamp = DIST_INDEX.stat().st_mtime
        return any(path.stat().st_mtime > build_timestamp for path in frontend_source_files())

    return recorded_fingerprint != expected_fingerprint


def record_frontend_build(fingerprint: str) -> None:
    """Atomically record the inputs used for the current frontend bundle."""

    DIST_DIRECTORY.mkdir(parents=True, exist_ok=True)
    temporary_stamp = FRONTEND_BUILD_STAMP.with_suffix(".tmp")
    temporary_stamp.write_text(f"{fingerprint}\n", encoding="utf-8")
    temporary_stamp.replace(FRONTEND_BUILD_STAMP)


def prepare_frontend() -> None:
    """Build the frontend when needed so FastAPI can serve it directly."""

    fingerprint = frontend_build_fingerprint()
    if not frontend_build_required(fingerprint):
        if not FRONTEND_BUILD_STAMP.is_file():
            record_frontend_build(fingerprint)
        return

    if shutil.which("npm") is None:
        raise RuntimeError(
            "npm is required to build the dashboard. Install Node.js, run "
            "npm install, and start the application again."
        )

    print("Frontend sources changed; building the dashboard…", flush=True)
    subprocess.run(
        ["npm", "run", "build"],
        cwd=PROJECT_ROOT,
        check=True,
    )

    if not DIST_INDEX.is_file():
        raise RuntimeError("The frontend build completed without creating dist/index.html.")

    record_frontend_build(fingerprint)


def runtime_port() -> int:
    value = os.environ.get("PORT", "8000")
    try:
        port = int(value)
    except ValueError as error:
        raise RuntimeError(f"PORT must be an integer, received {value!r}.") from error

    if not 1 <= port <= 65_535:
        raise RuntimeError(f"PORT must be between 1 and 65535, received {value!r}.")

    return port


def runtime_host() -> str:
    """Return the explicitly configured host, defaulting to local-only access."""

    host = os.environ.get("HOST", "127.0.0.1").strip()
    if not host:
        raise RuntimeError("HOST must not be empty.")
    return host


# Conventional ASGI export for environments that build assets before importing.
app = create_app()


def main() -> None:
    prepare_frontend()
    runtime_app = create_app(static_directory=DIST_DIRECTORY)
    uvicorn.run(
        runtime_app,
        host=runtime_host(),
        port=runtime_port(),
        # OAuth callbacks carry short-lived authorization codes and state in
        # their query strings. Uvicorn's access log would otherwise persist the
        # complete request target.
        access_log=False,
    )


if __name__ == "__main__":
    main()
