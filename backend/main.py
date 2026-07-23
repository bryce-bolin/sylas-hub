"""Application factory and ASGI entry point for Sylas Hub."""

from __future__ import annotations

import os
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Callable, List, Mapping, Optional, Union
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .account_service import OwnerAccountService
from .api import router
from .auth_pages import router as auth_pages_router
from .connectors import ConnectorSettings
from .database import Database
from .integration_api import (
    integration_error_response,
    is_oauth_callback_path,
    oauth_callback_failure_redirect,
    register_integration_exception_handlers,
    router as integration_router,
)
from .integrations.auth import SESSION_COOKIE, SessionManager
from .integrations.rate_limit import ActionRateLimiter
from .integrations.service import IntegrationService
from .services import DashboardService, utc_now


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATABASE_PATH = PROJECT_ROOT / "data" / "sylas-hub.sqlite3"


def _environment_number(name: str, default: float, *, integer: bool = False) -> Union[int, float]:
    value = os.environ.get(name)
    if value is None:
        return int(default) if integer else default
    try:
        return int(value) if integer else float(value)
    except ValueError as error:
        kind = "integer" if integer else "number"
        raise RuntimeError(f"{name} must be a {kind}, received {value!r}.") from error


def _system_timezone() -> str:
    configured = os.environ.get("SYLAS_TIMEZONE")
    if configured:
        try:
            ZoneInfo(configured)
        except ZoneInfoNotFoundError as error:
            raise RuntimeError(f"SYLAS_TIMEZONE is not a known IANA timezone: {configured!r}.") from error
        return configured

    tz_environment = os.environ.get("TZ")
    if tz_environment:
        try:
            ZoneInfo(tz_environment)
            return tz_environment
        except ZoneInfoNotFoundError:
            pass

    localtime = Path("/etc/localtime")
    try:
        target = localtime.resolve()
        parts = target.parts
        marker = parts.index("zoneinfo")
        candidate = "/".join(parts[marker + 1 :])
        ZoneInfo(candidate)
        return candidate
    except (OSError, ValueError, ZoneInfoNotFoundError):
        pass

    local_zone = datetime.now().astimezone().tzinfo
    key = getattr(local_zone, "key", None)
    if isinstance(key, str):
        return key
    return "UTC"


def _allowed_origins() -> List[str]:
    raw = os.environ.get("SYLAS_ALLOWED_ORIGINS", "")
    origins = [origin.strip().rstrip("/") for origin in raw.split(",") if origin.strip()]
    for origin in origins:
        try:
            parsed = urlsplit(origin)
            port = parsed.port
        except ValueError as error:
            raise RuntimeError("SYLAS_ALLOWED_ORIGINS contains an invalid origin.") from error
        if (
            origin == "*"
            or parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
            or (port is not None and not 1 <= port <= 65_535)
        ):
            raise RuntimeError(
                "SYLAS_ALLOWED_ORIGINS must contain exact HTTP(S) origins; wildcards, "
                "credentials, paths, queries, and fragments are not allowed."
            )
    return origins


def _allowed_hosts() -> List[str]:
    raw = os.environ.get("SYLAS_ALLOWED_HOSTS")
    if raw is None:
        return ["127.0.0.1", "localhost"]
    hosts = [host.strip().lower() for host in raw.split(",") if host.strip()]
    if not hosts:
        raise RuntimeError("SYLAS_ALLOWED_HOSTS must contain at least one host name.")
    for host in hosts:
        if "://" in host or "/" in host or ":" in host or " " in host:
            raise RuntimeError(
                "SYLAS_ALLOWED_HOSTS accepts host names without a scheme, port, or path."
            )
        if "*" in host and not (
            host == "*" or (host.startswith("*.") and host.count("*") == 1)
        ):
            raise RuntimeError("SYLAS_ALLOWED_HOSTS contains an invalid wildcard pattern.")
    return hosts


def create_app(
    static_directory: Optional[Path] = None,
    *,
    database_path: Optional[Union[Path, str]] = None,
    clock: Callable[[], datetime] = utc_now,
    http_client: Optional[httpx.Client] = None,
    connector_settings: Optional[ConnectorSettings] = None,
    integration_service: Optional[IntegrationService] = None,
    integration_session_manager: Optional[SessionManager] = None,
    integration_action_limiter: Optional[ActionRateLimiter] = None,
    integration_http_client: Optional[httpx.Client] = None,
    integration_environ: Optional[Mapping[str, str]] = None,
    integration_timeout_seconds: Optional[float] = None,
    default_timezone: Optional[str] = None,
    allowed_hosts: Optional[List[str]] = None,
) -> FastAPI:
    selected_database = Path(
        database_path or os.environ.get("SYLAS_DB_PATH", str(DEFAULT_DATABASE_PATH))
    )
    database = Database(selected_database)
    settings = connector_settings or ConnectorSettings(
        timeout_seconds=float(_environment_number("SYLAS_HTTP_TIMEOUT_SECONDS", 10.0)),
        max_response_bytes=int(_environment_number("SYLAS_MAX_HTTP_BYTES", 2 * 1024 * 1024, integer=True)),
    )
    selected_timezone = default_timezone or _system_timezone()
    try:
        ZoneInfo(selected_timezone)
    except ZoneInfoNotFoundError as error:
        raise RuntimeError(f"Default timezone is not a known IANA timezone: {selected_timezone!r}.") from error
    dashboard_service = DashboardService(
        database,
        clock=clock,
        http_client=http_client,
        connector_settings=settings,
    )
    connected_app_service = integration_service or IntegrationService(
        database,
        clock=clock,
        http_client=integration_http_client,
        timeout_seconds=(
            integration_timeout_seconds
            if integration_timeout_seconds is not None
            else float(_environment_number("SYLAS_INTEGRATION_HTTP_TIMEOUT_SECONDS", 15.0))
        ),
        environ=integration_environ,
    )
    session_manager = integration_session_manager or SessionManager.from_environment(
        clock=clock,
        environ=integration_environ,
    )
    owner_account_service = OwnerAccountService(
        database,
        session_manager,
        clock=clock,
    )
    action_limiter = integration_action_limiter or ActionRateLimiter()

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        try:
            database.initialize(dashboard_service.now(), default_timezone=selected_timezone)
            connected_app_service.recover_stale_syncs(1)
            yield
        finally:
            connected_app_service.close()

    application = FastAPI(
        title="Sylas Hub API",
        version="0.4.0",
        description=(
            "A persistent Sylas workspace with authenticated, privacy-conscious "
            "connected-app synchronization."
        ),
        lifespan=lifespan,
    )
    application.state.dashboard_service = dashboard_service
    application.state.integration_service = connected_app_service
    application.state.integration_session_manager = session_manager
    application.state.owner_account_service = owner_account_service
    application.state.integration_action_limiter = action_limiter
    register_integration_exception_handlers(application)

    application.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=allowed_hosts if allowed_hosts is not None else _allowed_hosts(),
        www_redirect=False,
    )

    public_api_paths = frozenset(
        {"/api/health", "/api/ready", "/api/auth/login", "/api/auth/signup"}
    )

    @application.middleware("http")
    async def authenticate_api_request(request: Request, call_next):
        path = request.url.path
        if (
            request.method == "OPTIONS"
            or not path.startswith("/api/")
            or path in public_api_paths
        ):
            return await call_next(request)

        issued_token: Optional[str] = None
        raw_token = request.cookies.get(SESSION_COOKIE)
        try:
            if raw_token:
                principal = session_manager.verify(raw_token)
                if (
                    principal.development_auto_login
                    and owner_account_service.has_owner_account()
                ):
                    raise HTTPException(
                        status_code=401,
                        detail="Authentication is required.",
                    )
            elif (
                session_manager.development_auto_login_allowed(request)
                and not owner_account_service.has_owner_account()
            ):
                issued_token, principal = session_manager.issue(
                    1,
                    development_auto_login=True,
                )
            else:
                if is_oauth_callback_path(path):
                    return oauth_callback_failure_redirect()
                return integration_error_response(
                    "authentication_required",
                    "Authentication is required.",
                    401,
                )
        except HTTPException:
            if is_oauth_callback_path(path):
                return oauth_callback_failure_redirect()
            return integration_error_response(
                "authentication_required",
                "Authentication is required.",
                401,
            )

        request.state.authenticated_user = principal
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            try:
                session_manager.require_csrf(request, principal)
            except HTTPException:
                return integration_error_response(
                    "csrf_failed",
                    "The CSRF token is missing or invalid.",
                    403,
                )
        response = await call_next(request)
        if issued_token is not None:
            session_manager.set_cookies(response, issued_token, principal)
        return response

    origins = _allowed_origins()
    application.state.allowed_auth_return_origins = frozenset(
        origin.lower() for origin in origins
    )
    if origins:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
            allow_headers=[
                "Accept",
                "Content-Type",
                "Idempotency-Key",
                "X-CSRF-Token",
            ],
            expose_headers=["Retry-After"],
        )

    @application.middleware("http")
    async def prevent_sensitive_caching(request: Request, call_next):
        response = await call_next(request)
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=()",
        )
        return response

    application.include_router(auth_pages_router)
    application.include_router(router)
    application.include_router(integration_router)

    frontend_dist = static_directory or PROJECT_ROOT / "dist"
    if frontend_dist.is_dir():
        application.mount(
            "/",
            StaticFiles(directory=str(frontend_dist), html=True),
            name="frontend",
        )

    return application


app = create_app()
