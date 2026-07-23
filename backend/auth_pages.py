"""Server-rendered owner enrollment and login pages."""

from __future__ import annotations

import hmac
import secrets
from pathlib import Path
from typing import Dict, List, Mapping, Optional
from urllib.parse import parse_qs, urlencode, urlsplit

from fastapi import APIRouter, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from .account_service import (
    EnrollmentAuthorizationError,
    OwnerAccountConflictError,
    OwnerAccountService,
    OwnerAccountValidationError,
)
from .integrations.auth import SessionManager
from .integrations.rate_limit import ActionRateLimiter, RateLimitExceeded


PROJECT_ROOT = Path(__file__).resolve().parent.parent
AUTH_FORM_CSRF_COOKIE = "sylas_auth_form_csrf"
MAX_FORM_BYTES = 16 * 1024

router = APIRouter()
templates = Jinja2Templates(directory=str(PROJECT_ROOT / "templates"))


class InvalidAuthForm(ValueError):
    """Raised when an authentication form cannot be safely decoded."""


def _owner_accounts(request: Request) -> OwnerAccountService:
    return request.app.state.owner_account_service


def _sessions(request: Request) -> SessionManager:
    return request.app.state.integration_session_manager


def _limiter(request: Request) -> ActionRateLimiter:
    return request.app.state.integration_action_limiter


def _client_identity(request: Request) -> str:
    return request.client.host if request.client is not None else "unknown-client"


def _safe_next(request: Request, value: Optional[str]) -> str:
    if not value:
        return "/"
    candidate = value.strip()
    if len(candidate) > 2048 or "\\" in candidate or any(
        ord(character) < 32 for character in candidate
    ):
        return "/"
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return "/"
    if not parsed.scheme and not parsed.netloc:
        if not candidate.startswith("/") or candidate.startswith("//"):
            return "/"
        return candidate
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        return "/"
    origin = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
    allowed_origins = getattr(request.app.state, "allowed_auth_return_origins", frozenset())
    if origin not in allowed_origins:
        return "/"
    return candidate


def _auth_page_url(request: Request, route_name: str, next_target: str) -> str:
    path = request.url_for(route_name).path
    if not next_target:
        return path
    return f"{path}?{urlencode({'next': next_target})}"


def _valid_csrf_token(value: Optional[str]) -> bool:
    if not isinstance(value, str) or not 40 <= len(value) <= 200:
        return False
    try:
        value.encode("ascii")
    except UnicodeEncodeError:
        return False
    return value.replace("-", "").replace("_", "").isalnum()


def _csrf_token(request: Request) -> str:
    current = request.cookies.get(AUTH_FORM_CSRF_COOKIE)
    return current if _valid_csrf_token(current) else secrets.token_urlsafe(32)


def _set_auth_page_security(
    response: Response,
    *,
    sessions: SessionManager,
    csrf_token: str,
    csp_nonce: str,
) -> None:
    response.set_cookie(
        AUTH_FORM_CSRF_COOKIE,
        csrf_token,
        max_age=60 * 60,
        httponly=True,
        secure=sessions.environment == "production",
        samesite="strict",
        path="/",
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; "
        f"style-src 'nonce-{csp_nonce}'; "
        f"script-src 'nonce-{csp_nonce}'; "
        "img-src 'self' data:; form-action 'self'; base-uri 'none'; "
        "frame-ancestors 'none'"
    )
    response.headers["Vary"] = "Cookie"


def _render_page(
    request: Request,
    template_name: str,
    *,
    message: Optional[str] = None,
    form_email: str = "",
    form_username: str = "",
    form_next: str = "",
    signup_available: bool = True,
    status_code: int = status.HTTP_200_OK,
    headers: Optional[Mapping[str, str]] = None,
) -> Response:
    csrf_token = _csrf_token(request)
    csp_nonce = secrets.token_urlsafe(24)
    response = templates.TemplateResponse(
        request=request,
        name=template_name,
        context={
            "message": message,
            "csrf_token": csrf_token,
            "csp_nonce": csp_nonce,
            "form_email": form_email,
            "form_username": form_username,
            "form_next": form_next,
            "signup_available": signup_available,
            "bootstrap_password_required": _sessions(request).has_configured_password,
            "login_url": _auth_page_url(request, "login", form_next),
            "signup_url": _auth_page_url(request, "signup", form_next),
        },
        status_code=status_code,
    )
    _set_auth_page_security(
        response,
        sessions=_sessions(request),
        csrf_token=csrf_token,
        csp_nonce=csp_nonce,
    )
    if headers:
        response.headers.update(headers)
    return response


async def _read_form(request: Request, allowed_fields: set) -> Dict[str, str]:
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "application/x-www-form-urlencoded":
        raise InvalidAuthForm("The form content type is invalid.")
    raw_length = request.headers.get("content-length")
    if raw_length:
        try:
            parsed_length = int(raw_length)
        except ValueError as error:
            raise InvalidAuthForm("The form length is invalid.") from error
        if parsed_length < 0:
            raise InvalidAuthForm("The form length is invalid.")
        if parsed_length > MAX_FORM_BYTES:
            raise InvalidAuthForm("The submitted form is too large.")
    chunks: List[bytes] = []
    received = 0
    async for chunk in request.stream():
        received += len(chunk)
        if received > MAX_FORM_BYTES:
            raise InvalidAuthForm("The submitted form is too large.")
        chunks.append(chunk)
    body = b"".join(chunks)
    try:
        parsed: Dict[str, List[str]] = parse_qs(
            body.decode("utf-8"),
            keep_blank_values=True,
            max_num_fields=10,
        )
    except (UnicodeDecodeError, ValueError) as error:
        raise InvalidAuthForm("The submitted form is invalid.") from error
    if not set(parsed).issubset(allowed_fields):
        raise InvalidAuthForm("The submitted form contains unexpected fields.")
    if any(len(values) != 1 for values in parsed.values()):
        raise InvalidAuthForm("The submitted form contains duplicate fields.")
    return {name: values[0] for name, values in parsed.items()}


def _csrf_matches(request: Request, supplied: Optional[str]) -> bool:
    cookie = request.cookies.get(AUTH_FORM_CSRF_COOKIE)
    return bool(
        _valid_csrf_token(cookie)
        and _valid_csrf_token(supplied)
        and hmac.compare_digest(cookie or "", supplied or "")
    )


def _successful_auth_response(
    request: Request,
    *,
    user_id: int,
    next_target: Optional[str],
) -> RedirectResponse:
    sessions = _sessions(request)
    token, user = sessions.issue(user_id)
    response = RedirectResponse(
        url=_safe_next(request, next_target),
        status_code=status.HTTP_303_SEE_OTHER,
    )
    sessions.set_cookies(response, token, user)
    response.delete_cookie(AUTH_FORM_CSRF_COOKIE, path="/")
    response.headers["Cache-Control"] = "no-store"
    return response


@router.get("/login", response_class=HTMLResponse, name="login")
def login_page(request: Request, next: Optional[str] = None) -> Response:
    next_target = "" if next is None else _safe_next(request, next)
    return _render_page(
        request,
        "login.html",
        form_next=next_target,
    )


@router.post("/login", response_class=HTMLResponse, name="login_submit")
async def submit_login(request: Request) -> Response:
    try:
        fields = await _read_form(request, {"csrf_token", "email", "password", "next"})
    except InvalidAuthForm as error:
        return _render_page(
            request,
            "login.html",
            message=str(error),
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    email = fields.get("email", "")
    next_target = _safe_next(request, fields.get("next"))
    if not _csrf_matches(request, fields.get("csrf_token")):
        return _render_page(
            request,
            "login.html",
            message="This form expired. Refresh the page and try again.",
            form_email=email,
            form_next=next_target,
            status_code=status.HTTP_403_FORBIDDEN,
        )
    try:
        _limiter(request).check(
            _client_identity(request),
            "auth.login",
            limit=5,
            window_seconds=300,
        )
    except RateLimitExceeded as error:
        return _render_page(
            request,
            "login.html",
            message="Too many login attempts. Try again shortly.",
            form_email=email,
            form_next=next_target,
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": str(error.retry_after_seconds)},
        )

    try:
        account = _owner_accounts(request).authenticate(
            fields.get("password", ""),
            email=email,
        )
    except OwnerAccountValidationError:
        account = None
    if account is None:
        return _render_page(
            request,
            "login.html",
            message="The supplied credentials are invalid.",
            form_email=email,
            form_next=next_target,
            status_code=status.HTTP_401_UNAUTHORIZED,
        )
    return _successful_auth_response(
        request,
        user_id=account.user_id,
        next_target=next_target,
    )


@router.get("/signup", response_class=HTMLResponse, name="signup")
def signup_page(request: Request, next: Optional[str] = None) -> Response:
    if _owner_accounts(request).has_owner_account():
        message = "This Sylas workspace already has an owner. Log in instead."
        page_status = status.HTTP_409_CONFLICT
    elif not _sessions(request).unconfigured_enrollment_allowed(request):
        message = (
            "Owner enrollment without a configured bootstrap password is "
            "available only from the local machine."
        )
        page_status = status.HTTP_403_FORBIDDEN
    else:
        message = None
        page_status = status.HTTP_200_OK
    return _render_page(
        request,
        "signup.html",
        message=message,
        form_next="" if next is None else _safe_next(request, next),
        signup_available=message is None,
        status_code=page_status,
    )


@router.post("/signup", response_class=HTMLResponse, name="signup_submit")
async def submit_signup(request: Request) -> Response:
    try:
        fields = await _read_form(
            request,
            {"csrf_token", "email", "username", "password", "next"},
        )
    except InvalidAuthForm as error:
        return _render_page(
            request,
            "signup.html",
            message=str(error),
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    email = fields.get("email", "")
    username = fields.get("username", "")
    next_target = _safe_next(request, fields.get("next"))
    if not _csrf_matches(request, fields.get("csrf_token")):
        return _render_page(
            request,
            "signup.html",
            message="This form expired. Refresh the page and try again.",
            form_email=email,
            form_username=username,
            form_next=next_target,
            status_code=status.HTTP_403_FORBIDDEN,
        )
    if not _sessions(request).unconfigured_enrollment_allowed(request):
        return _render_page(
            request,
            "signup.html",
            message=(
                "Owner enrollment without a configured bootstrap password is "
                "available only from the local machine."
            ),
            form_email=email,
            form_username=username,
            form_next=next_target,
            signup_available=False,
            status_code=status.HTTP_403_FORBIDDEN,
        )
    try:
        _limiter(request).check(
            _client_identity(request),
            "auth.signup",
            limit=5,
            window_seconds=60 * 60,
        )
    except RateLimitExceeded as error:
        return _render_page(
            request,
            "signup.html",
            message="Too many signup attempts. Try again later.",
            form_email=email,
            form_username=username,
            form_next=next_target,
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": str(error.retry_after_seconds)},
        )

    try:
        account = _owner_accounts(request).register(
            email=email,
            username=username,
            password=fields.get("password", ""),
        )
    except OwnerAccountValidationError as error:
        return _render_page(
            request,
            "signup.html",
            message=str(error),
            form_email=email,
            form_username=username,
            form_next=next_target,
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )
    except EnrollmentAuthorizationError as error:
        return _render_page(
            request,
            "signup.html",
            message=str(error),
            form_email=email,
            form_username=username,
            form_next=next_target,
            status_code=status.HTTP_403_FORBIDDEN,
        )
    except OwnerAccountConflictError:
        return _render_page(
            request,
            "signup.html",
            message="This Sylas workspace already has an owner. Log in instead.",
            form_email=email,
            form_username=username,
            form_next=next_target,
            signup_available=False,
            status_code=status.HTTP_409_CONFLICT,
        )
    return _successful_auth_response(
        request,
        user_id=account.user_id,
        next_target=next_target,
    )
