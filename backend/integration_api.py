"""Authenticated FastAPI routes for the connected-app foundation."""

from __future__ import annotations

from typing import Annotated, Optional
from urllib.parse import quote

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Path,
    Query,
    Request,
    Response,
    status,
)
from fastapi.exception_handlers import (
    http_exception_handler,
    request_validation_exception_handler,
)
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from .account_service import (
    EnrollmentAuthorizationError,
    OwnerAccountConflictError,
    OwnerAccountService,
    OwnerAccountValidationError,
)
from .database import RecordConflictError, RecordNotFoundError
from .integrations.auth import AuthenticatedUser, SessionManager
from .integrations.rate_limit import ActionRateLimiter, RateLimitExceeded
from .integrations.schemas import (
    ActivityPageResponse,
    ActivitySummaryResponse,
    AuthLoginRequest,
    AuthSessionResponse,
    AuthSignupRequest,
    AuthorizationStartResponse,
    ConnectedAccountListResponse,
    ConnectedAccountResponse,
    ContentPermissionListResponse,
    ContentPermissionResponse,
    ErrorDetail,
    ErrorResponse,
    GmailPrivacySettingsPatchRequest,
    GmailPrivacySettingsResponse,
    IntegrationConnectRequest,
    IntegrationDashboardResponse,
    IntegrationRegistryResponse,
    IntegrationSyncEnqueuedResponse,
    IntegrationSyncResponse,
    PermissionStatus,
    TodayIntegrationData,
)
from .integrations.service import IntegrationService, IntegrationServiceError


router = APIRouter(prefix="/api")
PositiveId = Annotated[int, Path(gt=0, le=9_223_372_036_854_775_807)]
IntegrationPathId = Annotated[str, Path(min_length=1, max_length=64, pattern=r"^[a-z0-9_]+$")]
PageOffset = Annotated[int, Query(ge=0, le=9_223_372_036_854_775_807)]
PageLimit = Annotated[int, Query(ge=1, le=100)]
IdempotencyKey = Annotated[
    Optional[str],
    Header(alias="Idempotency-Key", min_length=1, max_length=200),
]


def get_integration_service(request: Request) -> IntegrationService:
    return request.app.state.integration_service


def get_session_manager(request: Request) -> SessionManager:
    return request.app.state.integration_session_manager


def get_action_limiter(request: Request) -> ActionRateLimiter:
    return request.app.state.integration_action_limiter


def get_owner_account_service(request: Request) -> OwnerAccountService:
    return request.app.state.owner_account_service


def current_user(
    request: Request,
    response: Response,
    sessions: SessionManager = Depends(get_session_manager),
) -> AuthenticatedUser:
    principal = getattr(request.state, "authenticated_user", None)
    if isinstance(principal, AuthenticatedUser):
        return principal
    # Passing FastAPI's response object lets development auto-login establish
    # both cookies when the dependency is used outside the central API guard.
    return sessions.authenticate(request, response)


def _client_identity(request: Request) -> str:
    return request.client.host if request.client is not None else "unknown-client"


def _limit(
    limiter: ActionRateLimiter,
    identity: object,
    action: str,
    *,
    limit: int,
    window_seconds: float = 60.0,
) -> None:
    limiter.check(identity, action, limit=limit, window_seconds=window_seconds)


def _require_mutation_security(
    request: Request,
    user: AuthenticatedUser,
    sessions: SessionManager,
    *,
    recent_auth: bool = False,
) -> None:
    sessions.require_csrf(request, user)
    if recent_auth:
        sessions.require_recent_auth(user)


def _callback_uri(request: Request, integration_id: str) -> str:
    return str(request.url_for("integration_callback", integration_id=integration_id))


def _error_response(
    code: str,
    message: str,
    status_code: int,
    *,
    headers: Optional[dict[str, str]] = None,
) -> JSONResponse:
    body = ErrorResponse(error=ErrorDetail(code=code, message=message))
    return JSONResponse(
        status_code=status_code,
        content=body.model_dump(by_alias=True),
        headers=headers,
    )


def integration_error_response(
    code: str,
    message: str,
    status_code: int,
    *,
    headers: Optional[dict[str, str]] = None,
) -> JSONResponse:
    """Public wrapper used by central API authentication middleware."""

    return _error_response(code, message, status_code, headers=headers)


def _uses_integration_error_contract(path: str) -> bool:
    return (
        path.startswith("/api/integrations")
        or path.startswith("/api/auth")
        or path == "/api/dashboard/today"
    )


def is_oauth_callback_path(path: str) -> bool:
    """Match only connected-app callback routes, never arbitrary API paths."""

    return path.startswith("/api/integrations/") and path.endswith("/callback")


def oauth_callback_failure_redirect() -> RedirectResponse:
    """Replace a callback URL containing OAuth secrets with one opaque result."""

    return RedirectResponse(
        url="/?status=error&reason=authorization_failed#connections",
        status_code=status.HTTP_303_SEE_OTHER,
    )


def register_integration_exception_handlers(application: FastAPI) -> None:
    """Install safe errors without changing legacy endpoint error contracts."""

    @application.exception_handler(IntegrationServiceError)
    async def integration_service_error(
        request: Request,
        error: IntegrationServiceError,
    ):
        if is_oauth_callback_path(request.url.path):
            return oauth_callback_failure_redirect()
        return _error_response(error.code, error.safe_message, error.http_status)

    @application.exception_handler(RateLimitExceeded)
    async def integration_rate_limit_error(
        request: Request,
        error: RateLimitExceeded,
    ):
        if is_oauth_callback_path(request.url.path):
            return oauth_callback_failure_redirect()
        retry_after = str(error.retry_after_seconds)
        return _error_response(
            "rate_limited",
            str(error),
            status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": retry_after},
        )

    @application.exception_handler(RecordNotFoundError)
    async def integration_record_not_found(
        request: Request,
        error: RecordNotFoundError,
    ):
        if is_oauth_callback_path(request.url.path):
            return oauth_callback_failure_redirect()
        if _uses_integration_error_contract(request.url.path):
            return _error_response(
                "not_found",
                "The requested integration record was not found.",
                status.HTTP_404_NOT_FOUND,
            )
        return _error_response("not_found", str(error), status.HTTP_404_NOT_FOUND)

    @application.exception_handler(RecordConflictError)
    async def integration_record_conflict(
        request: Request,
        error: RecordConflictError,
    ):
        if is_oauth_callback_path(request.url.path):
            return oauth_callback_failure_redirect()
        if _uses_integration_error_contract(request.url.path):
            return _error_response(
                "conflict",
                "The integration request conflicts with its current state.",
                status.HTTP_409_CONFLICT,
            )
        return _error_response("conflict", str(error), status.HTTP_409_CONFLICT)

    @application.exception_handler(StarletteHTTPException)
    async def integration_http_error(request: Request, error: StarletteHTTPException):
        if is_oauth_callback_path(request.url.path):
            return oauth_callback_failure_redirect()
        if not _uses_integration_error_contract(request.url.path):
            return await http_exception_handler(request, error)
        code = {
            401: "authentication_required",
            403: "forbidden",
            404: "not_found",
            405: "method_not_allowed",
            409: "conflict",
            422: "invalid_request",
        }.get(error.status_code, "request_failed")
        if error.status_code == status.HTTP_403_FORBIDDEN and isinstance(error.detail, str):
            if "CSRF" in error.detail:
                code = "csrf_failed"
            elif "Recent authentication" in error.detail:
                code = "recent_auth_required"
        message = (
            error.detail
            if isinstance(error.detail, str) and len(error.detail) <= 500
            else "The integration request could not be completed."
        )
        return _error_response(code, message, error.status_code, headers=error.headers)

    @application.exception_handler(RequestValidationError)
    async def integration_validation_error(
        request: Request,
        error: RequestValidationError,
    ):
        if is_oauth_callback_path(request.url.path):
            return oauth_callback_failure_redirect()
        if not _uses_integration_error_contract(request.url.path):
            return await request_validation_exception_handler(request, error)
        # Do not echo rejected callback query values (OAuth codes and state can
        # appear in validation inputs).
        return _error_response(
            "invalid_request",
            "The integration request is invalid.",
            status.HTTP_422_UNPROCESSABLE_CONTENT,
        )


@router.post("/auth/login", response_model=AuthSessionResponse)
def login(
    payload: AuthLoginRequest,
    request: Request,
    response: Response,
    accounts: OwnerAccountService = Depends(get_owner_account_service),
    sessions: SessionManager = Depends(get_session_manager),
    limiter: ActionRateLimiter = Depends(get_action_limiter),
) -> AuthSessionResponse:
    _limit(limiter, _client_identity(request), "auth.login", limit=5, window_seconds=300)
    # Preserve the legacy development login behavior, but tag any session
    # granted before enrollment so completing signup invalidates it.  Compute
    # this before authentication: a concurrent enrollment can then only cause
    # an extra login prompt, never upgrade an auto-login token to password auth.
    development_auto_login = (
        payload.email is None
        and sessions.development_auto_login
        and not accounts.has_owner_account()
    )
    try:
        user_id = accounts.authenticate_user_id(payload.password, email=payload.email)
    except OwnerAccountValidationError:
        user_id = None
    if development_auto_login and not sessions.development_auto_login_allowed(request):
        user_id = None
    if user_id is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="The supplied credentials are invalid.",
        )
    token, user = sessions.issue(
        user_id,
        development_auto_login=development_auto_login,
    )
    sessions.set_cookies(response, token, user)
    return AuthSessionResponse(
        authenticated=True,
        user_id=user.id,
        csrf_token=user.csrf_token,
    )


@router.post(
    "/auth/signup",
    response_model=AuthSessionResponse,
    status_code=status.HTTP_201_CREATED,
)
def signup(
    payload: AuthSignupRequest,
    request: Request,
    response: Response,
    accounts: OwnerAccountService = Depends(get_owner_account_service),
    sessions: SessionManager = Depends(get_session_manager),
    limiter: ActionRateLimiter = Depends(get_action_limiter),
) -> AuthSessionResponse:
    if not sessions.unconfigured_enrollment_allowed(request):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Owner enrollment without a configured bootstrap password is "
                "available only from the local machine."
            ),
        )
    _limit(limiter, _client_identity(request), "auth.signup", limit=5, window_seconds=3600)
    try:
        account = accounts.register(
            email=payload.email,
            username=payload.username,
            password=payload.password,
        )
    except OwnerAccountValidationError as error:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(error),
        ) from error
    except EnrollmentAuthorizationError as error:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(error),
        ) from error
    except OwnerAccountConflictError as error:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This Sylas workspace already has an owner account.",
        ) from error

    token, user = sessions.issue(account.user_id)
    sessions.set_cookies(response, token, user)
    return AuthSessionResponse(
        authenticated=True,
        user_id=user.id,
        csrf_token=user.csrf_token,
    )


@router.get("/auth/session", response_model=AuthSessionResponse)
def auth_session(user: AuthenticatedUser = Depends(current_user)) -> AuthSessionResponse:
    return AuthSessionResponse(
        authenticated=True,
        user_id=user.id,
        csrf_token=user.csrf_token,
    )


@router.post("/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    request: Request,
    response: Response,
    user: AuthenticatedUser = Depends(current_user),
    sessions: SessionManager = Depends(get_session_manager),
) -> Response:
    _require_mutation_security(request, user, sessions)
    sessions.clear_cookies(response)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.get("/integrations", response_model=IntegrationRegistryResponse)
def integration_registry(
    _: AuthenticatedUser = Depends(current_user),
    service: IntegrationService = Depends(get_integration_service),
) -> IntegrationRegistryResponse:
    return service.registry_response()


@router.get("/integrations/connections", response_model=ConnectedAccountListResponse)
def integration_connections(
    user: AuthenticatedUser = Depends(current_user),
    service: IntegrationService = Depends(get_integration_service),
) -> ConnectedAccountListResponse:
    return service.list_connections(user.id)


@router.get(
    "/integrations/gmail/settings",
    response_model=GmailPrivacySettingsResponse,
)
def gmail_privacy_settings(
    user: AuthenticatedUser = Depends(current_user),
    service: IntegrationService = Depends(get_integration_service),
) -> GmailPrivacySettingsResponse:
    return service.gmail_privacy_settings(user.id)


@router.patch(
    "/integrations/gmail/settings",
    response_model=GmailPrivacySettingsResponse,
)
def update_gmail_privacy_settings(
    payload: GmailPrivacySettingsPatchRequest,
    request: Request,
    user: AuthenticatedUser = Depends(current_user),
    service: IntegrationService = Depends(get_integration_service),
    sessions: SessionManager = Depends(get_session_manager),
    limiter: ActionRateLimiter = Depends(get_action_limiter),
) -> GmailPrivacySettingsResponse:
    _require_mutation_security(request, user, sessions, recent_auth=True)
    _limit(limiter, user.id, "integration.gmail_privacy", limit=20)
    return service.update_gmail_privacy_settings(
        user_id=user.id,
        content_access_mode=(
            payload.content_access_mode.value
            if payload.content_access_mode is not None
            else None
        ),
        connected_account_id=payload.connected_account_id,
        allowed_senders=payload.allowed_senders,
        allowed_categories=(
            [category.value for category in payload.allowed_categories]
            if payload.allowed_categories is not None
            else None
        ),
    )


@router.get("/integrations/activity", response_model=ActivityPageResponse)
def integration_activity(
    offset: PageOffset = 0,
    limit: PageLimit = 50,
    user: AuthenticatedUser = Depends(current_user),
    service: IntegrationService = Depends(get_integration_service),
) -> ActivityPageResponse:
    return service.list_activity(user.id, offset=offset, limit=limit)


@router.get("/integrations/activity/summary", response_model=ActivitySummaryResponse)
def integration_activity_summary(
    user: AuthenticatedUser = Depends(current_user),
    service: IntegrationService = Depends(get_integration_service),
) -> ActivitySummaryResponse:
    return service.activity_summary(user.id)


@router.get("/integrations/permissions", response_model=ContentPermissionListResponse)
def integration_permissions(
    permission_status: Annotated[
        Optional[PermissionStatus], Query(alias="status")
    ] = PermissionStatus.PENDING,
    offset: PageOffset = 0,
    limit: PageLimit = 50,
    user: AuthenticatedUser = Depends(current_user),
    service: IntegrationService = Depends(get_integration_service),
) -> ContentPermissionListResponse:
    return service.list_permissions(
        user.id,
        status=permission_status.value if permission_status is not None else None,
        offset=offset,
        limit=limit,
    )


@router.get("/integrations/dashboard", response_model=IntegrationDashboardResponse)
def integration_dashboard(
    user: AuthenticatedUser = Depends(current_user),
    service: IntegrationService = Depends(get_integration_service),
) -> IntegrationDashboardResponse:
    return service.dashboard(user.id)


@router.get("/dashboard/today", response_model=TodayIntegrationData)
def integration_today(
    user: AuthenticatedUser = Depends(current_user),
    service: IntegrationService = Depends(get_integration_service),
) -> TodayIntegrationData:
    return service.dashboard(user.id).today


@router.post(
    "/integrations/{integration_id}/connect",
    response_model=AuthorizationStartResponse,
)
def connect_integration(
    integration_id: IntegrationPathId,
    payload: IntegrationConnectRequest,
    request: Request,
    user: AuthenticatedUser = Depends(current_user),
    service: IntegrationService = Depends(get_integration_service),
    sessions: SessionManager = Depends(get_session_manager),
    limiter: ActionRateLimiter = Depends(get_action_limiter),
) -> AuthorizationStartResponse:
    _require_mutation_security(request, user, sessions, recent_auth=True)
    _limit(limiter, user.id, "integration.connect", limit=10)
    authorization_url, expires_at = service.start_connection(
        user_id=user.id,
        integration_id=integration_id,
        instance_url=payload.instance_url,
        mock_callback_uri=_callback_uri(request, integration_id),
    )
    return AuthorizationStartResponse(
        authorization_url=authorization_url,
        expires_at=expires_at,
    )


@router.get(
    "/integrations/google/callback",
    name="google_integration_callback",
    response_class=RedirectResponse,
)
def google_integration_callback(
    request: Request,
    state_value: Annotated[str, Query(alias="state", min_length=16, max_length=512)],
    code: Annotated[Optional[str], Query(min_length=1, max_length=8192)] = None,
    provider_error: Annotated[
        Optional[str], Query(alias="error", min_length=1, max_length=200)
    ] = None,
    user: AuthenticatedUser = Depends(current_user),
    service: IntegrationService = Depends(get_integration_service),
    limiter: ActionRateLimiter = Depends(get_action_limiter),
) -> RedirectResponse:
    """Resolve Gmail vs Calendar from server-side state for Google's shared URI."""

    try:
        _limit(limiter, user.id, "integration.callback.google", limit=20)
        integration_id = service.resolve_oauth_integration(
            user_id=user.id,
            state=state_value,
            provider="google",
        )
        service.complete_callback(
            user_id=user.id,
            integration_id=integration_id,
            state=state_value,
            code=code,
            provider_error=provider_error,
            mock_callback_uri=str(request.url_for("google_integration_callback")),
        )
    except Exception:
        # Always navigate away from a URL containing a provider code/state,
        # including when an unexpected adapter failure occurs.
        return oauth_callback_failure_redirect()
    safe_id = quote(integration_id, safe="")
    return RedirectResponse(
        url=f"/?integration={safe_id}&status=connected#connections",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.get(
    "/integrations/{integration_id}/callback",
    name="integration_callback",
    response_class=RedirectResponse,
)
def integration_callback(
    integration_id: IntegrationPathId,
    request: Request,
    state_value: Annotated[str, Query(alias="state", min_length=16, max_length=512)],
    code: Annotated[Optional[str], Query(min_length=1, max_length=8192)] = None,
    provider_error: Annotated[
        Optional[str], Query(alias="error", min_length=1, max_length=200)
    ] = None,
    user: AuthenticatedUser = Depends(current_user),
    service: IntegrationService = Depends(get_integration_service),
    limiter: ActionRateLimiter = Depends(get_action_limiter),
) -> RedirectResponse:
    try:
        _limit(limiter, user.id, "integration.callback", limit=20)
        service.complete_callback(
            user_id=user.id,
            integration_id=integration_id,
            state=state_value,
            code=code,
            provider_error=provider_error,
            mock_callback_uri=_callback_uri(request, integration_id),
        )
    except Exception:
        return oauth_callback_failure_redirect()
    safe_id = quote(integration_id, safe="")
    return RedirectResponse(
        url=f"/?integration={safe_id}&status=connected#connections",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post(
    "/integrations/connections/{connection_id}/disconnect",
    response_model=ConnectedAccountResponse,
)
def disconnect_integration(
    connection_id: PositiveId,
    request: Request,
    user: AuthenticatedUser = Depends(current_user),
    service: IntegrationService = Depends(get_integration_service),
    sessions: SessionManager = Depends(get_session_manager),
    limiter: ActionRateLimiter = Depends(get_action_limiter),
) -> ConnectedAccountResponse:
    _require_mutation_security(request, user, sessions, recent_auth=True)
    _limit(limiter, (user.id, connection_id), "integration.disconnect", limit=6)
    account = service.disconnect(user_id=user.id, account_id=connection_id)
    return service._account_response(account)


@router.delete(
    "/integrations/connections/{connection_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_integration_connection(
    connection_id: PositiveId,
    request: Request,
    user: AuthenticatedUser = Depends(current_user),
    service: IntegrationService = Depends(get_integration_service),
    sessions: SessionManager = Depends(get_session_manager),
    limiter: ActionRateLimiter = Depends(get_action_limiter),
) -> Response:
    _require_mutation_security(request, user, sessions, recent_auth=True)
    _limit(limiter, (user.id, connection_id), "integration.delete", limit=6)
    service.delete_connection(user_id=user.id, account_id=connection_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/integrations/connections/{connection_id}/sync",
    response_model=IntegrationSyncEnqueuedResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
def sync_integration(
    connection_id: PositiveId,
    request: Request,
    background_tasks: BackgroundTasks,
    idempotency_key: IdempotencyKey = None,
    user: AuthenticatedUser = Depends(current_user),
    service: IntegrationService = Depends(get_integration_service),
    sessions: SessionManager = Depends(get_session_manager),
    limiter: ActionRateLimiter = Depends(get_action_limiter),
) -> IntegrationSyncEnqueuedResponse:
    _require_mutation_security(request, user, sessions)
    _limit(limiter, (user.id, connection_id), "integration.sync", limit=6)
    sync, created = service.enqueue_sync(
        user_id=user.id,
        account_id=connection_id,
        idempotency_key=idempotency_key,
    )
    # A stale job recovered after a process restart is already queued. A later
    # manual click should resume it instead of being trapped behind deduplication.
    if created or sync.status == "queued":
        background_tasks.add_task(service.run_sync, user_id=user.id, sync_id=sync.id)
    return IntegrationSyncEnqueuedResponse(sync=service._sync_response(sync))


@router.get("/integrations/syncs/{sync_id}", response_model=IntegrationSyncResponse)
def integration_sync_status(
    sync_id: PositiveId,
    user: AuthenticatedUser = Depends(current_user),
    service: IntegrationService = Depends(get_integration_service),
) -> IntegrationSyncResponse:
    return service.sync_response(user.id, sync_id)


def _decide_permission(
    *,
    permission_id: int,
    decision: str,
    request: Request,
    user: AuthenticatedUser,
    service: IntegrationService,
    sessions: SessionManager,
    limiter: ActionRateLimiter,
) -> ContentPermissionResponse:
    _require_mutation_security(request, user, sessions, recent_auth=True)
    _limit(limiter, user.id, "integration.permission", limit=30)
    permission = service.decide_permission(
        user_id=user.id,
        permission_id=permission_id,
        decision=decision,
    )
    return service._permission_response(permission)


@router.post(
    "/integrations/permissions/{permission_id}/allow-once",
    response_model=ContentPermissionResponse,
)
def allow_content_once(
    permission_id: PositiveId,
    request: Request,
    user: AuthenticatedUser = Depends(current_user),
    service: IntegrationService = Depends(get_integration_service),
    sessions: SessionManager = Depends(get_session_manager),
    limiter: ActionRateLimiter = Depends(get_action_limiter),
) -> ContentPermissionResponse:
    return _decide_permission(
        permission_id=permission_id,
        decision="allowed_once",
        request=request,
        user=user,
        service=service,
        sessions=sessions,
        limiter=limiter,
    )


@router.post(
    "/integrations/permissions/{permission_id}/always-allow",
    response_model=ContentPermissionResponse,
)
def always_allow_content(
    permission_id: PositiveId,
    request: Request,
    user: AuthenticatedUser = Depends(current_user),
    service: IntegrationService = Depends(get_integration_service),
    sessions: SessionManager = Depends(get_session_manager),
    limiter: ActionRateLimiter = Depends(get_action_limiter),
) -> ContentPermissionResponse:
    return _decide_permission(
        permission_id=permission_id,
        decision="always_allowed",
        request=request,
        user=user,
        service=service,
        sessions=sessions,
        limiter=limiter,
    )


@router.post(
    "/integrations/permissions/{permission_id}/deny",
    response_model=ContentPermissionResponse,
)
def deny_content(
    permission_id: PositiveId,
    request: Request,
    user: AuthenticatedUser = Depends(current_user),
    service: IntegrationService = Depends(get_integration_service),
    sessions: SessionManager = Depends(get_session_manager),
    limiter: ActionRateLimiter = Depends(get_action_limiter),
) -> ContentPermissionResponse:
    return _decide_permission(
        permission_id=permission_id,
        decision="denied",
        request=request,
        user=user,
        service=service,
        sessions=sessions,
        limiter=limiter,
    )


__all__ = [
    "integration_error_response",
    "register_integration_exception_handlers",
    "router",
]
