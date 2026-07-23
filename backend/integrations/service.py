"""Provider-neutral orchestration for OAuth, sync, privacy, and dashboards."""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import time
from datetime import datetime, timedelta, timezone
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import quote, urlencode
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import httpx

from backend.database import Database, RecordConflictError, RecordNotFoundError

from .base import IntegrationIdentity, NormalizedActivity, SyncResult, TokenBundle
from .config import (
    IntegrationConfigurationError,
    IntegrationSettings,
    MissingIntegrationConfiguration,
)
from .content import ApprovedContentProcessor, LocalPlaceholderContentProcessor
from .encryption import (
    APP_ENCRYPTION_KEY,
    EncryptionConfigurationError,
    TokenCipher,
    TokenDecryptionError,
)
from .provider_http import ProviderRequestError, create_http_client
from .providers.factory import ProviderFactory
from .providers.gmail import GmailProvider
from .registry import DEFAULT_INTEGRATION_REGISTRY, IntegrationAvailability, IntegrationRegistry
from .schemas import (
    ActivityPageResponse,
    ActivitySummaryResponse,
    ConnectedAccountListResponse,
    ConnectedAccountResponse,
    ConnectionStatus,
    ContentPermissionListResponse,
    ContentPermissionResponse,
    GmailPrivacyAccountGrantResponse,
    GmailPermittedCategory,
    GmailPrivacyMode,
    GmailPrivacySettingsResponse,
    IntegrationActivityResponse,
    IntegrationAvailability as ApiAvailability,
    IntegrationDashboardResponse,
    IntegrationDefinitionResponse,
    IntegrationId,
    IntegrationRegistryResponse,
    IntegrationSyncEnqueuedResponse,
    IntegrationSyncResponse,
    PermissionScope,
    PermissionStatus,
    SyncStatus,
    TodayIntegrationData,
)
from .security import CanvasOriginError, Resolver, validate_canvas_origin
from .storage import (
    ConnectedAccountRecord,
    ContentPermissionRecord,
    IntegrationActivityRecord,
    IntegrationStorage,
    IntegrationSyncRecord,
)


UTC = timezone.utc
OAUTH_STATE_LIFETIME = timedelta(minutes=10)
TOKEN_REFRESH_SKEW = timedelta(minutes=2)
STALE_SYNC_AGE = timedelta(minutes=15)
MAX_SYNC_ATTEMPTS = 3
GMAIL_PERMITTED_CATEGORIES = tuple(category.value for category in GmailPermittedCategory)


def _now() -> datetime:
    return datetime.now(UTC)


class IntegrationServiceError(RuntimeError):
    def __init__(self, code: str, safe_message: str, http_status: int = 400) -> None:
        super().__init__(safe_message)
        self.code = code
        self.safe_message = safe_message
        self.http_status = http_status


def _state_hash(state: str) -> str:
    return hashlib.sha256(state.encode("utf-8")).hexdigest()


def _pkce_pair() -> Tuple[str, str]:
    verifier = secrets.token_urlsafe(64)[:96]
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def _identity_from_account(account: ConnectedAccountRecord) -> IntegrationIdentity:
    external_id = account.external_account_id or f"account-{account.id}"
    return IntegrationIdentity(
        external_account_id=external_id,
        email=account.external_account_email,
        display_name=account.external_account_name,
        workspace_or_instance_name=account.workspace_or_instance_name,
        workspace_or_instance_url=account.workspace_or_instance_url,
    )


def _missing_required_scopes(
    provider: str,
    requested: Sequence[str],
    granted: Sequence[str],
) -> set[str]:
    """Compare provider scopes while honoring documented equivalent names."""

    normalized = set(granted)
    if provider == "google" and (
        "email" in normalized
        or "https://www.googleapis.com/auth/userinfo.email" in normalized
    ):
        # Google may return the canonical userinfo URL for the short OpenID
        # `email` scope. Both grant the identity capability Sylas requested.
        normalized.add("email")
    return set(requested) - normalized


class IntegrationService:
    """One modular entry point; provider details remain in provider adapters."""

    def __init__(
        self,
        database: Database,
        *,
        clock: Callable[[], datetime] = _now,
        http_client: Optional[httpx.Client] = None,
        timeout_seconds: float = 15.0,
        environ: Optional[Mapping[str, str]] = None,
        registry: IntegrationRegistry = DEFAULT_INTEGRATION_REGISTRY,
        content_processor: Optional[ApprovedContentProcessor] = None,
        canvas_resolver: Optional[Resolver] = None,
        resolve_canvas_origins: bool = True,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self.database = database
        self.storage = IntegrationStorage(database)
        self.clock = clock
        self.environ = os.environ if environ is None else environ
        self.settings = IntegrationSettings.from_environment(self.environ)
        self.registry = registry
        self.content_processor = content_processor or LocalPlaceholderContentProcessor()
        self._owns_http_client = http_client is None
        self.http_client = http_client or create_http_client(timeout_seconds)
        self.sleeper = sleeper
        self.canvas_resolver = canvas_resolver
        self.cipher: Optional[TokenCipher] = None
        raw_key = self.environ.get(APP_ENCRYPTION_KEY)
        if raw_key:
            self.cipher = TokenCipher.from_environment(self.environ)
        self.provider_factory = ProviderFactory(
            registry=registry,
            http_client=self.http_client,
            clock=clock,
            timeout_seconds=timeout_seconds,
            environ=self.environ,
            canvas_resolver=canvas_resolver,
            resolve_canvas_origins=resolve_canvas_origins,
        )

    def close(self) -> None:
        if self._owns_http_client:
            self.http_client.close()

    def _cipher(self) -> TokenCipher:
        if self.cipher is None:
            raise IntegrationServiceError(
                "integration_not_configured",
                "Connected-app credential encryption has not been configured.",
                503,
            )
        return self.cipher

    def _update_active_account(
        self,
        account: ConnectedAccountRecord,
        **changes: object,
    ) -> ConnectedAccountRecord:
        """Update an account without ever reversing a concurrent disconnect."""

        try:
            return self.storage.update_account(
                account.user_id,
                account.id,
                now=self.clock(),
                unless_disconnected=True,
                expected_connected_at=account.connected_at,
                **changes,
            )
        except RecordConflictError as error:
            raise IntegrationServiceError(
                "connection_disconnected",
                "The account was disconnected while this operation was running.",
                409,
            ) from error

    @staticmethod
    def _gmail_account_grant(
        settings: Mapping[str, object],
        connected_account_id: int,
    ) -> Mapping[str, object]:
        raw_grants = settings.get("account_grants", {})
        if not isinstance(raw_grants, dict):
            return {}
        grant = raw_grants.get(str(connected_account_id), {})
        return grant if isinstance(grant, dict) else {}

    @classmethod
    def _gmail_allowed_senders(
        cls,
        settings: Mapping[str, object],
        connected_account_id: int,
    ) -> Tuple[str, ...]:
        raw_values = cls._gmail_account_grant(
            settings,
            connected_account_id,
        ).get("allowed_senders", [])
        if not isinstance(raw_values, list):
            return ()
        values: List[str] = []
        for raw_value in raw_values:
            if not isinstance(raw_value, str):
                continue
            value = raw_value.strip().casefold()
            if value and value not in values:
                values.append(value)
        return tuple(values[:500])

    @classmethod
    def _gmail_allowed_categories(
        cls,
        settings: Mapping[str, object],
        connected_account_id: int,
    ) -> Tuple[str, ...]:
        raw_values = cls._gmail_account_grant(
            settings,
            connected_account_id,
        ).get("allowed_categories", [])
        if not isinstance(raw_values, list):
            return ()
        selected = {
            raw_value
            for raw_value in raw_values
            if isinstance(raw_value, str) and raw_value in GMAIL_PERMITTED_CATEGORIES
        }
        return tuple(
            category for category in GMAIL_PERMITTED_CATEGORIES if category in selected
        )

    def registry_response(self) -> IntegrationRegistryResponse:
        definitions: List[IntegrationDefinitionResponse] = []
        for definition in self.registry:
            status = definition.configuration_status(
                self.environ,
                settings=self.settings,
            )
            if not status.configured:
                availability = ApiAvailability.NOT_CONFIGURED
                if status.missing_environment_variables:
                    message = (
                        "Administrator setup required: "
                        + ", ".join(status.missing_environment_variables)
                    )
                else:
                    message = status.configuration_error or "Administrator setup is incomplete."
            else:
                availability = (
                    ApiAvailability.BETA
                    if definition.availability == IntegrationAvailability.BETA
                    else ApiAvailability.AVAILABLE
                )
                message = None
            definitions.append(
                IntegrationDefinitionResponse(
                    id=IntegrationId(definition.integration_id),
                    display_name=definition.display_name,
                    description=definition.description,
                    icon=definition.icon_identifier,
                    provider=definition.provider,
                    availability=availability,
                    configured=status.configured,
                    configuration_message=message,
                    required_environment_variables=list(
                        definition.required_environment_variables
                    ),
                    requested_scopes=list(definition.requested_oauth_permissions),
                    capabilities=list(definition.supported_capabilities),
                    can_read_content=definition.can_read_content,
                    can_modify_content=definition.can_modify_content,
                    supports_background_sync=definition.supports_background_sync,
                    requires_instance_origin=definition.requires_instance_origin,
                    beta=definition.availability == IntegrationAvailability.BETA,
                )
            )
        return IntegrationRegistryResponse(
            integrations=definitions,
            mock_mode=self.settings.mock_mode,
        )

    def _definition(self, integration_id: str):
        try:
            return self.registry.get(integration_id)
        except KeyError as error:
            raise IntegrationServiceError(
                "unknown_integration", "The requested integration is not supported.", 404
            ) from error

    def _configured_provider(self, integration_id: str):
        definition = self._definition(integration_id)
        status = definition.configuration_status(self.environ, settings=self.settings)
        if not status.configured:
            raise IntegrationServiceError(
                "integration_not_configured",
                "This integration has not been configured by the Sylas administrator.",
                503,
            )
        if self.settings.mock_mode:
            return None
        try:
            return self.provider_factory.create(integration_id)
        except (IntegrationConfigurationError, EncryptionConfigurationError) as error:
            raise IntegrationServiceError(
                "integration_not_configured",
                "This integration has not been configured by the Sylas administrator.",
                503,
            ) from error

    def _require_allowed_canvas_origin(self, origin: str) -> None:
        if self.settings.mock_mode:
            return
        raw = self.environ.get("CANVAS_ALLOWED_ORIGINS", "")
        allowed = set()
        for candidate in raw.split(","):
            if not candidate.strip():
                continue
            try:
                allowed.add(validate_canvas_origin(candidate.strip(), resolve=False))
            except CanvasOriginError as error:
                raise IntegrationServiceError(
                    "integration_not_configured",
                    "The Canvas institution allowlist is invalid.",
                    503,
                ) from error
        if origin not in allowed:
            raise IntegrationServiceError(
                "canvas_institution_not_approved",
                "This Canvas institution has not been approved by the Sylas administrator.",
                403,
            )

    def start_connection(
        self,
        *,
        user_id: int,
        integration_id: str,
        instance_url: Optional[str],
        mock_callback_uri: str,
    ) -> Tuple[str, datetime]:
        definition = self._definition(integration_id)
        provider = self._configured_provider(integration_id)
        instance_origin = None
        if definition.requires_instance_origin:
            if not instance_url:
                raise IntegrationServiceError(
                    "instance_url_required",
                    "Enter your school's Canvas HTTPS origin before connecting.",
                    422,
                )
            try:
                instance_origin = validate_canvas_origin(
                    instance_url,
                    resolve=not self.settings.mock_mode,
                    resolver=self.canvas_resolver,
                )
            except CanvasOriginError as error:
                raise IntegrationServiceError("invalid_canvas_origin", str(error), 422) from error
            self._require_allowed_canvas_origin(instance_origin)
        elif instance_url is not None:
            raise IntegrationServiceError(
                "unexpected_instance_url",
                "An institution URL is supported only for Canvas.",
                422,
            )

        state = secrets.token_urlsafe(48)
        expires_at = self.clock().astimezone(UTC) + OAUTH_STATE_LIFETIME
        metadata: Dict[str, object] = {
            "instance_origin": instance_origin,
            "is_mock": self.settings.mock_mode,
            # Bind the flow to the connection generations visible when it was
            # initiated. A later disconnect invalidates this authorization even
            # if its provider exchange was already in flight.
            "account_generations": {
                str(account.id): {
                    "connected_at": account.connected_at.isoformat(),
                    "disconnected_at": (
                        account.disconnected_at.isoformat()
                        if account.disconnected_at is not None
                        else None
                    ),
                }
                for account in self.storage.list_accounts(
                    user_id,
                    integration_type=integration_id,
                    include_disconnected=True,
                )
            },
        }
        if self.settings.mock_mode:
            redirect_uri = mock_callback_uri
            encrypted_verifier = None
            authorization_url = (
                f"{mock_callback_uri}?"
                + urlencode({"state": state, "code": "development-mock"})
            )
        else:
            assert provider is not None
            redirect_uri = provider.redirect_uri  # type: ignore[attr-defined]
            if integration_id in {"gmail", "google_calendar", "canvas", "github"}:
                verifier, challenge = _pkce_pair()
                encrypted_verifier = self._cipher().encrypt(verifier)
            else:
                challenge = None
                encrypted_verifier = None
            authorization_url = provider.get_authorization_url(
                state=state,
                redirect_uri=redirect_uri,
                code_challenge=challenge,
                instance_origin=instance_origin,
            ).url
        self.storage.insert_oauth_state(
            state_hash=_state_hash(state),
            user_id=user_id,
            provider=definition.provider,
            integration_type=integration_id,
            redirect_uri=redirect_uri,
            encrypted_code_verifier=encrypted_verifier,
            metadata=metadata,
            expires_at=expires_at,
            now=self.clock(),
        )
        self.storage.append_audit_event(
            user_id=user_id,
            action="integration.authorization_started",
            provider=definition.provider,
            safe_details={"integration_type": integration_id, "mock": self.settings.mock_mode},
            occurred_at=self.clock(),
        )
        return authorization_url, expires_at

    def complete_callback(
        self,
        *,
        user_id: int,
        integration_id: str,
        state: str,
        code: Optional[str],
        provider_error: Optional[str],
        mock_callback_uri: str,
    ) -> ConnectedAccountRecord:
        definition = self._definition(integration_id)
        provider = self._configured_provider(integration_id)
        if self.settings.mock_mode:
            redirect_uri = mock_callback_uri
        else:
            assert provider is not None
            redirect_uri = provider.redirect_uri  # type: ignore[attr-defined]
        record = self.storage.consume_oauth_state(
            state_hash=_state_hash(state),
            user_id=user_id,
            provider=definition.provider,
            integration_type=integration_id,
            redirect_uri=redirect_uri,
            now=self.clock(),
        )
        if record is None:
            raise IntegrationServiceError(
                "invalid_oauth_state",
                "The authorization request is missing, expired, already used, or does not match this user.",
                400,
            )
        if provider_error:
            self.storage.append_audit_event(
                user_id=user_id,
                action="integration.authorization_failed",
                provider=definition.provider,
                outcome="denied",
                safe_details={"integration_type": integration_id},
                occurred_at=self.clock(),
            )
            raise IntegrationServiceError(
                "authorization_denied",
                "The provider did not authorize this connection.",
                400,
            )
        if not code:
            raise IntegrationServiceError(
                "authorization_code_missing",
                "The provider callback did not include an authorization code.",
                400,
            )
        instance_origin = record.metadata.get("instance_origin")
        instance_origin = instance_origin if isinstance(instance_origin, str) else None
        if integration_id == "canvas" and instance_origin:
            self._require_allowed_canvas_origin(instance_origin)
        if self.settings.mock_mode:
            identity = IntegrationIdentity(
                external_account_id=f"development-mock-{integration_id}",
                email=(
                    "mock-user@example.invalid"
                    if integration_id in {"gmail", "google_calendar"}
                    else None
                ),
                display_name="Development mock account",
                workspace_or_instance_name=(
                    instance_origin.split("//", 1)[-1]
                    if instance_origin
                    else "Development mock workspace"
                ),
                workspace_or_instance_url=instance_origin,
            )
            tokens = None
        else:
            assert provider is not None
            verifier = None
            if record.encrypted_code_verifier:
                try:
                    verifier = self._cipher().decrypt(record.encrypted_code_verifier)
                except TokenDecryptionError as error:
                    raise IntegrationServiceError(
                        "oauth_state_unavailable",
                        "The authorization request could not be completed safely.",
                        400,
                    ) from error
            try:
                tokens = provider.exchange_authorization_code(
                    code=code,
                    redirect_uri=record.redirect_uri,
                    code_verifier=verifier,
                    instance_origin=instance_origin,
                )
                missing_scopes = _missing_required_scopes(
                    definition.provider,
                    definition.requested_oauth_permissions,
                    tokens.granted_scopes,
                )
                if missing_scopes:
                    try:
                        provider.revoke_connection(
                            tokens, instance_origin=instance_origin
                        )
                    except ProviderRequestError:
                        pass
                    raise IntegrationServiceError(
                        "permissions_incomplete",
                        "The provider did not grant every permission required for this integration. Reauthorization is required.",
                        409,
                    )
                identity = provider.get_identity(tokens, instance_origin=instance_origin)
            except IntegrationServiceError:
                raise
            except ProviderRequestError as error:
                raise IntegrationServiceError(error.code, error.safe_message, 502) from error

        existing = next(
            (
                account
                for account in self.storage.list_accounts(
                    user_id, integration_type=integration_id, include_disconnected=True
                )
                if account.external_account_id == identity.external_account_id
            ),
            None,
        )
        if existing is not None:
            raw_generations = record.metadata.get("account_generations")
            generations = raw_generations if isinstance(raw_generations, dict) else {}
            raw_generation = generations.get(str(existing.id))
            generation = raw_generation if isinstance(raw_generation, dict) else None
            expected_connected = (
                generation.get("connected_at") if generation is not None else None
            )
            expected_disconnected = (
                generation.get("disconnected_at") if generation is not None else None
            )
            current_disconnected = (
                existing.disconnected_at.isoformat()
                if existing.disconnected_at is not None
                else None
            )
            if (
                not isinstance(expected_connected, str)
                or expected_connected != existing.connected_at.isoformat()
                or expected_disconnected != current_disconnected
            ):
                # Never let an OAuth exchange that predates a disconnect restore
                # credentials. Tokens remain in memory and are discarded.
                raise IntegrationServiceError(
                    "authorization_superseded",
                    "This authorization was superseded by a newer connection action. Start again.",
                    409,
                )
        now = self.clock()
        encrypted_access = (
            self._cipher().encrypt(tokens.access_token) if tokens is not None else None
        )
        encrypted_refresh = (
            self._cipher().encrypt(tokens.refresh_token)
            if tokens is not None and tokens.refresh_token
            else (existing.encrypted_refresh_token if existing is not None else None)
        )
        scopes: Sequence[str] = (
            tokens.granted_scopes if tokens is not None else definition.requested_oauth_permissions
        )
        if existing is None:
            account = self.storage.create_account(
                user_id=user_id,
                integration_type=integration_id,
                provider=definition.provider,
                external_account_id=identity.external_account_id,
                external_account_email=identity.email,
                external_account_name=identity.display_name,
                workspace_or_instance_name=identity.workspace_or_instance_name,
                workspace_or_instance_url=identity.workspace_or_instance_url,
                encrypted_access_token=encrypted_access,
                encrypted_refresh_token=encrypted_refresh,
                token_expires_at=tokens.expires_at if tokens is not None else None,
                granted_scopes=scopes,
                connection_status="connected",
                connected_at=now,
                is_mock=self.settings.mock_mode,
                now=now,
            )
        else:
            account = self.storage.update_account(
                user_id,
                existing.id,
                now=now,
                external_account_email=identity.email,
                external_account_name=identity.display_name,
                workspace_or_instance_name=identity.workspace_or_instance_name,
                workspace_or_instance_url=identity.workspace_or_instance_url,
                encrypted_access_token=encrypted_access,
                encrypted_refresh_token=encrypted_refresh,
                token_expires_at=tokens.expires_at if tokens is not None else None,
                granted_scopes=tuple(scopes),
                connection_status="connected",
                connected_at=now,
                disconnected_at=None,
                last_error_code=None,
                last_error_message_safe=None,
                is_mock=self.settings.mock_mode,
            )
        if integration_id == "gmail" and self.storage.get_settings(user_id, "gmail") is None:
            self.storage.update_settings(
                user_id=user_id,
                integration_type="gmail",
                content_access_mode="ask_before_reading",
                now=now,
            )
        self.storage.append_audit_event(
            user_id=user_id,
            connected_account_id=account.id,
            provider=definition.provider,
            action="integration.connected",
            safe_details={"integration_type": integration_id, "mock": account.is_mock},
            occurred_at=now,
        )
        return account

    def resolve_oauth_integration(
        self,
        *,
        user_id: int,
        state: str,
        provider: str,
    ) -> str:
        record = self.storage.get_pending_oauth_state(
            state_hash=_state_hash(state),
            user_id=user_id,
            provider=provider,
            now=self.clock(),
        )
        if record is None:
            raise IntegrationServiceError(
                "invalid_oauth_state",
                "The authorization request is missing, expired, already used, or does not match this user.",
                400,
            )
        definition = self._definition(record.integration_type)
        if definition.provider != provider:
            raise IntegrationServiceError(
                "invalid_oauth_state",
                "The authorization request does not match this provider.",
                400,
            )
        return record.integration_type

    def _tokens_for_account(
        self,
        account: ConnectedAccountRecord,
    ) -> Tuple[object, TokenBundle]:
        if account.connection_status == "disconnected":
            raise IntegrationServiceError(
                "connection_disconnected",
                "Reconnect this account before using provider access.",
                409,
            )
        definition = self._definition(account.integration_type)
        missing_scopes = _missing_required_scopes(
            definition.provider,
            definition.requested_oauth_permissions,
            account.granted_scopes,
        )
        if missing_scopes:
            self._update_active_account(
                account,
                connection_status="action_required",
                last_error_code="permissions_changed",
                last_error_message_safe=(
                    "Reconnect this integration to approve its current permissions."
                ),
            )
            raise IntegrationServiceError(
                "permissions_changed",
                "Reconnect this integration to approve its current permissions.",
                409,
            )
        if account.integration_type == "canvas" and account.workspace_or_instance_url:
            self._require_allowed_canvas_origin(account.workspace_or_instance_url)
        provider = self._configured_provider(account.integration_type)
        if provider is None:
            raise IntegrationServiceError(
                "mock_connection", "Mock connections do not contain OAuth credentials.", 409
            )
        if not account.encrypted_access_token:
            self._update_active_account(
                account,
                connection_status="expired",
                last_error_code="credentials_missing",
                last_error_message_safe="Reconnect this integration to continue.",
            )
            raise IntegrationServiceError(
                "credentials_missing", "Reconnect this integration to continue.", 409
            )
        try:
            access_token = self._cipher().decrypt(account.encrypted_access_token)
            refresh_token = (
                self._cipher().decrypt(account.encrypted_refresh_token)
                if account.encrypted_refresh_token
                else None
            )
        except TokenDecryptionError as error:
            self._update_active_account(
                account,
                connection_status="action_required",
                last_error_code="credential_decryption_failed",
                last_error_message_safe="Reconnect this integration to restore access.",
            )
            raise IntegrationServiceError(
                "credential_decryption_failed",
                "Reconnect this integration to restore access.",
                409,
            ) from error
        tokens = TokenBundle(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_at=account.token_expires_at,
            granted_scopes=account.granted_scopes,
        )
        if (
            account.token_expires_at is not None
            and account.token_expires_at <= self.clock().astimezone(UTC) + TOKEN_REFRESH_SKEW
        ):
            if not refresh_token:
                self._update_active_account(
                    account,
                    connection_status="expired",
                    last_error_code="token_expired",
                    last_error_message_safe="Reconnect this integration to continue.",
                )
                raise IntegrationServiceError(
                    "token_expired", "Reconnect this integration to continue.", 409
                )
            try:
                refreshed = provider.refresh_access_token(
                    refresh_token,
                    instance_origin=account.workspace_or_instance_url,
                )
            except ProviderRequestError as error:
                status_value = "action_required" if error.action_required else "error"
                self._update_active_account(
                    account,
                    connection_status=status_value,
                    last_error_code=error.code,
                    last_error_message_safe=error.safe_message,
                )
                raise IntegrationServiceError(error.code, error.safe_message, 502) from error
            refresh_value = refreshed.refresh_token or refresh_token
            refreshed_scopes = refreshed.granted_scopes or account.granted_scopes
            missing_refreshed_scopes = _missing_required_scopes(
                definition.provider,
                definition.requested_oauth_permissions,
                refreshed_scopes,
            )
            if missing_refreshed_scopes:
                self._update_active_account(
                    account,
                    connection_status="action_required",
                    last_error_code="permissions_changed",
                    last_error_message_safe=(
                        "Reconnect this integration to approve its current permissions."
                    ),
                )
                raise IntegrationServiceError(
                    "permissions_changed",
                    "Reconnect this integration to approve its current permissions.",
                    409,
                )
            self._update_active_account(
                account,
                encrypted_access_token=self._cipher().encrypt(refreshed.access_token),
                encrypted_refresh_token=self._cipher().encrypt(refresh_value),
                token_expires_at=refreshed.expires_at,
                granted_scopes=refreshed_scopes,
                connection_status="connected",
                last_error_code=None,
                last_error_message_safe=None,
            )
            tokens = TokenBundle(
                access_token=refreshed.access_token,
                refresh_token=refresh_value,
                expires_at=refreshed.expires_at,
                granted_scopes=refreshed_scopes,
            )
            self.storage.append_audit_event(
                user_id=account.user_id,
                connected_account_id=account.id,
                provider=account.provider,
                action="integration.token_refreshed",
                occurred_at=self.clock(),
            )
        return provider, tokens

    def enqueue_sync(
        self,
        *,
        user_id: int,
        account_id: int,
        idempotency_key: Optional[str] = None,
    ) -> Tuple[IntegrationSyncRecord, bool]:
        account = self.storage.get_account(user_id, account_id)
        if account.connection_status == "disconnected":
            raise IntegrationServiceError(
                "connection_disconnected", "Reconnect this account before syncing.", 409
            )
        definition = self._definition(account.integration_type)
        if not definition.supports_background_sync:
            raise IntegrationServiceError(
                "sync_not_available",
                "Activity synchronization is not available for this integration yet.",
                409,
            )
        if not account.is_mock:
            self._configured_provider(account.integration_type)
        sync, created = self.storage.enqueue_sync(
            user_id=user_id,
            connected_account_id=account_id,
            sync_type="full",
            idempotency_key=idempotency_key,
            now=self.clock(),
        )
        if created:
            self.storage.append_audit_event(
                user_id=user_id,
                connected_account_id=account_id,
                provider=account.provider,
                action="integration.sync_requested",
                occurred_at=self.clock(),
            )
        return sync, created

    def _mock_sync(self, account: ConnectedAccountRecord) -> SyncResult:
        now = self.clock().astimezone(UTC)
        common = {"mock": True, "body_stored": False}
        if account.integration_type == "gmail":
            activity = NormalizedActivity(
                external_activity_id="mock-email-1",
                activity_type="email_received",
                title="[Mock] Email from Academic Advisor",
                summary="Unread email metadata",
                source_name="Gmail development mock",
                source_url="https://mail.google.com/mail/u/0/#inbox/mock-email-1",
                occurred_at=now - timedelta(minutes=18),
                importance="high",
                status="unread",
                requires_attention=True,
                content_access_state="metadata_only",
                metadata={
                    **common,
                    "message_id": "mock-email-1",
                    "thread_id": "mock-thread-1",
                    "sender_name": "Academic Advisor",
                    "sender_address": "advisor@example.invalid",
                    "subject": "Mock: degree plan review",
                    "labels": ["INBOX", "UNREAD", "IMPORTANT"],
                    "flagged_reason": "Development mock marked this metadata as important.",
                    "open_url": "https://mail.google.com/",
                },
            )
            return SyncResult(activities=(activity,), items_examined=1)
        if account.integration_type == "google_calendar":
            start = now + timedelta(hours=2)
            activity = NormalizedActivity(
                external_activity_id="mock-calendar-event-1",
                activity_type="calendar_event",
                title="[Mock] Study group",
                summary="Development mock calendar event",
                source_name="Google Calendar development mock",
                source_url="https://calendar.google.com/",
                occurred_at=start,
                importance="high",
                status="scheduled",
                requires_attention=True,
                content_access_state="metadata_only",
                metadata={
                    **common,
                    "start_at": start.isoformat(),
                    "end_at": (start + timedelta(hours=1)).isoformat(),
                    "all_day": False,
                    "calendar_id": "mock",
                    "cancelled": False,
                },
            )
            return SyncResult(activities=(activity,), items_examined=1)
        if account.integration_type == "canvas":
            due = now + timedelta(days=1)
            activity = NormalizedActivity(
                external_activity_id="mock-assignment-1",
                activity_type="assignment_due",
                title="[Mock] Connected-app reflection",
                summary="Demo Course · due soon",
                source_name="Canvas development mock",
                source_url=account.workspace_or_instance_url,
                occurred_at=due,
                importance="high",
                status="due_soon",
                requires_attention=True,
                content_access_state="metadata_only",
                metadata={**common, "course_name": "Demo Course", "due_at": due.isoformat()},
            )
            return SyncResult(activities=(activity,), items_examined=1)
        return SyncResult()

    def _sync_cursor(self, account: ConnectedAccountRecord) -> Optional[str]:
        if account.integration_type != "google_calendar":
            return None
        setting = self.storage.get_settings(account.user_id, account.integration_type)
        if setting is None:
            return None
        cursors = setting.settings.get("sync_cursors")
        if not isinstance(cursors, dict):
            return None
        value = cursors.get(str(account.id))
        return value if isinstance(value, str) and value else None

    def _store_sync_cursor(
        self,
        account: ConnectedAccountRecord,
        sync_id: int,
        cursor: Optional[str],
    ) -> None:
        if account.integration_type != "google_calendar":
            return
        self.storage.update_calendar_sync_cursor(
            user_id=account.user_id,
            connected_account_id=account.id,
            sync_id=sync_id,
            expected_connected_at=account.connected_at,
            sync_cursor=cursor,
            now=self.clock(),
        )

    def run_sync(self, *, user_id: int, sync_id: int) -> IntegrationSyncRecord:
        try:
            sync = self.storage.claim_sync(user_id, sync_id, now=self.clock())
        except (RecordConflictError, RecordNotFoundError):
            return self.storage.get_sync(user_id, sync_id)
        account = self.storage.get_account(user_id, sync.connected_account_id)
        if account.connection_status == "disconnected":
            try:
                return self.storage.finish_sync(
                    user_id, sync_id, status="cancelled", now=self.clock()
                )
            except RecordConflictError:
                return self.storage.get_sync(user_id, sync_id)
        try:
            rebuild_calendar_cache = False
            if account.is_mock:
                result = self._mock_sync(account)
            else:
                provider, tokens = self._tokens_for_account(account)
                identity = _identity_from_account(account)
                result = None
                cursor = self._sync_cursor(account)
                if (
                    account.integration_type == "google_calendar"
                    and cursor is None
                    and self.storage.count_activities(
                        user_id,
                        connected_account_id=account.id,
                    )
                    > 0
                ):
                    # A prior expired-cursor rebuild may have preserved the old
                    # cache after a transient full-fetch failure. The next
                    # cursorless success must still replace that cache.
                    rebuild_calendar_cache = True
                for attempt in range(MAX_SYNC_ATTEMPTS):
                    try:
                        result = provider.sync_activity(tokens, identity, cursor=cursor)
                        break
                    except ProviderRequestError as error:
                        if (
                            error.code == "provider_state_expired"
                            and account.integration_type == "google_calendar"
                            and cursor is not None
                        ):
                            # Keep the last known-good calendar visible until a
                            # complete replacement page set has been fetched.
                            # Clearing it here would turn a transient rebuild
                            # failure into an empty schedule.
                            rebuild_calendar_cache = True
                            self._store_sync_cursor(account, sync_id, None)
                            cursor = None
                            self.storage.increment_sync_retry(
                                user_id, sync_id, now=self.clock()
                            )
                            continue
                        retryable = error.code in {
                            "provider_rate_limited",
                            "provider_timeout",
                            "provider_unreachable",
                            "provider_unavailable",
                        }
                        if not retryable or attempt + 1 >= MAX_SYNC_ATTEMPTS:
                            raise
                        self.storage.increment_sync_retry(user_id, sync_id, now=self.clock())
                        # Respect an explicit provider cooldown. Keep the wait
                        # bounded so one provider cannot monopolize the
                        # development-safe worker indefinitely; absent a
                        # header, use a conventional bounded exponential wait.
                        delay = min(
                            float(error.retry_after_seconds or (2 ** attempt)),
                            30.0,
                        )
                        self.sleeper(delay)
                assert result is not None

            # A disconnect may have cancelled this job while provider I/O was in flight.
            current_account = self.storage.get_account(user_id, account.id)
            if (
                current_account.connection_status == "disconnected"
                or current_account.connected_at != account.connected_at
            ):
                try:
                    return self.storage.finish_sync(
                        user_id, sync_id, status="cancelled", now=self.clock()
                    )
                except RecordConflictError:
                    return self.storage.get_sync(user_id, sync_id)
            if rebuild_calendar_cache:
                removed_activities = self.storage.delete_activities_for_running_sync(
                    user_id=user_id,
                    connected_account_id=account.id,
                    sync_id=sync_id,
                    expected_connected_at=account.connected_at,
                )
                self.storage.append_audit_event(
                    user_id=user_id,
                    connected_account_id=account.id,
                    provider=account.provider,
                    action="integration.sync_state_rebuilt",
                    safe_details={
                        "reason": "provider_state_expired",
                        "removed_activity_records": removed_activities,
                    },
                    occurred_at=self.clock(),
                )
            elif account.integration_type == "canvas":
                # Canvas returns a bounded current student snapshot rather than
                # a deletion cursor. Replace it only after every collection has
                # completed, so submitted/removed assignments do not stay stale.
                removed_activities = self.storage.delete_activities_for_running_sync(
                    user_id=user_id,
                    connected_account_id=account.id,
                    sync_id=sync_id,
                    expected_connected_at=account.connected_at,
                )
                self.storage.append_audit_event(
                    user_id=user_id,
                    connected_account_id=account.id,
                    provider=account.provider,
                    action="integration.sync_cache_replaced",
                    safe_details={
                        "reason": "provider_full_snapshot",
                        "removed_activity_records": removed_activities,
                    },
                    occurred_at=self.clock(),
                )
            existing_ids = {
                item.external_activity_id
                for item in self.storage.list_activities(
                    user_id, connected_account_id=account.id, limit=500
                )
            }
            gmail_mode = GmailPrivacyMode.ASK_BEFORE_READING.value
            gmail_allowed_senders: set[str] = set()
            gmail_allowed_categories: set[str] = set()
            if account.integration_type == "gmail":
                gmail_settings = self.storage.get_settings(user_id, "gmail")
                if gmail_settings is not None:
                    gmail_mode = gmail_settings.content_access_mode
                    gmail_allowed_senders = set(
                        self._gmail_allowed_senders(gmail_settings.settings, account.id)
                    )
                    gmail_allowed_categories = set(
                        self._gmail_allowed_categories(gmail_settings.settings, account.id)
                    )
            created = 0
            updated = 0
            for activity in result.activities:
                self.storage.upsert_activity(
                    user_id=user_id,
                    connected_account_id=account.id,
                    provider=account.integration_type,
                    external_activity_id=activity.external_activity_id,
                    activity_type=activity.activity_type,
                    title=activity.title,
                    summary=activity.summary,
                    source_name=activity.source_name,
                    source_url=activity.source_url,
                    occurred_at=activity.occurred_at,
                    importance=activity.importance,
                    status=activity.status,
                    requires_attention=activity.requires_attention,
                    contains_sensitive_content=activity.contains_sensitive_content,
                    content_access_state=activity.content_access_state or "metadata_only",
                    metadata=activity.metadata,
                    expected_connected_at=account.connected_at,
                    required_running_sync_id=sync_id,
                    now=self.clock(),
                )
                if activity.external_activity_id in existing_ids:
                    updated += 1
                else:
                    created += 1
                    existing_ids.add(activity.external_activity_id)
                if (
                    account.integration_type == "gmail"
                    and activity.requires_attention
                    and gmail_mode != GmailPrivacyMode.METADATA_ONLY.value
                ):
                    metadata = activity.metadata
                    permission_record = self.storage.create_permission(
                        user_id=user_id,
                        connected_account_id=account.id,
                        provider="gmail",
                        external_content_id=activity.external_activity_id,
                        content_type="email",
                        sender_name=(
                            metadata.get("sender_name")
                            if isinstance(metadata.get("sender_name"), str)
                            else None
                        ),
                        sender_address=(
                            metadata.get("sender_address")
                            if isinstance(metadata.get("sender_address"), str)
                            else None
                        ),
                        subject_or_title=(
                            metadata.get("subject")
                            if isinstance(metadata.get("subject"), str)
                            else activity.title
                        ),
                        received_at=activity.occurred_at,
                        sensitivity_reason=(
                            metadata.get("flagged_reason")
                            if isinstance(metadata.get("flagged_reason"), str)
                            else "Message metadata may require attention."
                        ),
                        expires_at=self.clock().astimezone(UTC) + timedelta(days=14),
                        expected_connected_at=account.connected_at,
                        required_running_sync_id=sync_id,
                        now=self.clock(),
                    )
                    sender = metadata.get("sender_address")
                    sender_is_allowed = (
                        isinstance(sender, str)
                        and sender.casefold() in gmail_allowed_senders
                    )
                    raw_labels = metadata.get("labels", [])
                    labels = {
                        item
                        for item in raw_labels
                        if isinstance(item, str)
                    } if isinstance(raw_labels, list) else set()
                    category_is_allowed = bool(
                        labels.intersection(gmail_allowed_categories)
                    )
                    if (
                        permission_record.permission_status == "pending"
                        and (
                            sender_is_allowed
                            or (
                                gmail_mode == GmailPrivacyMode.AUTO_READ_PERMITTED.value
                                and category_is_allowed
                            )
                        )
                    ):
                        try:
                            self.decide_permission(
                                user_id=user_id,
                                permission_id=permission_record.id,
                                # The durable sender/category grant already lives in
                                # settings. This decision authorizes only this body.
                                decision="allowed_once",
                            )
                        except (IntegrationServiceError, RecordConflictError):
                            # The sync remains useful even if separately-authorized
                            # content processing cannot complete.
                            pass
            self._store_sync_cursor(account, sync_id, result.next_cursor)
            finished = self.storage.finish_sync(
                user_id,
                sync_id,
                status="succeeded",
                items_examined=result.items_examined,
                items_created=created,
                items_updated=updated,
                now=self.clock(),
            )
            self.storage.append_audit_event(
                user_id=user_id,
                connected_account_id=account.id,
                provider=account.provider,
                action="integration.sync_completed",
                safe_details={"items_created": created, "items_updated": updated},
                occurred_at=self.clock(),
            )
            return finished
        except IntegrationServiceError as error:
            return self._finish_failed_sync(user_id, sync_id, account, error.code, error.safe_message)
        except RecordConflictError:
            current = self.storage.get_sync(user_id, sync_id)
            if current.status in {"succeeded", "failed", "cancelled"}:
                return current
            return self._finish_failed_sync(
                user_id,
                sync_id,
                account,
                "connection_changed",
                "Synchronization stopped because the connected account changed.",
            )
        except ProviderRequestError as error:
            if error.action_required:
                self._update_active_account(
                    account,
                    connection_status="action_required",
                    last_error_code=error.code,
                    last_error_message_safe=error.safe_message,
                )
            return self._finish_failed_sync(
                user_id, sync_id, account, error.code, error.safe_message
            )
        except Exception:
            # Provider bodies, tokens, and exception reprs intentionally do not
            # cross the persistence/API boundary.
            return self._finish_failed_sync(
                user_id,
                sync_id,
                account,
                "sync_internal_error",
                "Synchronization could not be completed safely.",
            )

    def _finish_failed_sync(
        self,
        user_id: int,
        sync_id: int,
        account: ConnectedAccountRecord,
        code: str,
        message: str,
    ) -> IntegrationSyncRecord:
        try:
            finished = self.storage.finish_sync(
                user_id,
                sync_id,
                status="failed",
                safe_error_code=code,
                safe_error_message=message,
                now=self.clock(),
            )
        except RecordConflictError:
            finished = self.storage.get_sync(user_id, sync_id)
        if code in {
            "authorization_revoked",
            "provider_forbidden",
            "credentials_missing",
            "credential_decryption_failed",
            "token_expired",
            "permissions_changed",
        }:
            desired_status = "expired" if code == "token_expired" else "action_required"
            try:
                self._update_active_account(
                    account,
                    connection_status=desired_status,
                    last_error_code=code,
                    last_error_message_safe=message,
                )
            except IntegrationServiceError as error:
                if error.code != "connection_disconnected":
                    raise
        if finished.status != "cancelled":
            self.storage.append_audit_event(
                user_id=user_id,
                connected_account_id=account.id,
                provider=account.provider,
                action="integration.sync_failed",
                outcome="error",
                safe_details={"safe_error_code": code},
                occurred_at=self.clock(),
            )
        return finished

    def recover_stale_syncs(self, user_id: int = 1) -> List[IntegrationSyncRecord]:
        self.storage.purge_oauth_states(user_id=user_id, now=self.clock())
        return self.storage.recover_stale_syncs(
            user_id,
            stale_before=self.clock().astimezone(UTC) - STALE_SYNC_AGE,
            now=self.clock(),
            max_retry_count=3,
        )

    def _clear_account_scoped_settings(self, account: ConnectedAccountRecord) -> bool:
        if account.integration_type not in {"gmail", "google_calendar"}:
            return False
        current = self.storage.get_settings(account.user_id, account.integration_type)
        if current is None:
            return False
        settings = dict(current.settings)
        changed = False
        if account.integration_type == "gmail":
            # Global keys came from an early pre-account-scoping build and are
            # inert, but remove them while touching this settings record.
            changed = settings.pop("allowed_senders", None) is not None or changed
            changed = settings.pop("allowed_categories", None) is not None or changed
            raw_grants = settings.get("account_grants", {})
            grants = dict(raw_grants) if isinstance(raw_grants, dict) else {}
            if grants.pop(str(account.id), None) is not None:
                settings["account_grants"] = grants
                changed = True
        else:
            raw_cursors = settings.get("sync_cursors", {})
            cursors = dict(raw_cursors) if isinstance(raw_cursors, dict) else {}
            if cursors.pop(str(account.id), None) is not None:
                settings["sync_cursors"] = cursors
                changed = True
        if changed:
            self.storage.update_settings(
                user_id=account.user_id,
                integration_type=account.integration_type,
                content_access_mode=current.content_access_mode,
                settings=settings,
                now=self.clock(),
            )
        return changed

    def disconnect(self, *, user_id: int, account_id: int) -> ConnectedAccountRecord:
        # Remove local authority first. The pre-disconnect snapshot is retained
        # only long enough for best-effort remote revocation and is never logged.
        (
            account,
            disconnected,
            active_identity_siblings,
            removed_activities,
            removed_permissions,
            removed_account_settings,
        ) = (
            self.storage.disconnect_account_with_active_sibling_count(
                user_id, account_id, now=self.clock()
            )
        )

        revoke_error = None
        revoke_attempted = False
        # Gmail and Calendar use the same Google client and revoking either
        # refresh token revokes that shared grant. Defer until the final active
        # Google connection for this external identity is disconnected.
        revoke_deferred = bool(
            account.provider == "google"
            and account.external_account_id
            and active_identity_siblings > 0
            and not account.is_mock
            and account.encrypted_access_token
        )
        if (
            not revoke_deferred
            and not account.is_mock
            and account.encrypted_access_token
        ):
            revoke_attempted = True
            try:
                provider = self._configured_provider(account.integration_type)
                if provider is None:
                    raise IntegrationServiceError(
                        "integration_not_configured",
                        "Provider revocation is unavailable for this connection.",
                        503,
                    )
                if (
                    account.integration_type == "canvas"
                    and account.workspace_or_instance_url
                ):
                    self._require_allowed_canvas_origin(account.workspace_or_instance_url)
                access_token = self._cipher().decrypt(account.encrypted_access_token)
                refresh_token = (
                    self._cipher().decrypt(account.encrypted_refresh_token)
                    if account.encrypted_refresh_token
                    else None
                )
                tokens = TokenBundle(
                    access_token=access_token,
                    refresh_token=refresh_token,
                    expires_at=account.token_expires_at,
                    granted_scopes=account.granted_scopes,
                )
                provider.revoke_connection(
                    tokens,
                    instance_origin=account.workspace_or_instance_url,
                )
            except (IntegrationServiceError, ProviderRequestError, TokenDecryptionError) as error:
                revoke_error = getattr(error, "code", "revocation_failed")
            except Exception:
                revoke_error = "revocation_failed"
        self.storage.append_audit_event(
            user_id=user_id,
            connected_account_id=account_id,
            provider=account.provider,
            action="integration.disconnected",
            outcome="partial" if revoke_error else "success",
            safe_details={
                "provider_revocation_attempted": revoke_attempted,
                "provider_revocation_confirmed": revoke_attempted and revoke_error is None,
                "provider_revocation_deferred_shared_identity": revoke_deferred,
                "removed_activity_records": removed_activities,
                "removed_permission_records": removed_permissions,
                "removed_account_settings": removed_account_settings,
            },
            occurred_at=self.clock(),
        )
        return disconnected

    def delete_connection(self, *, user_id: int, account_id: int) -> None:
        """Permanently remove one owned account and all dependent local data."""

        account = self.storage.get_account(user_id, account_id)
        if account.connection_status != "disconnected":
            self.disconnect(user_id=user_id, account_id=account_id)
        else:
            self._clear_account_scoped_settings(account)
        self.storage.delete_account(user_id, account_id)

    def _record_gmail_processing_failure(
        self,
        *,
        user_id: int,
        account: ConnectedAccountRecord,
        permission: ContentPermissionRecord,
        error_code: str,
        error_message: str,
        action_required: bool,
    ) -> None:
        """Persist only a safe failure marker and restore an explicit retry step."""

        # Reopen first so even a later local persistence failure cannot leave a
        # consumed permission that the user has no way to retry. The body itself
        # remains only in the failed call's memory and is never passed here.
        self.storage.reopen_permission_after_processing_failure(
            user_id, permission.id
        )
        self._update_active_account(
            account,
            connection_status="action_required" if action_required else "error",
            last_error_code=error_code,
            last_error_message_safe=error_message,
        )
        self.storage.upsert_activity(
            user_id=user_id,
            connected_account_id=account.id,
            expected_connected_at=account.connected_at,
            provider="gmail",
            external_activity_id=permission.external_content_id,
            activity_type="email_received",
            title=f"Email from {permission.sender_name or permission.sender_address or 'sender'}",
            summary="Content access was granted, but processing did not complete.",
            source_name="Gmail",
            source_url=(
                "https://mail.google.com/mail/u/0/#inbox/"
                + quote(permission.external_content_id, safe="")
            ),
            occurred_at=permission.received_at,
            importance="high",
            status="processing_failed",
            requires_attention=True,
            contains_sensitive_content=False,
            content_access_state="permission_granted",
            metadata={
                "permission_id": permission.id,
                "body_stored": False,
                "safe_error_code": error_code,
                "retry_requires_permission": True,
            },
            now=self.clock(),
        )
        self.storage.append_audit_event(
            user_id=user_id,
            connected_account_id=account.id,
            provider="google",
            action="integration.content_processing_failed",
            outcome="error",
            safe_details={
                "safe_error_code": error_code,
                "body_stored": False,
                "permission_reopened": True,
            },
            occurred_at=self.clock(),
        )

    def decide_permission(
        self,
        *,
        user_id: int,
        permission_id: int,
        decision: str,
    ) -> ContentPermissionRecord:
        permission = self.storage.get_permission(user_id, permission_id)
        account = self.storage.get_account(user_id, permission.connected_account_id)
        if account.integration_type != "gmail" or permission.content_type != "email":
            raise IntegrationServiceError(
                "unsupported_permission", "This content permission is not supported.", 422
            )
        if decision == "denied":
            decided = self.storage.decide_permission(
                user_id, permission_id, decision="denied", now=self.clock()
            )
            self.storage.append_audit_event(
                user_id=user_id,
                connected_account_id=account.id,
                provider="google",
                action="integration.content_denied",
                occurred_at=self.clock(),
            )
            return decided
        if decision not in {"allowed_once", "always_allowed"}:
            raise IntegrationServiceError(
                "invalid_permission_decision", "The permission decision is invalid.", 422
            )
        scope = "this_item" if decision == "allowed_once" else "this_sender"
        # The conditional permission transition is the authorization boundary.
        # Persist broader sender access only after that transition wins, so an
        # expired or concurrently decided prompt can never leak a durable grant.
        decided = self.storage.decide_permission(
            user_id,
            permission_id,
            decision=decision,
            permission_scope=scope,
            connected_account_id=account.id,
            expected_connected_at=account.connected_at,
            gmail_sender_grant=(
                permission.sender_address
                if decision == "always_allowed" and permission.sender_address
                else None
            ),
            now=self.clock(),
        )
        if account.is_mock:
            summary = (
                "Development mock content reviewed locally. No message body was fetched or stored."
            )
            processor_metadata = {"mock": True, "body_stored": False, "model_used": False}
            action_candidate = None
        else:
            try:
                provider, tokens = self._tokens_for_account(account)
                if not isinstance(provider, GmailProvider):
                    raise IntegrationServiceError(
                        "provider_mismatch", "The Gmail connection is invalid.", 409
                    )
                retrieved = provider.retrieve_message_for_review(
                    tokens, permission.external_content_id
                )
            except (IntegrationServiceError, ProviderRequestError) as error:
                error_code = getattr(error, "code", "content_processing_failed")
                error_message = getattr(
                    error,
                    "safe_message",
                    "The permitted content could not be processed safely.",
                )
                self._record_gmail_processing_failure(
                    user_id=user_id,
                    account=account,
                    permission=permission,
                    error_code=error_code,
                    error_message=error_message,
                    action_required=error_code
                    in {
                        "authorization_revoked",
                        "provider_forbidden",
                        "token_expired",
                        "credentials_missing",
                        "credential_decryption_failed",
                        "permissions_changed",
                    },
                )
                http_status = (
                    error.http_status
                    if isinstance(error, IntegrationServiceError)
                    else 502
                )
                raise IntegrationServiceError(
                    error_code, error_message, http_status
                ) from None
            except Exception:
                error_code = "content_processing_failed"
                error_message = "The permitted content could not be processed safely."
                self._record_gmail_processing_failure(
                    user_id=user_id,
                    account=account,
                    permission=permission,
                    error_code=error_code,
                    error_message=error_message,
                    action_required=False,
                )
                raise IntegrationServiceError(
                    error_code, error_message, 500
                ) from None
            try:
                # Treat the processor as an untrusted privacy boundary. Even if
                # it raises one of our provider/service exception types with
                # body-derived text, only this fixed failure is persisted.
                processed = self.content_processor.process_email(retrieved)
            except Exception:
                error_code = "content_processing_failed"
                error_message = "The permitted content could not be processed safely."
                self._record_gmail_processing_failure(
                    user_id=user_id,
                    account=account,
                    permission=permission,
                    error_code=error_code,
                    error_message=error_message,
                    action_required=False,
                )
                raise IntegrationServiceError(
                    error_code, error_message, 500
                ) from None
            summary = processed.summary
            processor_metadata = dict(processed.metadata)
            action_candidate = processed.action_candidate
        self.storage.upsert_activity(
            user_id=user_id,
            connected_account_id=account.id,
            expected_connected_at=account.connected_at,
            provider="gmail",
            external_activity_id=permission.external_content_id,
            activity_type="email_received",
            title=f"Email from {permission.sender_name or permission.sender_address or 'sender'}",
            summary=summary,
            source_name="Gmail",
            source_url=(
                "https://mail.google.com/mail/u/0/#inbox/"
                + quote(permission.external_content_id, safe="")
            ),
            occurred_at=permission.received_at,
            importance="high",
            status="reviewed",
            requires_attention=bool(action_candidate),
            contains_sensitive_content=True,
            content_access_state="processed_ephemerally",
            metadata={
                **processor_metadata,
                "permission_id": permission.id,
                "action_candidate": action_candidate,
                "body_stored": False,
            },
            now=self.clock(),
        )
        self.storage.append_audit_event(
            user_id=user_id,
            connected_account_id=account.id,
            provider="google",
            action="integration.content_allowed",
            safe_details={"decision": decision, "body_stored": False},
            occurred_at=self.clock(),
        )
        return decided

    @staticmethod
    def _account_response(account: ConnectedAccountRecord) -> ConnectedAccountResponse:
        return ConnectedAccountResponse(
            id=account.id,
            integration_type=IntegrationId(account.integration_type),
            external_account_id=account.external_account_id,
            external_account_email=account.external_account_email,
            external_account_name=account.external_account_name,
            workspace_or_instance_name=account.workspace_or_instance_name,
            workspace_or_instance_url=account.workspace_or_instance_url,
            granted_scopes=list(account.granted_scopes),
            connection_status=ConnectionStatus(account.connection_status),
            last_successful_sync_at=account.last_successful_sync_at,
            last_attempted_sync_at=account.last_attempted_sync_at,
            last_error_code=account.last_error_code,
            last_error_message_safe=account.last_error_message_safe,
            connected_at=account.connected_at,
            disconnected_at=account.disconnected_at,
            is_mock=account.is_mock,
        )

    @staticmethod
    def _activity_response(activity: IntegrationActivityRecord) -> IntegrationActivityResponse:
        return IntegrationActivityResponse(
            id=activity.id,
            connected_account_id=activity.connected_account_id,
            provider=activity.provider,
            external_activity_id=activity.external_activity_id,
            activity_type=activity.activity_type,
            title=activity.title,
            summary=activity.summary,
            source_name=activity.source_name,
            source_url=activity.source_url,
            occurred_at=activity.occurred_at,
            importance=activity.importance,
            status=activity.status,
            requires_attention=activity.requires_attention,
            contains_sensitive_content=activity.contains_sensitive_content,
            content_access_state=activity.content_access_state,
            metadata=activity.metadata,
        )

    @staticmethod
    def _sync_response(sync: IntegrationSyncRecord) -> IntegrationSyncResponse:
        return IntegrationSyncResponse(
            id=sync.id,
            connected_account_id=sync.connected_account_id,
            provider=sync.provider,
            sync_type=sync.sync_type,
            status=SyncStatus(sync.status),
            started_at=sync.started_at,
            completed_at=sync.completed_at,
            items_examined=sync.items_examined,
            items_created=sync.items_created,
            items_updated=sync.items_updated,
            safe_error_code=sync.safe_error_code,
            safe_error_message=sync.safe_error_message,
            retry_count=sync.retry_count,
        )

    @staticmethod
    def _permission_response(permission: ContentPermissionRecord) -> ContentPermissionResponse:
        open_url = None
        if permission.provider in {"gmail", "google"} and permission.content_type == "email":
            open_url = (
                "https://mail.google.com/mail/u/0/#inbox/"
                + quote(permission.external_content_id, safe="")
            )
        return ContentPermissionResponse(
            id=permission.id,
            connected_account_id=permission.connected_account_id,
            provider=permission.provider,
            external_content_id=permission.external_content_id,
            content_type=permission.content_type,
            sender_name=permission.sender_name,
            sender_address=permission.sender_address,
            subject_or_title=permission.subject_or_title,
            received_at=permission.received_at,
            sensitivity_reason=permission.sensitivity_reason,
            permission_status=PermissionStatus(permission.permission_status),
            permission_scope=PermissionScope(permission.permission_scope),
            expires_at=permission.expires_at,
            decided_at=permission.decided_at,
            open_url=open_url,
        )

    def list_connections(self, user_id: int) -> ConnectedAccountListResponse:
        return ConnectedAccountListResponse(
            connections=[
                self._account_response(account)
                for account in self.storage.list_accounts(user_id, include_disconnected=True)
            ]
        )

    def gmail_privacy_settings(self, user_id: int) -> GmailPrivacySettingsResponse:
        current = self.storage.get_settings(user_id, "gmail")
        stored = current.settings if current is not None else {}
        mode = (
            current.content_access_mode
            if current is not None
            else GmailPrivacyMode.ASK_BEFORE_READING.value
        )
        gmail_accounts = self.storage.list_accounts(
            user_id,
            integration_type="gmail",
            include_disconnected=False,
        )
        return GmailPrivacySettingsResponse(
            content_access_mode=GmailPrivacyMode(mode),
            account_grants=[
                GmailPrivacyAccountGrantResponse(
                    connected_account_id=account.id,
                    allowed_senders=list(
                        self._gmail_allowed_senders(stored, account.id)
                    ),
                    allowed_categories=[
                        GmailPermittedCategory(value)
                        for value in self._gmail_allowed_categories(stored, account.id)
                    ],
                )
                for account in gmail_accounts
            ],
            available_categories=list(GmailPermittedCategory),
            updated_at=current.updated_at if current is not None else None,
        )

    def update_gmail_privacy_settings(
        self,
        *,
        user_id: int,
        content_access_mode: Optional[str] = None,
        connected_account_id: Optional[int] = None,
        allowed_senders: Optional[Sequence[str]] = None,
        allowed_categories: Optional[Sequence[str]] = None,
    ) -> GmailPrivacySettingsResponse:
        current = self.storage.get_settings(user_id, "gmail")
        old_mode = (
            current.content_access_mode
            if current is not None
            else GmailPrivacyMode.ASK_BEFORE_READING.value
        )
        selected_mode = content_access_mode or old_mode
        try:
            mode = GmailPrivacyMode(selected_mode)
        except ValueError as error:
            raise IntegrationServiceError(
                "invalid_privacy_mode",
                "The selected Gmail privacy mode is not supported.",
                422,
            ) from error

        stored = dict(current.settings if current is not None else {})
        # Legacy global grants are intentionally discarded. They predated
        # account scoping and must never authorize content on another mailbox.
        stored.pop("allowed_senders", None)
        stored.pop("allowed_categories", None)
        changing_grants = allowed_senders is not None or allowed_categories is not None
        if changing_grants and connected_account_id is None:
            raise IntegrationServiceError(
                "gmail_account_required",
                "Choose the connected Gmail account whose permissions should change.",
                422,
            )
        if connected_account_id is not None:
            account = self.storage.get_account(user_id, connected_account_id)
            if account.integration_type != "gmail" or account.connection_status == "disconnected":
                raise IntegrationServiceError(
                    "invalid_gmail_account",
                    "The selected Gmail account is not available.",
                    422,
                )
        raw_account_grants = stored.get("account_grants", {})
        account_grants = (
            dict(raw_account_grants) if isinstance(raw_account_grants, dict) else {}
        )
        account_key = str(connected_account_id) if connected_account_id is not None else ""
        raw_account_grant = account_grants.get(account_key, {})
        account_grant = (
            dict(raw_account_grant) if isinstance(raw_account_grant, dict) else {}
        )
        if allowed_senders is not None:
            if isinstance(allowed_senders, str):
                raise IntegrationServiceError(
                    "invalid_allowed_senders",
                    "Allowed Gmail senders must be supplied as a list.",
                    422,
                )
            normalized_senders: List[str] = []
            for raw_sender in allowed_senders:
                if not isinstance(raw_sender, str):
                    raise IntegrationServiceError(
                        "invalid_allowed_senders",
                        "Allowed Gmail senders must be email addresses.",
                        422,
                    )
                sender = raw_sender.strip().casefold()
                if sender and sender not in normalized_senders:
                    normalized_senders.append(sender)
            account_grant["allowed_senders"] = normalized_senders[:500]
        if allowed_categories is not None:
            if isinstance(allowed_categories, str):
                raise IntegrationServiceError(
                    "invalid_allowed_categories",
                    "Allowed Gmail categories must be supplied as a list.",
                    422,
                )
            supplied = set(allowed_categories)
            unsupported = supplied.difference(GMAIL_PERMITTED_CATEGORIES)
            if unsupported:
                raise IntegrationServiceError(
                    "invalid_allowed_categories",
                    "One or more Gmail categories cannot be authorized automatically.",
                    422,
                )
            account_grant["allowed_categories"] = [
                category for category in GMAIL_PERMITTED_CATEGORIES if category in supplied
            ]
        if changing_grants:
            account_grants[account_key] = account_grant
            stored["account_grants"] = account_grants

        updated = self.storage.update_settings(
            user_id=user_id,
            integration_type="gmail",
            content_access_mode=mode.value,
            settings=stored,
            now=self.clock(),
        )
        expired_prompts = 0
        if mode == GmailPrivacyMode.METADATA_ONLY:
            expired_prompts = self.storage.expire_pending_permissions_for_integration(
                user_id,
                "gmail",
                now=self.clock(),
            )
        self.storage.append_audit_event(
            user_id=user_id,
            provider="google",
            action="integration.gmail_privacy_updated",
            safe_details={
                "previous_mode": old_mode,
                "content_access_mode": mode.value,
                "connected_account_id": connected_account_id,
                "allowed_sender_count": (
                    len(self._gmail_allowed_senders(updated.settings, connected_account_id))
                    if connected_account_id is not None else 0
                ),
                "allowed_category_count": (
                    len(self._gmail_allowed_categories(updated.settings, connected_account_id))
                    if connected_account_id is not None else 0
                ),
                "expired_pending_permissions": expired_prompts,
            },
            occurred_at=self.clock(),
        )
        return self.gmail_privacy_settings(user_id)

    def list_activity(self, user_id: int, *, offset: int, limit: int) -> ActivityPageResponse:
        activities = self.storage.list_activities(
            user_id, offset=offset, limit=limit
        )
        total = self.storage.count_activities(user_id)
        return ActivityPageResponse(
            activities=[self._activity_response(item) for item in activities],
            offset=offset,
            limit=limit,
            total=total,
            has_more=offset + len(activities) < total,
        )

    def list_permissions(
        self,
        user_id: int,
        *,
        status: Optional[str],
        offset: int,
        limit: int,
    ) -> ContentPermissionListResponse:
        permissions = self.storage.list_permissions(
            user_id, status=status, offset=offset, limit=limit
        )
        total = self.storage.count_permissions(user_id, status=status)
        return ContentPermissionListResponse(
            permissions=[self._permission_response(item) for item in permissions],
            offset=offset,
            limit=limit,
            total=total,
            has_more=offset + len(permissions) < total,
        )

    def sync_response(self, user_id: int, sync_id: int) -> IntegrationSyncResponse:
        return self._sync_response(self.storage.get_sync(user_id, sync_id))

    def activity_summary(self, user_id: int) -> ActivitySummaryResponse:
        activities = self.storage.list_activities(user_id, limit=500)
        by_provider: Dict[str, int] = {}
        unread = 0
        attention = 0
        for activity in activities:
            by_provider[activity.provider] = by_provider.get(activity.provider, 0) + 1
            if activity.status == "unread":
                unread += 1
            if activity.requires_attention:
                attention += 1
        return ActivitySummaryResponse(
            unread=unread,
            requires_attention=attention,
            pending_permissions=self.storage.count_permissions(user_id, status="pending"),
            by_provider=by_provider,
        )

    def dashboard(self, user_id: int) -> IntegrationDashboardResponse:
        account_records = self.storage.list_accounts(user_id, include_disconnected=True)
        activity_records = self.storage.list_activities(user_id, limit=100)
        permission_records = self.storage.list_permissions(
            user_id, status="pending", limit=50
        )
        account_responses = [self._account_response(item) for item in account_records]
        activity_responses = [self._activity_response(item) for item in activity_records]
        now = self.clock().astimezone(UTC)
        try:
            zone = ZoneInfo(self.database.get_profile().timezone)
        except (ZoneInfoNotFoundError, AttributeError):
            zone = UTC
        local_day = now.astimezone(zone).date()
        day_start = datetime.combine(local_day, datetime.min.time(), tzinfo=zone).astimezone(UTC)
        day_end = datetime.combine(
            local_day + timedelta(days=1), datetime.min.time(), tzinfo=zone
        ).astimezone(UTC)
        events = [
            item
            for item in activity_responses
            if item.activity_type == "calendar_event"
            and item.status != "cancelled"
            and day_start <= item.occurred_at < day_end
        ]
        tasks = [
            item
            for item in activity_responses
            if item.activity_type.startswith("assignment_")
            and item.status != "submitted"
        ]
        deadlines = [
            item
            for item in tasks
            if item.status in {"due_soon", "overdue"}
        ]
        sync_status: Dict[str, IntegrationSyncResponse] = {}
        for account in account_records:
            latest = self.storage.list_syncs(
                user_id, connected_account_id=account.id, limit=1
            )
            if latest:
                sync_status[str(account.id)] = self._sync_response(latest[0])
        return IntegrationDashboardResponse(
            connected_apps=account_responses,
            activity=activity_responses,
            pending_permissions=[
                self._permission_response(item) for item in permission_records
            ],
            today=TodayIntegrationData(
                events=events,
                tasks=tasks[:25],
                deadlines=deadlines[:25],
            ),
            sync_status=sync_status,
            attention_required=[
                item
                for item in account_responses
                if item.connection_status
                in {
                    ConnectionStatus.ACTION_REQUIRED,
                    ConnectionStatus.EXPIRED,
                    ConnectionStatus.ERROR,
                }
            ],
            mock_mode=self.settings.mock_mode,
        )
