"""Typed contracts shared by every connected-app provider.

Provider implementations are responsible for turning their remote payloads into
these deliberately small, provider-neutral values.  Raw responses and secrets
must not be placed in display data, normalized activity, errors, or logs.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Mapping, Optional, Sequence, Tuple


def _require_text(value: str, field_name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")


def _require_aware(value: Optional[datetime], field_name: str) -> None:
    if value is not None and (value.tzinfo is None or value.utcoffset() is None):
        raise ValueError(f"{field_name} must include a timezone offset")


@dataclass(frozen=True)
class TokenBundle:
    """OAuth credentials returned by a provider without a secret-bearing repr."""

    access_token: str = field(repr=False)
    refresh_token: Optional[str] = field(default=None, repr=False)
    expires_at: Optional[datetime] = None
    granted_scopes: Tuple[str, ...] = ()
    token_type: str = "Bearer"

    def __post_init__(self) -> None:
        _require_text(self.access_token, "access_token")
        if self.refresh_token is not None:
            _require_text(self.refresh_token, "refresh_token")
        _require_aware(self.expires_at, "expires_at")
        _require_text(self.token_type, "token_type")
        if any(not isinstance(scope, str) or not scope.strip() for scope in self.granted_scopes):
            raise ValueError("granted_scopes must contain only non-empty strings")

    def __repr__(self) -> str:
        refresh_state = "present" if self.refresh_token is not None else "absent"
        return (
            "TokenBundle(access_token=<redacted>, "
            f"refresh_token=<{refresh_state}>, expires_at={self.expires_at!r}, "
            f"granted_scopes={self.granted_scopes!r}, token_type={self.token_type!r})"
        )


@dataclass(frozen=True)
class AuthorizationRequest:
    url: str
    state: str
    code_verifier: Optional[str] = field(default=None, repr=False)

    def __post_init__(self) -> None:
        _require_text(self.url, "url")
        _require_text(self.state, "state")
        if self.code_verifier is not None:
            _require_text(self.code_verifier, "code_verifier")

    def __repr__(self) -> str:
        verifier = "present" if self.code_verifier is not None else "absent"
        return (
            "AuthorizationRequest(url=<redacted>, state=<redacted>, "
            f"code_verifier=<{verifier}>)"
        )


@dataclass(frozen=True)
class IntegrationIdentity:
    external_account_id: str
    email: Optional[str] = None
    display_name: Optional[str] = None
    workspace_or_instance_name: Optional[str] = None
    workspace_or_instance_url: Optional[str] = None

    def __post_init__(self) -> None:
        _require_text(self.external_account_id, "external_account_id")


# A descriptive alias for providers whose SDKs use the term "external identity".
ExternalIdentity = IntegrationIdentity


@dataclass(frozen=True)
class ConnectionValidation:
    valid: bool
    requires_reauthorization: bool = False
    safe_error_code: Optional[str] = None
    safe_error_message: Optional[str] = None


@dataclass(frozen=True)
class ConnectionDisplayData:
    account_label: str
    account_email: Optional[str] = None
    workspace_or_instance_name: Optional[str] = None
    workspace_or_instance_url: Optional[str] = None

    def __post_init__(self) -> None:
        _require_text(self.account_label, "account_label")


@dataclass(frozen=True)
class NormalizedActivity:
    external_activity_id: str
    activity_type: str
    title: str
    occurred_at: datetime
    source_name: str
    summary: str = ""
    source_url: Optional[str] = None
    importance: str = "normal"
    status: Optional[str] = None
    requires_attention: bool = False
    contains_sensitive_content: bool = False
    content_access_state: Optional[str] = None
    metadata: Mapping[str, Any] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        for value, field_name in (
            (self.external_activity_id, "external_activity_id"),
            (self.activity_type, "activity_type"),
            (self.title, "title"),
            (self.source_name, "source_name"),
            (self.importance, "importance"),
        ):
            _require_text(value, field_name)
        _require_aware(self.occurred_at, "occurred_at")


@dataclass(frozen=True)
class SyncResult:
    """One bounded provider page, ready for idempotent persistence."""

    metadata_items: Tuple[Mapping[str, Any], ...] = ()
    activities: Tuple[NormalizedActivity, ...] = ()
    next_cursor: Optional[str] = None
    items_examined: int = 0
    items_created: int = 0
    items_updated: int = 0

    def __post_init__(self) -> None:
        for field_name in ("items_examined", "items_created", "items_updated"):
            if getattr(self, field_name) < 0:
                raise ValueError(f"{field_name} must not be negative")


class IntegrationProvider(ABC):
    """Common provider interface; implementations keep provider logic isolated."""

    integration_id: str

    @abstractmethod
    def get_authorization_url(
        self,
        *,
        state: str,
        redirect_uri: str,
        code_challenge: Optional[str] = None,
        instance_origin: Optional[str] = None,
    ) -> AuthorizationRequest:
        raise NotImplementedError

    @abstractmethod
    def exchange_authorization_code(
        self,
        *,
        code: str,
        redirect_uri: str,
        code_verifier: Optional[str] = None,
        instance_origin: Optional[str] = None,
    ) -> TokenBundle:
        raise NotImplementedError

    @abstractmethod
    def refresh_access_token(
        self,
        refresh_token: str,
        *,
        instance_origin: Optional[str] = None,
    ) -> TokenBundle:
        raise NotImplementedError

    @abstractmethod
    def revoke_connection(
        self,
        tokens: TokenBundle,
        *,
        instance_origin: Optional[str] = None,
    ) -> None:
        raise NotImplementedError

    @abstractmethod
    def validate_connection(
        self,
        tokens: TokenBundle,
        *,
        instance_origin: Optional[str] = None,
    ) -> ConnectionValidation:
        raise NotImplementedError

    @abstractmethod
    def get_identity(
        self,
        tokens: TokenBundle,
        *,
        instance_origin: Optional[str] = None,
    ) -> IntegrationIdentity:
        raise NotImplementedError

    @abstractmethod
    def sync_metadata(
        self,
        tokens: TokenBundle,
        identity: IntegrationIdentity,
        *,
        cursor: Optional[str] = None,
    ) -> SyncResult:
        raise NotImplementedError

    @abstractmethod
    def sync_activity(
        self,
        tokens: TokenBundle,
        identity: IntegrationIdentity,
        *,
        cursor: Optional[str] = None,
    ) -> SyncResult:
        raise NotImplementedError

    @abstractmethod
    def normalize_activity(self, payload: Mapping[str, Any]) -> NormalizedActivity:
        raise NotImplementedError

    @abstractmethod
    def get_connection_display_data(
        self,
        identity: IntegrationIdentity,
    ) -> ConnectionDisplayData:
        raise NotImplementedError


# Alternate name retained for provider modules that prefer an explicit base-class name.
BaseIntegrationProvider = IntegrationProvider


def scopes_tuple(scopes: Sequence[str]) -> Tuple[str, ...]:
    """Return stable, de-duplicated scopes while preserving declaration order."""

    return tuple(dict.fromkeys(scope.strip() for scope in scopes if scope.strip()))
