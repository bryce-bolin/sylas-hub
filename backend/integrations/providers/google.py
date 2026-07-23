"""Shared Google OAuth implementation used by Gmail and Google Calendar."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Callable, Mapping, Optional, Sequence
from urllib.parse import urlencode

import httpx

from ..base import (
    AuthorizationRequest,
    ConnectionDisplayData,
    ConnectionValidation,
    IntegrationIdentity,
    IntegrationProvider,
    SyncResult,
    TokenBundle,
    scopes_tuple,
)
from ..provider_http import ProviderRequestError, request_json, require_object


UTC = timezone.utc
GOOGLE_AUTHORIZATION_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"
GOOGLE_REVOKE_ENDPOINT = "https://oauth2.googleapis.com/revoke"
GOOGLE_USERINFO_ENDPOINT = "https://openidconnect.googleapis.com/v1/userinfo"


def _now() -> datetime:
    return datetime.now(UTC)


def _required_string(payload: Mapping[str, object], key: str, provider: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ProviderRequestError(
            "malformed_provider_response",
            f"{provider} returned an incomplete authorization response.",
        )
    return value.strip()


class GoogleOAuthProvider(IntegrationProvider):
    """OAuth mechanics shared by separate Gmail and Calendar connections."""

    provider_name = "Google"

    def __init__(
        self,
        *,
        integration_id: str,
        client_id: str,
        client_secret: str,
        redirect_uri: str,
        scopes: Sequence[str],
        http_client: httpx.Client,
        timeout_seconds: float = 15.0,
        clock: Callable[[], datetime] = _now,
    ) -> None:
        self.integration_id = integration_id
        self.client_id = client_id
        self._client_secret = client_secret
        self.redirect_uri = redirect_uri
        self.scopes = scopes_tuple(scopes)
        self.http_client = http_client
        self.timeout_seconds = timeout_seconds
        self.clock = clock

    def get_authorization_url(
        self,
        *,
        state: str,
        redirect_uri: str,
        code_challenge: Optional[str] = None,
        instance_origin: Optional[str] = None,
    ) -> AuthorizationRequest:
        if redirect_uri != self.redirect_uri:
            raise ValueError("OAuth redirect URI does not match the configured URI")
        parameters = {
            "client_id": self.client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": " ".join(self.scopes),
            "state": state,
            "access_type": "offline",
            "prompt": "consent",
            "include_granted_scopes": "false",
        }
        if code_challenge:
            parameters.update(
                {"code_challenge": code_challenge, "code_challenge_method": "S256"}
            )
        return AuthorizationRequest(
            url=f"{GOOGLE_AUTHORIZATION_ENDPOINT}?{urlencode(parameters)}",
            state=state,
        )

    def exchange_authorization_code(
        self,
        *,
        code: str,
        redirect_uri: str,
        code_verifier: Optional[str] = None,
        instance_origin: Optional[str] = None,
    ) -> TokenBundle:
        if redirect_uri != self.redirect_uri:
            raise ValueError("OAuth redirect URI does not match the configured URI")
        form = {
            "code": code,
            "client_id": self.client_id,
            "client_secret": self._client_secret,
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
        }
        if code_verifier:
            form["code_verifier"] = code_verifier
        response = request_json(
            self.http_client,
            "POST",
            GOOGLE_TOKEN_ENDPOINT,
            data=form,
            timeout_seconds=self.timeout_seconds,
            provider_name=self.provider_name,
        )
        return self._tokens(require_object(response.data, self.provider_name))

    def refresh_access_token(
        self,
        refresh_token: str,
        *,
        instance_origin: Optional[str] = None,
    ) -> TokenBundle:
        response = request_json(
            self.http_client,
            "POST",
            GOOGLE_TOKEN_ENDPOINT,
            data={
                "client_id": self.client_id,
                "client_secret": self._client_secret,
                "refresh_token": refresh_token,
                "grant_type": "refresh_token",
            },
            timeout_seconds=self.timeout_seconds,
            provider_name=self.provider_name,
        )
        bundle = self._tokens(require_object(response.data, self.provider_name))
        return TokenBundle(
            access_token=bundle.access_token,
            refresh_token=refresh_token,
            expires_at=bundle.expires_at,
            granted_scopes=bundle.granted_scopes or self.scopes,
            token_type=bundle.token_type,
        )

    def _tokens(self, payload: Mapping[str, object]) -> TokenBundle:
        access_token = _required_string(payload, "access_token", self.provider_name)
        refresh_token = payload.get("refresh_token")
        if not isinstance(refresh_token, str) or not refresh_token:
            refresh_token = None
        raw_expiry = payload.get("expires_in")
        expires_at = None
        if isinstance(raw_expiry, (int, float)) and 0 < raw_expiry <= 31_536_000:
            expires_at = self.clock().astimezone(UTC) + timedelta(seconds=float(raw_expiry))
        raw_scopes = payload.get("scope")
        scopes = scopes_tuple(raw_scopes.split()) if isinstance(raw_scopes, str) else self.scopes
        token_type = payload.get("token_type")
        return TokenBundle(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_at=expires_at,
            granted_scopes=scopes,
            token_type=token_type if isinstance(token_type, str) and token_type else "Bearer",
        )

    def revoke_connection(
        self,
        tokens: TokenBundle,
        *,
        instance_origin: Optional[str] = None,
    ) -> None:
        # Google returns either 200 or 400 for an already-invalid token; both
        # leave the local disconnect safe to complete.
        try:
            request_json(
                self.http_client,
                "POST",
                GOOGLE_REVOKE_ENDPOINT,
                data={"token": tokens.refresh_token or tokens.access_token},
                expected_statuses=(200,),
                timeout_seconds=self.timeout_seconds,
                provider_name=self.provider_name,
            )
        except ProviderRequestError as error:
            if error.code not in {"provider_request_failed", "authorization_revoked"}:
                raise

    def get_identity(
        self,
        tokens: TokenBundle,
        *,
        instance_origin: Optional[str] = None,
    ) -> IntegrationIdentity:
        response = request_json(
            self.http_client,
            "GET",
            GOOGLE_USERINFO_ENDPOINT,
            headers={"Authorization": f"Bearer {tokens.access_token}"},
            timeout_seconds=self.timeout_seconds,
            provider_name=self.provider_name,
        )
        payload = require_object(response.data, self.provider_name)
        subject = _required_string(payload, "sub", self.provider_name)
        email = payload.get("email")
        name = payload.get("name")
        return IntegrationIdentity(
            external_account_id=subject[:500],
            email=email[:320] if isinstance(email, str) else None,
            display_name=name[:300] if isinstance(name, str) else None,
        )

    def validate_connection(
        self,
        tokens: TokenBundle,
        *,
        instance_origin: Optional[str] = None,
    ) -> ConnectionValidation:
        try:
            self.get_identity(tokens)
        except ProviderRequestError as error:
            return ConnectionValidation(
                valid=False,
                requires_reauthorization=error.action_required,
                safe_error_code=error.code,
                safe_error_message=error.safe_message,
            )
        return ConnectionValidation(valid=True)

    def get_connection_display_data(
        self,
        identity: IntegrationIdentity,
    ) -> ConnectionDisplayData:
        label = identity.email or identity.display_name or "Google account"
        return ConnectionDisplayData(
            account_label=label,
            account_email=identity.email,
        )

    # Concrete products override these. Keeping safe empty defaults here makes
    # shared OAuth mechanics independently testable.
    def sync_metadata(
        self,
        tokens: TokenBundle,
        identity: IntegrationIdentity,
        *,
        cursor: Optional[str] = None,
    ) -> SyncResult:
        return SyncResult()

    def sync_activity(
        self,
        tokens: TokenBundle,
        identity: IntegrationIdentity,
        *,
        cursor: Optional[str] = None,
    ) -> SyncResult:
        return self.sync_metadata(tokens, identity, cursor=cursor)

    def normalize_activity(self, payload: Mapping[str, object]):
        raise NotImplementedError

