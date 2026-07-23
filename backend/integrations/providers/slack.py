"""Basic Slack OAuth identity connection.

Workspace-wide ingestion is intentionally absent. The adapter establishes and
validates the authorized workspace identity; channel selection can be layered
on without broadening scopes implicitly.
"""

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
    NormalizedActivity,
    SyncResult,
    TokenBundle,
    scopes_tuple,
)
from ..provider_http import ProviderRequestError, request_json, require_object


UTC = timezone.utc
SLACK_AUTHORIZE = "https://slack.com/oauth/v2/authorize"
SLACK_TOKEN = "https://slack.com/api/oauth.v2.access"
SLACK_REVOKE = "https://slack.com/api/auth.revoke"
SLACK_AUTH_TEST = "https://slack.com/api/auth.test"


def _now() -> datetime:
    return datetime.now(UTC)


class SlackProvider(IntegrationProvider):
    integration_id = "slack"
    provider_name = "Slack"

    def __init__(
        self,
        *,
        client_id: str,
        client_secret: str,
        redirect_uri: str,
        scopes: Sequence[str],
        http_client: httpx.Client,
        timeout_seconds: float = 15.0,
        clock: Callable[[], datetime] = _now,
    ) -> None:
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
        return AuthorizationRequest(
            url=f"{SLACK_AUTHORIZE}?{urlencode({'client_id': self.client_id, 'scope': ','.join(self.scopes), 'redirect_uri': redirect_uri, 'state': state})}",
            state=state,
        )

    def _tokens(self, payload: Mapping[str, object]) -> TokenBundle:
        if payload.get("ok") is not True:
            raise ProviderRequestError(
                "authorization_failed",
                "Slack could not authorize this connection.",
                action_required=True,
            )
        access_token = payload.get("access_token")
        if not isinstance(access_token, str) or not access_token:
            raise ProviderRequestError(
                "malformed_provider_response",
                "Slack returned an incomplete authorization response.",
            )
        refresh_token = payload.get("refresh_token")
        refresh_token = refresh_token if isinstance(refresh_token, str) and refresh_token else None
        expires_at = None
        expires_in = payload.get("expires_in")
        if isinstance(expires_in, (int, float)) and 0 < expires_in <= 31_536_000:
            expires_at = self.clock().astimezone(UTC) + timedelta(seconds=float(expires_in))
        raw_scope = payload.get("scope")
        scopes = scopes_tuple(raw_scope.split(",")) if isinstance(raw_scope, str) else self.scopes
        return TokenBundle(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_at=expires_at,
            granted_scopes=scopes,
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
        response = request_json(
            self.http_client,
            "POST",
            SLACK_TOKEN,
            data={
                "client_id": self.client_id,
                "client_secret": self._client_secret,
                "code": code,
                "redirect_uri": redirect_uri,
            },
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
            SLACK_TOKEN,
            data={
                "client_id": self.client_id,
                "client_secret": self._client_secret,
                "grant_type": "refresh_token",
                "refresh_token": refresh_token,
            },
            timeout_seconds=self.timeout_seconds,
            provider_name=self.provider_name,
        )
        return self._tokens(require_object(response.data, self.provider_name))

    def revoke_connection(
        self,
        tokens: TokenBundle,
        *,
        instance_origin: Optional[str] = None,
    ) -> None:
        response = request_json(
            self.http_client,
            "POST",
            SLACK_REVOKE,
            headers={"Authorization": f"Bearer {tokens.access_token}"},
            timeout_seconds=self.timeout_seconds,
            provider_name=self.provider_name,
        )
        payload = require_object(response.data, self.provider_name)
        if payload.get("ok") is not True and payload.get("error") != "token_revoked":
            raise ProviderRequestError(
                "revocation_failed",
                "Slack could not confirm that provider access was revoked.",
            )

    def get_identity(
        self,
        tokens: TokenBundle,
        *,
        instance_origin: Optional[str] = None,
    ) -> IntegrationIdentity:
        response = request_json(
            self.http_client,
            "POST",
            SLACK_AUTH_TEST,
            headers={"Authorization": f"Bearer {tokens.access_token}"},
            timeout_seconds=self.timeout_seconds,
            provider_name=self.provider_name,
        )
        payload = require_object(response.data, self.provider_name)
        if payload.get("ok") is not True:
            raise ProviderRequestError(
                "authorization_revoked",
                "Slack authorization has expired or was revoked.",
                action_required=True,
            )
        user_id = payload.get("user_id") or payload.get("bot_id")
        team_id = payload.get("team_id")
        if not isinstance(user_id, str) or not user_id:
            raise ProviderRequestError(
                "malformed_provider_response",
                "Slack returned an incomplete account identity.",
            )
        team_name = payload.get("team")
        workspace_url = payload.get("url")
        return IntegrationIdentity(
            external_account_id=f"{team_id or 'workspace'}:{user_id}"[:500],
            display_name=payload.get("user")[:300] if isinstance(payload.get("user"), str) else None,
            workspace_or_instance_name=team_name[:300] if isinstance(team_name, str) else None,
            workspace_or_instance_url=(
                workspace_url[:2048]
                if isinstance(workspace_url, str) and workspace_url.startswith("https://")
                else None
            ),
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

    def sync_metadata(self, tokens, identity, *, cursor=None) -> SyncResult:
        return SyncResult()

    def sync_activity(self, tokens, identity, *, cursor=None) -> SyncResult:
        # Intentionally empty until the user has an explicit channel-selection
        # setting and the Slack app has matching provider-granted scopes.
        return SyncResult()

    def normalize_activity(self, payload: Mapping[str, object]) -> NormalizedActivity:
        raise ValueError("Slack activity synchronization is not enabled")

    def get_connection_display_data(self, identity: IntegrationIdentity) -> ConnectionDisplayData:
        return ConnectionDisplayData(
            account_label=identity.display_name or identity.workspace_or_instance_name or "Slack",
            workspace_or_instance_name=identity.workspace_or_instance_name,
            workspace_or_instance_url=identity.workspace_or_instance_url,
        )

