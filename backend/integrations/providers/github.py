"""GitHub OAuth and notification-only activity synchronization."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
from typing import Callable, List, Mapping, Optional, Sequence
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
from ..provider_http import ProviderRequestError, require_list, request_json, require_object


UTC = timezone.utc
GITHUB_AUTHORIZE = "https://github.com/login/oauth/authorize"
GITHUB_TOKEN = "https://github.com/login/oauth/access_token"
GITHUB_API = "https://api.github.com"
MAX_NOTIFICATION_PAGES = 3
MAX_NOTIFICATIONS = 100


def _now() -> datetime:
    return datetime.now(UTC)


def _timestamp(value: object) -> Optional[datetime]:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, OverflowError):
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(UTC)


class GitHubProvider(IntegrationProvider):
    integration_id = "github"
    provider_name = "GitHub"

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

    def _headers(self, access_token: str) -> Mapping[str, str]:
        return {
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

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
        params = {
            "client_id": self.client_id,
            "redirect_uri": redirect_uri,
            "scope": " ".join(self.scopes),
            "state": state,
        }
        if code_challenge:
            params.update(
                {"code_challenge": code_challenge, "code_challenge_method": "S256"}
            )
        return AuthorizationRequest(
            url=f"{GITHUB_AUTHORIZE}?{urlencode(params)}",
            state=state,
        )

    def _tokens(self, payload: Mapping[str, object]) -> TokenBundle:
        access_token = payload.get("access_token")
        if not isinstance(access_token, str) or not access_token:
            raise ProviderRequestError(
                "authorization_failed",
                "GitHub could not authorize this connection.",
                action_required=True,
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
        form = {
            "client_id": self.client_id,
            "client_secret": self._client_secret,
            "code": code,
            "redirect_uri": redirect_uri,
        }
        if code_verifier:
            form["code_verifier"] = code_verifier
        response = request_json(
            self.http_client,
            "POST",
            GITHUB_TOKEN,
            headers={"Accept": "application/json"},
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
            GITHUB_TOKEN,
            headers={"Accept": "application/json"},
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
        credentials = base64.b64encode(
            f"{self.client_id}:{self._client_secret}".encode("utf-8")
        ).decode("ascii")
        try:
            request_json(
                self.http_client,
                "DELETE",
                f"{GITHUB_API}/applications/{self.client_id}/grant",
                headers={
                    "Authorization": f"Basic {credentials}",
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
                json_body={"access_token": tokens.access_token},
                expected_statuses=(204,),
                timeout_seconds=self.timeout_seconds,
                provider_name=self.provider_name,
            )
        except ProviderRequestError as error:
            if error.code not in {"authorization_revoked", "provider_request_failed"}:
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
            f"{GITHUB_API}/user",
            headers=self._headers(tokens.access_token),
            timeout_seconds=self.timeout_seconds,
            provider_name=self.provider_name,
        )
        payload = require_object(response.data, self.provider_name)
        raw_id = payload.get("id")
        login = payload.get("login")
        if not isinstance(raw_id, (int, str)) or not isinstance(login, str) or not login:
            raise ProviderRequestError(
                "malformed_provider_response",
                "GitHub returned an incomplete account identity.",
            )
        email = payload.get("email")
        return IntegrationIdentity(
            external_account_id=str(raw_id)[:500],
            email=email[:320] if isinstance(email, str) else None,
            display_name=login[:300],
            workspace_or_instance_name="GitHub",
            workspace_or_instance_url=f"https://github.com/{login}",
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
        return self.sync_activity(tokens, identity, cursor=cursor)

    def sync_activity(
        self,
        tokens: TokenBundle,
        identity: IntegrationIdentity,
        *,
        cursor: Optional[str] = None,
    ) -> SyncResult:
        activities: List[NormalizedActivity] = []
        page = 1
        while page <= MAX_NOTIFICATION_PAGES and len(activities) < MAX_NOTIFICATIONS:
            response = request_json(
                self.http_client,
                "GET",
                f"{GITHUB_API}/notifications",
                headers=self._headers(tokens.access_token),
                params={"participating": "true", "all": "false", "per_page": 50, "page": page},
                timeout_seconds=self.timeout_seconds,
                provider_name=self.provider_name,
            )
            items = require_list(response.data, self.provider_name)
            if not items:
                break
            for item in items:
                if not isinstance(item, dict):
                    continue
                try:
                    activities.append(self.normalize_activity(item))
                except (TypeError, ValueError, KeyError):
                    continue
                if len(activities) >= MAX_NOTIFICATIONS:
                    break
            if len(items) < 50:
                break
            page += 1
        return SyncResult(
            metadata_items=tuple(item.metadata for item in activities),
            activities=tuple(activities),
            items_examined=len(activities),
        )

    def normalize_activity(self, payload: Mapping[str, object]) -> NormalizedActivity:
        external_id = payload.get("id")
        subject = payload.get("subject")
        repository = payload.get("repository")
        if not isinstance(external_id, str) or not external_id:
            raise ValueError("GitHub notification is missing an ID")
        if not isinstance(subject, dict) or not isinstance(repository, dict):
            raise ValueError("GitHub notification is incomplete")
        title = subject.get("title")
        repo_name = repository.get("full_name")
        if not isinstance(title, str) or not title or not isinstance(repo_name, str):
            raise ValueError("GitHub notification is incomplete")
        reason = payload.get("reason") if isinstance(payload.get("reason"), str) else "notification"
        subject_type = subject.get("type") if isinstance(subject.get("type"), str) else "Notification"
        updated_at = _timestamp(payload.get("updated_at")) or self.clock().astimezone(UTC)
        html_url = repository.get("html_url")
        source_url = html_url if isinstance(html_url, str) and html_url.startswith("https://github.com/") else None
        activity_type = (
            "pull_request_updated" if subject_type == "PullRequest" else "repository_notification"
        )
        requires_attention = reason in {"assign", "mention", "review_requested", "team_mention"}
        return NormalizedActivity(
            external_activity_id=external_id[:500],
            activity_type=activity_type,
            title=title[:300],
            summary=f"{reason.replace('_', ' ').title()} in {repo_name}"[:2000],
            source_name=repo_name[:300],
            source_url=source_url,
            occurred_at=updated_at,
            importance="high" if requires_attention else "normal",
            status="unread" if payload.get("unread") is True else "read",
            requires_attention=requires_attention,
            contains_sensitive_content=False,
            content_access_state="metadata_only",
            metadata={
                "notification_id": external_id[:500],
                "reason": reason[:100],
                "subject_type": subject_type[:100],
                "repository": repo_name[:300],
                "source_code_stored": False,
            },
        )

    def get_connection_display_data(self, identity: IntegrationIdentity) -> ConnectionDisplayData:
        return ConnectionDisplayData(
            account_label=identity.display_name or identity.email or "GitHub account",
            account_email=identity.email,
            workspace_or_instance_name="GitHub",
            workspace_or_instance_url=identity.workspace_or_instance_url,
        )

