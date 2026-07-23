"""Canvas OAuth and bounded student activity synchronization."""

from __future__ import annotations

import ipaddress
import re
from datetime import date, datetime, time, timedelta, timezone
from typing import Callable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import quote, urlencode, urlsplit, urlunsplit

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
from ..security import (
    Resolver,
    join_canvas_url,
    resolve_public_addresses,
    validate_canvas_origin,
    validate_same_origin_canvas_url,
)


UTC = timezone.utc
MAX_CANVAS_PAGES = 8
MAX_COURSES = 20
MAX_ASSIGNMENTS = 150
MAX_ANNOUNCEMENTS = 50
MAX_UPCOMING_EVENTS = 100
_NEXT_LINK = re.compile(r'<([^>]+)>\s*;\s*rel="next"')


def _now() -> datetime:
    return datetime.now(UTC)


def _text(value: object, maximum: int, fallback: str = "") -> str:
    if not isinstance(value, str):
        return fallback
    normalized = " ".join(value.split())[:maximum]
    return normalized or fallback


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


def _event_timestamp(payload: Mapping[str, object]) -> Tuple[Optional[datetime], bool]:
    timestamp = _timestamp(payload.get("start_at"))
    if timestamp is not None:
        return timestamp, bool(payload.get("all_day"))
    raw_date = payload.get("all_day_date")
    if not isinstance(raw_date, str):
        return None, False
    try:
        parsed = date.fromisoformat(raw_date)
    except (ValueError, OverflowError):
        return None, False
    return datetime.combine(parsed, time.min, tzinfo=UTC), True


def _external_url(value: object) -> Optional[str]:
    if not isinstance(value, str) or len(value) > 2048:
        return None
    try:
        parsed = urlsplit(value)
    except ValueError:
        return None
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        return None
    return value


class CanvasProvider(IntegrationProvider):
    integration_id = "canvas"
    provider_name = "Canvas"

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
        resolver: Optional[Resolver] = None,
        resolve_origins: bool = True,
    ) -> None:
        self.client_id = client_id
        self._client_secret = client_secret
        self.redirect_uri = redirect_uri
        self.scopes = scopes_tuple(scopes)
        self.http_client = http_client
        self.timeout_seconds = timeout_seconds
        self.clock = clock
        self.resolver = resolver
        self.resolve_origins = resolve_origins

    def _origin(self, value: Optional[str]) -> str:
        if value is None:
            raise ValueError("A Canvas institution origin is required")
        return validate_canvas_origin(
            value,
            resolve=self.resolve_origins,
            resolver=self.resolver,
            resolve_timeout=min(self.timeout_seconds, 5.0),
        )

    def _request(
        self,
        origin: str,
        method: str,
        path_or_url: str,
        *,
        headers: Optional[Mapping[str, str]] = None,
        params: Optional[Mapping[str, object]] = None,
        data: Optional[Mapping[str, object]] = None,
        expected_statuses: Sequence[int] = (200,),
    ):
        """Send credentials only over a DNS-validated, TLS-SNI-pinned request."""

        safe_origin = validate_canvas_origin(origin, resolve=False)
        candidate = (
            join_canvas_url(safe_origin, path_or_url)
            if path_or_url.startswith("/")
            else validate_same_origin_canvas_url(safe_origin, path_or_url)
        )
        if not self.resolve_origins:
            return request_json(
                self.http_client,
                method,
                candidate,
                headers=headers,
                params=params,
                data=data,
                expected_statuses=expected_statuses,
                timeout_seconds=self.timeout_seconds,
                provider_name=self.provider_name,
            )
        parsed = urlsplit(candidate)
        hostname = parsed.hostname
        assert hostname is not None
        port = parsed.port or 443
        try:
            literal = ipaddress.ip_address(hostname)
        except ValueError:
            addresses = resolve_public_addresses(
                hostname,
                port,
                timeout_seconds=min(self.timeout_seconds, 5.0),
                resolver=self.resolver,
            )
        else:
            if not literal.is_global:
                raise ValueError("Canvas institution must use a public internet address")
            addresses = (literal.compressed,)
        last_error: Optional[ProviderRequestError] = None
        for address in addresses:
            rendered = f"[{address}]" if ":" in address else address
            netloc = rendered if port == 443 else f"{rendered}:{port}"
            pinned_url = urlunsplit(
                ("https", netloc, parsed.path or "/", parsed.query, "")
            )
            pinned_headers = {"Host": parsed.netloc}
            if headers:
                pinned_headers.update(headers)
            try:
                return request_json(
                    self.http_client,
                    method,
                    pinned_url,
                    headers=pinned_headers,
                    params=params,
                    data=data,
                    expected_statuses=expected_statuses,
                    extensions={"sni_hostname": hostname},
                    timeout_seconds=self.timeout_seconds,
                    provider_name=self.provider_name,
                )
            except ProviderRequestError as error:
                if error.code not in {"provider_unreachable", "provider_timeout"}:
                    raise
                last_error = error
        assert last_error is not None
        raise last_error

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
        origin = self._origin(instance_origin)
        params = {
            "client_id": self.client_id,
            "response_type": "code",
            "redirect_uri": redirect_uri,
            "state": state,
            "scope": " ".join(self.scopes),
        }
        if code_challenge:
            params.update(
                {"code_challenge": code_challenge, "code_challenge_method": "S256"}
            )
        return AuthorizationRequest(
            url=f"{join_canvas_url(origin, '/login/oauth2/auth')}?{urlencode(params)}",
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
        origin = self._origin(instance_origin)
        form = {
            "grant_type": "authorization_code",
            "client_id": self.client_id,
            "client_secret": self._client_secret,
            "redirect_uri": redirect_uri,
            "code": code,
        }
        if code_verifier:
            form["code_verifier"] = code_verifier
        response = self._request(
            origin,
            "POST",
            "/login/oauth2/token",
            data=form,
        )
        return self._token_bundle(require_object(response.data, self.provider_name))

    def _token_bundle(self, payload: Mapping[str, object]) -> TokenBundle:
        access_token = payload.get("access_token")
        if not isinstance(access_token, str) or not access_token:
            raise ProviderRequestError(
                "malformed_provider_response",
                "Canvas returned an incomplete authorization response.",
            )
        refresh_token = payload.get("refresh_token")
        if not isinstance(refresh_token, str) or not refresh_token:
            refresh_token = None
        expires_at = None
        expires_in = payload.get("expires_in")
        if isinstance(expires_in, (int, float)) and 0 < expires_in <= 31_536_000:
            expires_at = self.clock().astimezone(UTC) + timedelta(seconds=float(expires_in))
        raw_scope = payload.get("scope")
        scopes = scopes_tuple(raw_scope.split()) if isinstance(raw_scope, str) else self.scopes
        return TokenBundle(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_at=expires_at,
            granted_scopes=scopes,
        )

    def refresh_access_token(
        self,
        refresh_token: str,
        *,
        instance_origin: Optional[str] = None,
    ) -> TokenBundle:
        origin = self._origin(instance_origin)
        response = self._request(
            origin,
            "POST",
            "/login/oauth2/token",
            data={
                "grant_type": "refresh_token",
                "client_id": self.client_id,
                "client_secret": self._client_secret,
                "refresh_token": refresh_token,
            },
        )
        bundle = self._token_bundle(require_object(response.data, self.provider_name))
        return TokenBundle(
            access_token=bundle.access_token,
            refresh_token=bundle.refresh_token or refresh_token,
            expires_at=bundle.expires_at,
            granted_scopes=bundle.granted_scopes,
        )

    def revoke_connection(
        self,
        tokens: TokenBundle,
        *,
        instance_origin: Optional[str] = None,
    ) -> None:
        origin = self._origin(instance_origin)
        try:
            self._request(
                origin,
                "DELETE",
                "/login/oauth2/token",
                headers={"Authorization": f"Bearer {tokens.access_token}"},
                expected_statuses=(200, 204),
            )
        except ProviderRequestError as error:
            if error.code != "authorization_revoked":
                raise

    def get_identity(
        self,
        tokens: TokenBundle,
        *,
        instance_origin: Optional[str] = None,
    ) -> IntegrationIdentity:
        origin = self._origin(instance_origin)
        payload = self._get_object(origin, "/api/v1/users/self/profile", tokens)
        raw_id = payload.get("id")
        if not isinstance(raw_id, (int, str)) or not str(raw_id):
            raise ProviderRequestError(
                "malformed_provider_response",
                "Canvas returned an incomplete account profile.",
            )
        email = payload.get("primary_email") or payload.get("login_id")
        name = payload.get("name") or payload.get("short_name")
        return IntegrationIdentity(
            external_account_id=str(raw_id)[:500],
            email=email[:320] if isinstance(email, str) else None,
            display_name=name[:300] if isinstance(name, str) else None,
            workspace_or_instance_name=origin.split("//", 1)[-1][:300],
            workspace_or_instance_url=origin,
        )

    def validate_connection(
        self,
        tokens: TokenBundle,
        *,
        instance_origin: Optional[str] = None,
    ) -> ConnectionValidation:
        try:
            self.get_identity(tokens, instance_origin=instance_origin)
        except (ProviderRequestError, ValueError) as error:
            if isinstance(error, ProviderRequestError):
                return ConnectionValidation(
                    valid=False,
                    requires_reauthorization=error.action_required,
                    safe_error_code=error.code,
                    safe_error_message=error.safe_message,
                )
            return ConnectionValidation(
                valid=False,
                requires_reauthorization=True,
                safe_error_code="invalid_canvas_origin",
                safe_error_message="The Canvas institution URL is no longer valid.",
            )
        return ConnectionValidation(valid=True)

    def get_connection_display_data(
        self,
        identity: IntegrationIdentity,
    ) -> ConnectionDisplayData:
        return ConnectionDisplayData(
            account_label=identity.display_name or identity.email or "Canvas account",
            account_email=identity.email,
            workspace_or_instance_name=identity.workspace_or_instance_name,
            workspace_or_instance_url=identity.workspace_or_instance_url,
        )

    def _get_object(
        self,
        origin: str,
        path: str,
        tokens: TokenBundle,
        *,
        params: Optional[Mapping[str, object]] = None,
    ) -> Mapping[str, object]:
        response = self._request(
            origin,
            "GET",
            path,
            headers={"Authorization": f"Bearer {tokens.access_token}"},
            params=params,
        )
        return require_object(response.data, self.provider_name)

    def _pages(
        self,
        origin: str,
        path: str,
        tokens: TokenBundle,
        *,
        params: Optional[Mapping[str, object]] = None,
        item_limit: int,
    ) -> List[Mapping[str, object]]:
        items: List[Mapping[str, object]] = []
        url = join_canvas_url(origin, path)
        page_params = params
        has_more = False
        for _ in range(MAX_CANVAS_PAGES):
            safe_origin = validate_canvas_origin(origin, resolve=False)
            safe_url = validate_same_origin_canvas_url(safe_origin, url)
            response = self._request(
                safe_origin,
                "GET",
                safe_url,
                headers={"Authorization": f"Bearer {tokens.access_token}"},
                params=page_params,
            )
            for item in require_list(response.data, self.provider_name):
                if isinstance(item, dict):
                    items.append(item)
                    if len(items) >= item_limit:
                        return items
            raw_link = response.headers.get("link", "")
            match = _NEXT_LINK.search(raw_link)
            if match is None:
                has_more = False
                break
            has_more = True
            url = validate_same_origin_canvas_url(safe_origin, match.group(1))
            page_params = None
        if has_more:
            raise ProviderRequestError(
                "provider_page_limit_exceeded",
                "Canvas returned more pages than this bounded sync can safely process.",
            )
        return items

    def sync_metadata(
        self,
        tokens: TokenBundle,
        identity: IntegrationIdentity,
        *,
        cursor: Optional[str] = None,
    ) -> SyncResult:
        origin = self._origin(identity.workspace_or_instance_url)
        courses = self._pages(
            origin,
            "/api/v1/courses",
            tokens,
            params={"enrollment_state": "active", "per_page": 50},
            item_limit=MAX_COURSES,
        )
        activities: List[NormalizedActivity] = []
        examined = len(courses)
        course_names = {}
        seen_assignments = set()
        for course in courses:
            course_id = course.get("id")
            if not isinstance(course_id, (int, str)):
                continue
            course_name = _text(course.get("name") or course.get("course_code"), 300, "Course")
            course_key = str(course_id)
            course_names[f"course_{course_key}"] = course_name
            safe_course_id = quote(course_key, safe="")
            # Canvas buckets are disjoint filters. Fetching only "upcoming"
            # made the overdue branch below unreachable, so both relevant
            # student views are retrieved under one global bounded limit.
            for bucket in ("upcoming", "overdue"):
                remaining_assignments = MAX_ASSIGNMENTS - len(seen_assignments)
                if remaining_assignments <= 0:
                    break
                assignments = self._pages(
                    origin,
                    f"/api/v1/courses/{safe_course_id}/assignments",
                    tokens,
                    params={
                        "bucket": bucket,
                        "include[]": "submission",
                        "order_by": "due_at",
                        "per_page": 50,
                    },
                    item_limit=min(remaining_assignments, 50),
                )
                examined += len(assignments)
                for assignment in assignments:
                    assignment_id = assignment.get("id")
                    if not isinstance(assignment_id, (int, str)):
                        continue
                    assignment_key = str(assignment_id)
                    if assignment_key in seen_assignments:
                        continue
                    normalized = dict(assignment)
                    normalized["_sylas_kind"] = "assignment"
                    normalized["_sylas_course_name"] = course_name
                    try:
                        activities.append(self.normalize_activity(normalized))
                    except (TypeError, ValueError, KeyError):
                        continue
                    seen_assignments.add(assignment_key)

        # Use Canvas's announcement-specific endpoint so the implementation
        # exactly matches the least-privilege /api/v1/announcements OAuth
        # scope. Announcement bodies returned by Canvas are deliberately not
        # copied into normalized metadata.
        if course_names:
            announcements = self._pages(
                origin,
                "/api/v1/announcements",
                tokens,
                params={
                    "context_codes[]": list(course_names),
                    "start_date": (
                        self.clock().astimezone(UTC) - timedelta(days=30)
                    ).date().isoformat(),
                    "end_date": self.clock().astimezone(UTC).date().isoformat(),
                    "active_only": "true",
                    "per_page": 50,
                },
                item_limit=MAX_ANNOUNCEMENTS,
            )
            examined += len(announcements)
            for announcement in announcements:
                normalized = dict(announcement)
                normalized["_sylas_kind"] = "announcement"
                context_code = announcement.get("context_code")
                normalized["_sylas_course_name"] = (
                    course_names.get(context_code, "Canvas")
                    if isinstance(context_code, str)
                    else "Canvas"
                )
                try:
                    activities.append(self.normalize_activity(normalized))
                except (TypeError, ValueError, KeyError):
                    continue

        upcoming_events = self._pages(
            origin,
            "/api/v1/users/self/upcoming_events",
            tokens,
            params={"per_page": 50},
            item_limit=MAX_UPCOMING_EVENTS,
        )
        examined += len(upcoming_events)
        for event in upcoming_events:
            normalized = dict(event)
            normalized["_sylas_kind"] = "calendar_event"
            context_code = event.get("context_code")
            normalized["_sylas_course_name"] = (
                course_names.get(context_code, "Canvas")
                if isinstance(context_code, str)
                else "Canvas"
            )
            try:
                activities.append(self.normalize_activity(normalized))
            except (TypeError, ValueError, KeyError):
                continue
        return SyncResult(
            metadata_items=tuple(item.metadata for item in activities),
            activities=tuple(activities),
            items_examined=examined,
        )

    def sync_activity(
        self,
        tokens: TokenBundle,
        identity: IntegrationIdentity,
        *,
        cursor: Optional[str] = None,
    ) -> SyncResult:
        return self.sync_metadata(tokens, identity, cursor=cursor)

    def normalize_activity(self, payload: Mapping[str, object]) -> NormalizedActivity:
        kind = payload.get("_sylas_kind")
        external_id = payload.get("id")
        if not isinstance(external_id, (int, str)):
            raise ValueError("Canvas item is missing an ID")
        course_name = _text(payload.get("_sylas_course_name"), 300, "Canvas")
        if kind == "announcement":
            title = _text(payload.get("title"), 300, "New course announcement")
            occurred_at = _timestamp(payload.get("posted_at")) or self.clock().astimezone(UTC)
            source_url = _external_url(payload.get("html_url"))
            return NormalizedActivity(
                external_activity_id=f"announcement:{external_id}"[:500],
                activity_type="announcement_posted",
                title=title,
                summary=f"New announcement in {course_name}"[:2000],
                source_name=course_name,
                source_url=source_url,
                occurred_at=occurred_at,
                importance="normal",
                requires_attention=True,
                content_access_state="metadata_only",
                metadata={
                    "announcement_id": str(external_id)[:500],
                    "course_name": course_name,
                    "message_stored": False,
                },
            )
        if kind == "calendar_event":
            title = _text(payload.get("title"), 300, "Upcoming Canvas event")
            start_at, all_day = _event_timestamp(payload)
            if start_at is None:
                # The endpoint can include assignment-like items as well as
                # calendar events. Assignments are already normalized through
                # the scoped assignment endpoints above.
                raise ValueError("Canvas calendar event is missing its start time")
            end_at = _timestamp(payload.get("end_at"))
            if end_at is None or end_at < start_at:
                end_at = start_at + (
                    timedelta(days=1) if all_day else timedelta(hours=1)
                )
            workflow_state = _text(payload.get("workflow_state"), 100)
            cancelled = workflow_state.casefold() in {"cancelled", "deleted"}
            now = self.clock().astimezone(UTC)
            requires_attention = (
                not cancelled and now <= start_at <= now + timedelta(hours=24)
            )
            location_name = _text(payload.get("location_name"), 300)
            location_address = _text(payload.get("location_address"), 500)
            location = location_name or location_address
            context_code = _text(payload.get("context_code"), 300)
            source_url = _external_url(payload.get("html_url"))
            source_name = _text(payload.get("_sylas_course_name"), 300, "Canvas")
            return NormalizedActivity(
                external_activity_id=f"event:{external_id}"[:500],
                activity_type="calendar_event",
                title=title,
                summary=(
                    "Canceled Canvas event"
                    if cancelled
                    else ((location and f"Location: {location}") or "Upcoming Canvas event")
                )[:2000],
                source_name=source_name,
                source_url=source_url,
                occurred_at=start_at,
                importance="high" if requires_attention else "normal",
                status="cancelled" if cancelled else "scheduled",
                requires_attention=requires_attention,
                contains_sensitive_content=False,
                content_access_state="metadata_only",
                metadata={
                    "event_id": str(external_id)[:500],
                    "start_at": start_at.isoformat(),
                    "end_at": end_at.isoformat(),
                    "all_day": all_day,
                    "location": location,
                    "context_code": context_code or None,
                    "cancelled": cancelled,
                    "description_stored": False,
                },
            )
        if kind != "assignment":
            raise ValueError("Canvas item kind is unsupported")
        title = _text(payload.get("name"), 300, "Untitled assignment")
        due_at = _timestamp(payload.get("due_at"))
        created_at = _timestamp(payload.get("created_at")) or due_at or self.clock().astimezone(UTC)
        submission = payload.get("submission")
        workflow_state = submission.get("workflow_state") if isinstance(submission, dict) else None
        submitted = workflow_state in {"submitted", "graded", "pending_review"}
        now = self.clock().astimezone(UTC)
        if submitted:
            state = "submitted"
            activity_type = "assignment_submitted"
            importance = "normal"
        elif due_at is not None and due_at < now:
            state = "overdue"
            activity_type = "assignment_due"
            importance = "high"
        elif due_at is not None and due_at <= now + timedelta(days=7):
            state = "due_soon"
            activity_type = "assignment_due"
            importance = "high"
        else:
            state = "upcoming"
            activity_type = "assignment_created"
            importance = "normal"
        source_url = _external_url(payload.get("html_url"))
        return NormalizedActivity(
            external_activity_id=f"assignment:{external_id}"[:500],
            activity_type=activity_type,
            title=title,
            summary=f"{course_name} · {state.replace('_', ' ')}"[:2000],
            source_name=course_name,
            source_url=source_url,
            occurred_at=due_at or created_at,
            importance=importance,
            status=state,
            requires_attention=state in {"overdue", "due_soon"},
            contains_sensitive_content=False,
            content_access_state="metadata_only",
            metadata={
                "assignment_id": str(external_id)[:500],
                "course_name": course_name,
                "due_at": due_at.isoformat() if due_at else None,
                "submission_status": workflow_state,
            },
        )
