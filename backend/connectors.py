"""Bounded, manual-only adapters for public GitHub activity and iCalendar feeds."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import queue
import socket
import threading
import time as monotonic_time
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone
from typing import Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import quote, urljoin, urlsplit, urlunsplit
from zoneinfo import ZoneInfo

import httpx
import recurring_ical_events
from icalendar import Calendar


UTC = timezone.utc
GITHUB_API_VERSION = "2026-03-10"


class ConnectorError(RuntimeError):
    """A safe-to-display connector failure without secret URL details."""


@dataclass(frozen=True)
class ConnectorSettings:
    timeout_seconds: float = 10.0
    max_response_bytes: int = 2 * 1024 * 1024
    max_redirects: int = 3
    github_event_limit: int = 30
    calendar_event_limit: int = 500

    def __post_init__(self) -> None:
        if not 1 <= self.timeout_seconds <= 60:
            raise ValueError("connector timeout must be between 1 and 60 seconds")
        if not 1024 <= self.max_response_bytes <= 10 * 1024 * 1024:
            raise ValueError("connector response limit must be between 1 KiB and 10 MiB")
        if not 0 <= self.max_redirects <= 5:
            raise ValueError("connector redirects must be between 0 and 5")
        if not 1 <= self.github_event_limit <= 100:
            raise ValueError("GitHub event limit must be between 1 and 100")
        if not 1 <= self.calendar_event_limit <= 2000:
            raise ValueError("calendar event limit must be between 1 and 2000")


@dataclass(frozen=True)
class GitHubFetchResult:
    activities: Sequence[Mapping[str, object]]
    etag: Optional[str]
    not_modified: bool


def _timeout(settings: ConnectorSettings, remaining: Optional[float] = None) -> httpx.Timeout:
    seconds = settings.timeout_seconds if remaining is None else min(settings.timeout_seconds, remaining)
    seconds = max(0.001, seconds)
    return httpx.Timeout(seconds, connect=min(5.0, seconds))


def _remaining(deadline: float, source: str) -> float:
    value = deadline - monotonic_time.monotonic()
    if value <= 0:
        raise ConnectorError(f"{source} request exceeded the configured timeout.")
    return value


def _owned_client(settings: ConnectorSettings) -> httpx.Client:
    return httpx.Client(
        timeout=_timeout(settings),
        follow_redirects=False,
        trust_env=False,
        headers={"User-Agent": "Sylas-Hub/0.2"},
    )


def _read_limited(
    response: httpx.Response,
    limit: int,
    source: str,
    *,
    deadline: Optional[float] = None,
) -> bytes:
    length = response.headers.get("content-length")
    if length:
        try:
            if int(length) > limit:
                raise ConnectorError(f"{source} response exceeded the configured size limit.")
        except ValueError:
            pass
    content = bytearray()
    for chunk in response.iter_bytes():
        if deadline is not None:
            _remaining(deadline, source)
        content.extend(chunk)
        if len(content) > limit:
            raise ConnectorError(f"{source} response exceeded the configured size limit.")
    return bytes(content)


def _parse_github_time(value: object) -> Optional[datetime]:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(UTC)


def _github_activity(item: object) -> Optional[Mapping[str, object]]:
    if not isinstance(item, dict):
        return None
    external_id = item.get("id")
    event_type = item.get("type")
    occurred_at = _parse_github_time(item.get("created_at"))
    repo = item.get("repo")
    repo_name = repo.get("name") if isinstance(repo, dict) else None
    if (
        not isinstance(external_id, str)
        or not external_id[:100]
        or not isinstance(event_type, str)
        or occurred_at is None
        or not isinstance(repo_name, str)
        or "/" not in repo_name
    ):
        return None

    safe_repo = repo_name[:180]
    payload = item.get("payload") if isinstance(item.get("payload"), dict) else {}
    title = f"GitHub activity in {safe_repo}"
    description = event_type.removesuffix("Event") or "Activity"

    if event_type == "PushEvent":
        branch = str(payload.get("ref") or "").rsplit("/", 1)[-1][:80]
        commits = payload.get("size")
        title = f"Pushed to {safe_repo}"
        description = f"{commits if isinstance(commits, int) else 'New'} commit(s)"
        if branch:
            description += f" on {branch}"
    elif event_type == "PullRequestEvent":
        action = str(payload.get("action") or "updated")[:40]
        number = payload.get("number")
        title = f"Pull request {action} in {safe_repo}"
        description = f"Pull request #{number}" if isinstance(number, int) else "Pull request activity"
    elif event_type == "IssuesEvent":
        action = str(payload.get("action") or "updated")[:40]
        issue = payload.get("issue") if isinstance(payload.get("issue"), dict) else {}
        number = issue.get("number")
        title = f"Issue {action} in {safe_repo}"
        description = f"Issue #{number}" if isinstance(number, int) else "Issue activity"
    elif event_type == "CreateEvent":
        ref_type = str(payload.get("ref_type") or "item")[:40]
        title = f"Created {ref_type} in {safe_repo}"
        description = str(payload.get("ref") or f"New {ref_type}")[:200]
    elif event_type == "ForkEvent":
        title = f"Forked {safe_repo}"
        description = "Public repository fork activity"
    elif event_type == "WatchEvent":
        title = f"Starred {safe_repo}"
        description = "Public repository star activity"
    elif event_type == "ReleaseEvent":
        action = str(payload.get("action") or "updated")[:40]
        title = f"Release {action} in {safe_repo}"
        description = "Public release activity"

    return {
        "external_id": external_id[:100],
        "app": "GitHub",
        "icon": "github",
        "title": title[:200],
        "description": description[:4000],
        "occurred_at": occurred_at,
        "external_url": f"https://github.com/{quote(safe_repo, safe='/')}",
        "status": None,
        "category": "general",
        "featured": False,
    }


def fetch_github_activity(
    username: str,
    settings: ConnectorSettings,
    client: Optional[httpx.Client] = None,
    etag: Optional[str] = None,
) -> GitHubFetchResult:
    """Fetch one capped page from GitHub's delayed public user-events API."""

    url = f"https://api.github.com/users/{quote(username, safe='')}/events/public"
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": GITHUB_API_VERSION,
    }
    if etag:
        headers["If-None-Match"] = etag
    owned = client is None
    active_client = client or _owned_client(settings)
    deadline = monotonic_time.monotonic() + settings.timeout_seconds
    try:
        try:
            with active_client.stream(
                "GET",
                url,
                params={"per_page": settings.github_event_limit},
                headers=headers,
                timeout=_timeout(settings, _remaining(deadline, "GitHub")),
                follow_redirects=False,
            ) as response:
                if response.status_code == 304:
                    return GitHubFetchResult([], response.headers.get("etag") or etag, True)
                if response.status_code == 404:
                    raise ConnectorError("GitHub user was not found.")
                if response.status_code in {403, 429}:
                    raise ConnectorError("GitHub rate-limited this public activity request.")
                if response.status_code < 200 or response.status_code >= 300:
                    raise ConnectorError(f"GitHub returned HTTP {response.status_code}.")
                content = _read_limited(
                    response,
                    settings.max_response_bytes,
                    "GitHub",
                    deadline=deadline,
                )
                response_etag = response.headers.get("etag")
        except httpx.RequestError as error:
            raise ConnectorError("GitHub could not be reached before the request deadline.") from error

        try:
            payload = json.loads(content)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ConnectorError("GitHub returned an invalid JSON response.") from error
        if not isinstance(payload, list):
            raise ConnectorError("GitHub returned an unexpected response shape.")
        activities: List[Mapping[str, object]] = []
        for item in payload[: settings.github_event_limit]:
            mapped = _github_activity(item)
            if mapped is not None:
                activities.append(mapped)
        return GitHubFetchResult(activities, response_etag, False)
    finally:
        if owned:
            active_client.close()


def _public_addresses(hostname: str, port: int, timeout_seconds: float) -> List[str]:
    outcome: "queue.Queue[Tuple[bool, object]]" = queue.Queue(maxsize=1)

    def resolve() -> None:
        try:
            addresses = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
            outcome.put((True, addresses))
        except Exception as error:
            outcome.put((False, error))

    worker = threading.Thread(target=resolve, name="sylas-calendar-dns", daemon=True)
    worker.start()
    worker.join(timeout_seconds)
    if worker.is_alive():
        raise ConnectorError("Calendar host resolution exceeded the configured timeout.")
    succeeded, result = outcome.get_nowait()
    if not succeeded:
        raise ConnectorError("Calendar host could not be resolved.") from result
    addresses = result
    assert isinstance(addresses, list)
    if not addresses:
        raise ConnectorError("Calendar host could not be resolved.")
    public_addresses: List[str] = []
    for address in addresses:
        raw = address[4][0].split("%", 1)[0]
        try:
            parsed = ipaddress.ip_address(raw)
        except ValueError as error:
            raise ConnectorError("Calendar host resolved to an invalid address.") from error
        if not parsed.is_global:
            raise ConnectorError("Calendar feed must resolve only to public internet addresses.")
        if raw not in public_addresses:
            public_addresses.append(raw)
    return public_addresses


def validate_calendar_url(
    value: str,
    resolve: bool = False,
    resolve_timeout: float = 10.0,
) -> str:
    parsed = urlsplit(value)
    if parsed.scheme.lower() != "https":
        raise ValueError("iCalendar URL must use HTTPS")
    if not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("iCalendar URL must have a public host and no embedded credentials")
    hostname = parsed.hostname.rstrip(".").lower()
    if hostname == "localhost" or hostname.endswith(".localhost") or hostname.endswith(".local"):
        raise ValueError("iCalendar URL must use a public host")
    try:
        literal = ipaddress.ip_address(hostname)
    except ValueError:
        literal = None
    if literal is not None and not literal.is_global:
        raise ValueError("iCalendar URL must use a public address")
    try:
        port = parsed.port or 443
    except ValueError as error:
        raise ValueError("iCalendar URL has an invalid port") from error
    try:
        canonical_host = hostname.encode("idna").decode("ascii")
    except UnicodeError as error:
        raise ValueError("iCalendar URL has an invalid host") from error
    rendered_host = f"[{canonical_host}]" if ":" in canonical_host else canonical_host
    canonical_netloc = rendered_host if port == 443 else f"{rendered_host}:{port}"
    normalized = urlunsplit(("https", canonical_netloc, parsed.path or "/", parsed.query, ""))
    if resolve:
        _public_addresses(hostname, port, resolve_timeout)
    return normalized


def _fetch_calendar_bytes(
    url: str,
    settings: ConnectorSettings,
    client: Optional[httpx.Client],
) -> bytes:
    owned = client is None
    active_client = client or _owned_client(settings)
    current = url
    deadline = monotonic_time.monotonic() + settings.timeout_seconds
    try:
        for redirect_count in range(settings.max_redirects + 1):
            try:
                current = validate_calendar_url(current, resolve=False)
            except ValueError as error:
                raise ConnectorError(str(error)) from error
            parsed = urlsplit(current)
            hostname = parsed.hostname
            assert hostname is not None
            port = parsed.port or 443
            addresses = _public_addresses(
                hostname,
                port,
                _remaining(deadline, "Calendar feed"),
            )
            redirect_destination: Optional[str] = None
            last_request_error: Optional[httpx.RequestError] = None
            for address in addresses:
                pinned_host = f"[{address}]" if ":" in address else address
                pinned_netloc = pinned_host if port == 443 else f"{pinned_host}:{port}"
                pinned_url = urlunsplit(
                    ("https", pinned_netloc, parsed.path or "/", parsed.query, "")
                )
                try:
                    with active_client.stream(
                        "GET",
                        pinned_url,
                        headers={
                            "Accept": "text/calendar, text/plain;q=0.8",
                            "Host": parsed.netloc,
                            "Connection": "close",
                        },
                        timeout=_timeout(settings, _remaining(deadline, "Calendar feed")),
                        follow_redirects=False,
                        extensions={"sni_hostname": hostname},
                    ) as response:
                        if response.is_redirect:
                            location = response.headers.get("location")
                            if not location:
                                raise ConnectorError(
                                    "Calendar feed returned a redirect without a destination."
                                )
                            if redirect_count >= settings.max_redirects:
                                raise ConnectorError("Calendar feed exceeded the redirect limit.")
                            redirect_destination = urljoin(current, location)
                            break
                        if response.status_code < 200 or response.status_code >= 300:
                            raise ConnectorError(
                                f"Calendar feed returned HTTP {response.status_code}."
                            )
                        return _read_limited(
                            response,
                            settings.max_response_bytes,
                            "Calendar feed",
                            deadline=deadline,
                        )
                except httpx.RequestError as error:
                    # DNS commonly returns several valid A/AAAA records. Preserve
                    # the shared deadline but try every validated public address.
                    last_request_error = error

            if redirect_destination is not None:
                current = redirect_destination
                continue
            if last_request_error is not None:
                raise ConnectorError(
                    "Calendar feed could not be reached before the request deadline."
                ) from last_request_error
        raise ConnectorError("Calendar feed exceeded the redirect limit.")
    finally:
        if owned:
            active_client.close()


def _calendar_datetime(value: object, local_zone: ZoneInfo) -> Tuple[datetime, bool]:
    if isinstance(value, datetime):
        aware = value.replace(tzinfo=local_zone) if value.tzinfo is None else value
        return aware.astimezone(UTC), False
    if isinstance(value, date):
        return datetime.combine(value, time.min, tzinfo=local_zone).astimezone(UTC), True
    raise ValueError("calendar date is missing or invalid")


def _calendar_url(component: object) -> Optional[str]:
    raw = component.get("URL")
    if raw is None:
        return None
    try:
        value = str(raw).strip()
        parsed = urlsplit(value)
    except (TypeError, ValueError):
        return None
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        return None
    return value[:2048]


def _validate_recurrence_complexity(calendar: Calendar, result_limit: int) -> None:
    """Reject recurrence shapes that can expand heavily before yielding once."""

    components = list(calendar.walk("VEVENT"))
    component_limit = max(100, result_limit)
    if len(components) > component_limit:
        raise ConnectorError("Calendar feed contains too many event definitions.")

    explicit_dates = 0
    for component in components:
        recurrence = component.get("RRULE")
        if isinstance(recurrence, list):
            if len(recurrence) != 1:
                raise ConnectorError("Calendar events may contain only one recurrence rule.")
            recurrence = recurrence[0]
        if recurrence is not None:
            frequencies = recurrence.get("FREQ", [])
            frequency = str(frequencies[0]).upper() if len(frequencies) == 1 else ""
            if frequency not in {"DAILY", "WEEKLY", "MONTHLY", "YEARLY"}:
                raise ConnectorError(
                    "Calendar feed uses a recurrence frequency that is too expensive to expand."
                )
            value_count = sum(len(values) for values in recurrence.values())
            if value_count > 128:
                raise ConnectorError("Calendar feed contains an overly complex recurrence rule.")
            time_combinations = 1
            for key in ("BYHOUR", "BYMINUTE", "BYSECOND"):
                values = recurrence.get(key, [])
                time_combinations *= max(1, len(values))
            if time_combinations > 32:
                raise ConnectorError("Calendar feed contains an overly dense recurrence rule.")

        raw_dates = component.get("RDATE")
        date_groups = raw_dates if isinstance(raw_dates, list) else [raw_dates]
        for group in date_groups:
            if group is not None:
                explicit_dates += len(getattr(group, "dts", ()))
        if explicit_dates > component_limit * 4:
            raise ConnectorError("Calendar feed contains too many explicit recurrence dates.")


def parse_icalendar_events(
    content: bytes,
    timezone_name: str,
    now: datetime,
    limit: int,
) -> List[Mapping[str, object]]:
    try:
        calendar = Calendar.from_ical(content)
    except Exception as error:
        raise ConnectorError("Calendar feed is not valid iCalendar data.") from error
    local_zone = ZoneInfo(timezone_name)
    _validate_recurrence_complexity(calendar, limit)
    earliest = now.astimezone(UTC) - timedelta(days=30)
    latest = now.astimezone(UTC) + timedelta(days=365)
    events: List[Mapping[str, object]] = []
    examined_occurrences = 0
    # The result cap alone is insufficient when a hostile recurrence produces
    # millions of invalid or cancelled occurrences. Bound work independently.
    scan_limit = max(100, limit * 4)
    identities = set()
    try:
        occurrences = recurring_ical_events.of(calendar, skip_bad_series=True).after(earliest)
    except Exception as error:
        raise ConnectorError("Calendar recurrence rules could not be read safely.") from error
    try:
        iterator = iter(occurrences)
        while len(events) < limit:
            try:
                component = next(iterator)
            except StopIteration:
                break
            examined_occurrences += 1
            if examined_occurrences > scan_limit:
                raise ConnectorError(
                    "Calendar feed contains too many recurring or unusable occurrences."
                )
            try:
                if str(component.get("STATUS") or "").strip().upper() == "CANCELLED":
                    continue
                raw_start = component.decoded("DTSTART")
                start_at, all_day = _calendar_datetime(raw_start, local_zone)
                if start_at > latest:
                    break
                raw_end = component.decoded("DTEND", None)
                if raw_end is not None:
                    end_at, _ = _calendar_datetime(raw_end, local_zone)
                else:
                    duration = component.decoded("DURATION", None)
                    if isinstance(duration, timedelta):
                        end_at = start_at + duration
                    else:
                        end_at = start_at + timedelta(days=1) if all_day else start_at
                if end_at < start_at or end_at < earliest:
                    continue
                title = str(component.get("SUMMARY") or "Untitled event").strip()[:200]
                if not title:
                    title = "Untitled event"
                location = str(component.get("LOCATION") or "").strip()
                description = str(component.get("DESCRIPTION") or "").strip()
                detail = " · ".join(part for part in (location, description) if part)[:4000]
                uid = str(component.get("UID") or "").strip()
                recurrence = component.get("RECURRENCE-ID")
                identity = f"{uid}|{recurrence or start_at.isoformat()}"
                if not uid:
                    identity = hashlib.sha256(
                        f"{title}|{start_at.isoformat()}|{end_at.isoformat()}".encode("utf-8")
                    ).hexdigest()
                identity = identity[:500]
                if identity in identities:
                    continue
                identities.add(identity)
                events.append(
                    {
                        "external_id": identity,
                        "title": title,
                        "detail": detail,
                        "start_at": start_at,
                        "end_at": end_at,
                        "source": "iCalendar",
                        "external_url": _calendar_url(component),
                    }
                )
            except (KeyError, TypeError, ValueError, OverflowError):
                continue
    except ConnectorError:
        raise
    except Exception as error:
        raise ConnectorError("Calendar recurrence rules could not be expanded safely.") from error
    events.sort(key=lambda item: (item["start_at"], item["external_id"]))
    return events


def fetch_icalendar_events(
    url: str,
    timezone_name: str,
    now: datetime,
    settings: ConnectorSettings,
    client: Optional[httpx.Client] = None,
) -> Sequence[Mapping[str, object]]:
    content = _fetch_calendar_bytes(url, settings, client)
    return parse_icalendar_events(
        content,
        timezone_name=timezone_name,
        now=now,
        limit=settings.calendar_event_limit,
    )
