"""Read-only Google Calendar event synchronization."""

from __future__ import annotations

from datetime import date, datetime, time, timedelta, timezone
from typing import List, Mapping, Optional, Tuple
from urllib.parse import quote
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ..base import IntegrationIdentity, NormalizedActivity, SyncResult, TokenBundle
from ..provider_http import ProviderRequestError, require_list, request_json, require_object
from .google import GoogleOAuthProvider


UTC = timezone.utc
CALENDAR_API_ROOT = "https://www.googleapis.com/calendar/v3"
MAX_EVENT_PAGES = 10
MAX_EVENTS_PER_SYNC = 500


def _aware_datetime(value: object) -> Optional[datetime]:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, OverflowError):
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(UTC)


def _event_time(
    block: object,
    *,
    fallback_timezone: str = "UTC",
) -> Tuple[Optional[datetime], bool]:
    if not isinstance(block, dict):
        return None, False
    date_time = _aware_datetime(block.get("dateTime"))
    if date_time is not None:
        return date_time, False
    raw_date = block.get("date")
    if not isinstance(raw_date, str):
        return None, False
    try:
        parsed_date = date.fromisoformat(raw_date)
        zone_name = block.get("timeZone")
        try:
            zone = ZoneInfo(zone_name if isinstance(zone_name, str) else fallback_timezone)
        except ZoneInfoNotFoundError:
            zone = UTC
        return datetime.combine(parsed_date, time.min, tzinfo=zone).astimezone(UTC), True
    except (ValueError, OverflowError):
        return None, False


class GoogleCalendarProvider(GoogleOAuthProvider):
    provider_name = "Google Calendar"

    def sync_metadata(
        self,
        tokens: TokenBundle,
        identity: IntegrationIdentity,
        *,
        cursor: Optional[str] = None,
    ) -> SyncResult:
        authorization = {"Authorization": f"Bearer {tokens.access_token}"}
        activities: List[NormalizedActivity] = []
        page_token = None
        next_cursor = None
        pages = 0
        calendar_timezone = "UTC"
        while pages < MAX_EVENT_PAGES and len(activities) < MAX_EVENTS_PER_SYNC:
            params = {
                "singleEvents": "true",
                "showDeleted": "true",
                "maxResults": min(250, MAX_EVENTS_PER_SYNC - len(activities)),
            }
            if cursor:
                params["syncToken"] = cursor
            else:
                params["timeMin"] = (
                    self.clock().astimezone(UTC) - timedelta(days=1)
                ).isoformat().replace("+00:00", "Z")
                params["timeMax"] = (
                    self.clock().astimezone(UTC) + timedelta(days=90)
                ).isoformat().replace("+00:00", "Z")
                params["orderBy"] = "startTime"
            if page_token:
                params["pageToken"] = page_token
            response = request_json(
                self.http_client,
                "GET",
                f"{CALENDAR_API_ROOT}/calendars/primary/events",
                headers=authorization,
                params=params,
                timeout_seconds=self.timeout_seconds,
                provider_name=self.provider_name,
            )
            payload = require_object(response.data, self.provider_name)
            raw_calendar_timezone = payload.get("timeZone")
            if isinstance(raw_calendar_timezone, str) and raw_calendar_timezone:
                calendar_timezone = raw_calendar_timezone[:200]
            for item in require_list(payload.get("items", []), self.provider_name):
                if not isinstance(item, dict):
                    continue
                try:
                    normalized_item = dict(item)
                    normalized_item["_sylas_calendar_timezone"] = calendar_timezone
                    activities.append(self.normalize_activity(normalized_item))
                except (TypeError, ValueError, KeyError):
                    continue
                if len(activities) >= MAX_EVENTS_PER_SYNC:
                    break
            raw_page_token = payload.get("nextPageToken")
            page_token = (
                raw_page_token
                if isinstance(raw_page_token, str) and raw_page_token
                else None
            )
            raw_sync_token = payload.get("nextSyncToken")
            if isinstance(raw_sync_token, str) and raw_sync_token:
                next_cursor = raw_sync_token[:2000]
            pages += 1
            if page_token is None:
                break
        if page_token is not None:
            # Google issues a durable nextSyncToken only on the final page. A
            # partial "success" would either discard the remaining pages or
            # persist the previous cursor and replay this same batch forever.
            raise ProviderRequestError(
                "provider_page_limit_exceeded",
                "Google Calendar returned more events than this bounded sync can process.",
            )
        if next_cursor is None:
            raise ProviderRequestError(
                "malformed_provider_response",
                "Google Calendar did not return a synchronization checkpoint.",
            )
        return SyncResult(
            metadata_items=tuple(item.metadata for item in activities),
            activities=tuple(activities),
            next_cursor=next_cursor,
            items_examined=len(activities),
        )

    def normalize_activity(self, payload: Mapping[str, object]) -> NormalizedActivity:
        external_id = payload.get("id")
        if not isinstance(external_id, str) or not external_id:
            raise ValueError("Calendar event is missing an ID")
        status = payload.get("status")
        cancelled = status == "cancelled"
        timezone_name = payload.get("_sylas_calendar_timezone") or payload.get("timeZone")
        fallback_timezone = timezone_name if isinstance(timezone_name, str) else "UTC"
        start_at, all_day = _event_time(
            payload.get("start"), fallback_timezone=fallback_timezone
        )
        end_at, _ = _event_time(payload.get("end"), fallback_timezone=fallback_timezone)
        if start_at is None:
            # Deleted incremental records sometimes omit their times. Preserve a
            # tombstone timestamp so persistence can remove/hide the old event.
            if not cancelled:
                raise ValueError("Calendar event is missing its start time")
            start_at = self.clock().astimezone(UTC)
        if end_at is None or end_at < start_at:
            end_at = start_at + (timedelta(days=1) if all_day else timedelta(hours=1))
        raw_title = payload.get("summary")
        title = (
            " ".join(raw_title.split())[:300]
            if isinstance(raw_title, str) and raw_title.strip()
            else "Untitled event"
        )
        location = payload.get("location")
        location = location[:500] if isinstance(location, str) else ""
        organizer = payload.get("organizer")
        organizer_email = None
        organizer_name = None
        if isinstance(organizer, dict):
            if isinstance(organizer.get("email"), str):
                organizer_email = organizer["email"][:320]
            if isinstance(organizer.get("displayName"), str):
                organizer_name = organizer["displayName"][:300]
        attendance = None
        attendees = payload.get("attendees")
        if isinstance(attendees, list):
            for attendee in attendees:
                if isinstance(attendee, dict) and attendee.get("self") is True:
                    raw_attendance = attendee.get("responseStatus")
                    if isinstance(raw_attendance, str):
                        attendance = raw_attendance[:100]
                    break
        source_url = payload.get("htmlLink")
        if not isinstance(source_url, str) or not source_url.startswith("https://"):
            source_url = None
        updated_at = _aware_datetime(payload.get("updated"))
        now = self.clock().astimezone(UTC)
        requires_attention = (
            not cancelled
            and start_at >= now
            and start_at <= now + timedelta(hours=24)
            and attendance not in {"declined"}
        )
        return NormalizedActivity(
            external_activity_id=external_id[:500],
            activity_type="calendar_event",
            title=title,
            summary=(location and f"Location: {location}") or (
                "Canceled event" if cancelled else "Upcoming calendar event"
            ),
            source_name="Google Calendar",
            source_url=source_url,
            occurred_at=start_at,
            importance="high" if requires_attention else "normal",
            status="cancelled" if cancelled else "scheduled",
            requires_attention=requires_attention,
            contains_sensitive_content=False,
            content_access_state="metadata_only",
            metadata={
                "event_id": external_id[:500],
                "start_at": start_at.isoformat(),
                "end_at": end_at.isoformat(),
                "all_day": all_day,
                "location": location,
                "organizer": organizer_name or organizer_email,
                "attendance_status": attendance,
                "calendar_id": "primary",
                "calendar_timezone": fallback_timezone,
                "provider_updated_at": updated_at.isoformat() if updated_at else None,
                "recurring_event_id": (
                    payload.get("recurringEventId")[:500]
                    if isinstance(payload.get("recurringEventId"), str)
                    else None
                ),
                "cancelled": cancelled,
            },
        )
