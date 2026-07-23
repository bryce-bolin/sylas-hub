"""Business logic derived only from persisted local records and live connector data."""

from __future__ import annotations

from datetime import date, datetime, time, timedelta, timezone
import threading
from typing import Callable, Dict, List, Optional, Sequence
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

import httpx

from .connectors import (
    ConnectorError,
    ConnectorSettings,
    fetch_github_activity,
    fetch_icalendar_events,
    validate_calendar_url,
)
from .database import Database, RecordConflictError
from .models import (
    AppActivity,
    AppIconName,
    AssistantAnswer,
    AssistantQuestion,
    AssistantSource,
    Connection,
    ConnectionCreate,
    ConnectionProvider,
    ConnectionState,
    ConnectionSyncResult,
    DailyBriefing,
    DashboardRecommendation,
    DashboardResponse,
    DashboardTask,
    DashboardUser,
    EventCreate,
    EventUpdate,
    GitHubConnectionConfig,
    ICalendarConnectionConfig,
    Profile,
    ProfileUpdate,
    ScheduleEvent,
    ScheduleEventPage,
    SuggestedAction,
    SuggestedActionKind,
    TaskCreate,
    TaskPriority,
    TaskUpdate,
    WeeklyProgressPoint,
)
from .integrations.storage import IntegrationStorage


UTC = timezone.utc
INTEGRATION_ENTITY_ID_OFFSET = 4_000_000_000_000


def _stored_iso_datetime(value: object) -> Optional[datetime]:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, OverflowError):
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(UTC)


class SyncFailedError(RuntimeError):
    pass


def utc_now() -> datetime:
    return datetime.now(UTC)


def _day_bounds(day: date, zone: ZoneInfo) -> tuple[datetime, datetime]:
    start = datetime.combine(day, time.min, tzinfo=zone)
    end = datetime.combine(day + timedelta(days=1), time.min, tzinfo=zone)
    return start.astimezone(UTC), end.astimezone(UTC)


def _plural(count: int, singular: str) -> str:
    return singular if count == 1 else f"{singular}s"


def _greeting(hour: int) -> str:
    if hour < 12:
        return "Good morning"
    if hour < 17:
        return "Good afternoon"
    return "Good evening"


def _clock_label(value: datetime) -> str:
    """Format a 12-hour clock without platform-specific strftime flags."""

    hour = value.strftime("%I").lstrip("0") or "0"
    return f"{hour}:{value.strftime('%M %p')}"


def _next_event_label(event: Optional[ScheduleEvent], now: datetime, zone: ZoneInfo) -> str:
    if event is None:
        return "No upcoming events"
    if event.start_at <= now < event.end_at:
        return f"{event.title} is happening now"
    local_start = event.start_at.astimezone(zone)
    seconds = max(0, int((event.start_at - now).total_seconds()))
    if seconds < 60:
        return f"{event.title} starts now"
    if seconds < 60 * 60:
        minutes = max(1, round(seconds / 60))
        return f"{event.title} in {minutes} min"
    if seconds < 24 * 60 * 60 and local_start.date() == now.astimezone(zone).date():
        hours = seconds // 3600
        minutes = (seconds % 3600) // 60
        duration = f"{hours} hr" + (f" {minutes} min" if minutes else "")
        return f"{event.title} in {duration}"
    return (
        f"{event.title} on {local_start.strftime('%a, %b')} {local_start.day} "
        f"at {_clock_label(local_start)}"
    )


def _task_rank(task: DashboardTask, now: datetime) -> tuple[int, int, datetime, int]:
    priority = {
        TaskPriority.HIGH: 0,
        TaskPriority.NORMAL: 1,
        TaskPriority.LOW: 2,
    }[task.priority]
    due = task.due_at or datetime.max.replace(tzinfo=UTC)
    overdue = 0 if task.due_at is not None and task.due_at < now else 1
    return overdue, priority, due, task.id


class DashboardService:
    def __init__(
        self,
        database: Database,
        *,
        clock: Callable[[], datetime] = utc_now,
        http_client: Optional[httpx.Client] = None,
        connector_settings: Optional[ConnectorSettings] = None,
    ) -> None:
        self.database = database
        self.clock = clock
        self.http_client = http_client
        self.connector_settings = connector_settings or ConnectorSettings()
        self._connection_locks: Dict[int, threading.Lock] = {}
        self._connection_locks_guard = threading.Lock()

    def _connection_lock(self, connection_id: int) -> threading.Lock:
        with self._connection_locks_guard:
            return self._connection_locks.setdefault(connection_id, threading.Lock())

    def now(self) -> datetime:
        value = self.clock()
        if value.tzinfo is None or value.utcoffset() is None:
            raise RuntimeError("Application clock must return an aware datetime")
        return value.astimezone(UTC)

    def profile(self) -> Profile:
        return self.database.get_profile()

    def update_profile(self, update: ProfileUpdate) -> Profile:
        return self.database.update_profile(update, self.now())

    def create_task(self, create: TaskCreate) -> DashboardTask:
        return self.database.create_task(create, self.now())

    def update_task(self, task_id: int, update: TaskUpdate) -> DashboardTask:
        return self.database.update_task(task_id, update, self.now())

    def delete_task(self, task_id: int) -> None:
        self.database.delete_task(task_id)

    def create_event(self, create: EventCreate) -> ScheduleEvent:
        return self.database.create_event(create, self.now())

    def update_event(self, event_id: int, update: EventUpdate) -> ScheduleEvent:
        return self.database.update_event(event_id, update, self.now())

    def delete_event(self, event_id: int) -> None:
        self.database.delete_event(event_id)

    def create_connection(self, create: ConnectionCreate) -> Connection:
        if create.provider == ConnectionProvider.GITHUB:
            assert isinstance(create.config, GitHubConnectionConfig)
            create.config.username = create.config.username.lower()
            account_label = create.account_label or f"@{create.config.username}"
        else:
            assert isinstance(create.config, ICalendarConnectionConfig)
            try:
                normalized = validate_calendar_url(create.config.url, resolve=False)
            except ValueError as error:
                raise ValueError(str(error)) from error
            create.config.url = normalized
            hostname = urlsplit(normalized).hostname or "Calendar feed"
            account_label = create.account_label or hostname[:200]
        return self.database.create_connection(create, account_label, self.now())

    def delete_connection(self, connection_id: int) -> None:
        lock = self._connection_lock(connection_id)
        if not lock.acquire(blocking=False):
            raise RecordConflictError("That connection is currently syncing")
        try:
            self.database.delete_connection(connection_id)
        finally:
            lock.release()

    def sync_connection(self, connection_id: int) -> ConnectionSyncResult:
        lock = self._connection_lock(connection_id)
        if not lock.acquire(blocking=False):
            raise RecordConflictError("That connection is already syncing")
        try:
            stored = self.database.get_connection(connection_id)
            now = self.now()
            try:
                if stored.public.provider == ConnectionProvider.GITHUB:
                    result = fetch_github_activity(
                        stored.config["username"],
                        self.connector_settings,
                        client=self.http_client,
                        etag=stored.sync_etag,
                    )
                    connection = self.database.complete_github_sync(
                        connection_id,
                        result.activities,
                        self.now(),
                        etag=result.etag,
                    )
                    return ConnectionSyncResult(
                        connection=connection,
                        imported_activities=0 if result.not_modified else len(result.activities),
                        imported_events=0,
                    )

                profile = self.database.get_profile()
                events = fetch_icalendar_events(
                    stored.config["url"],
                    profile.timezone,
                    now,
                    self.connector_settings,
                    client=self.http_client,
                )
                connection = self.database.complete_icalendar_sync(connection_id, events, self.now())
                return ConnectionSyncResult(
                    connection=connection,
                    imported_activities=0,
                    imported_events=len(events),
                )
            except ConnectorError as error:
                self.database.mark_connection_error(connection_id, str(error), self.now())
                raise SyncFailedError(str(error)) from error
        finally:
            lock.release()

    def schedule_events(self, offset: int = 0, limit: int = 500) -> ScheduleEventPage:
        now = self.now()
        profile = self.database.get_profile()
        zone = ZoneInfo(profile.timezone)
        day_start, _ = _day_bounds(now.astimezone(zone).date(), zone)
        total = self.database.count_events(start_at=day_start)
        events = self.database.list_events(start_at=day_start, limit=limit, offset=offset)
        return ScheduleEventPage(
            events=events,
            offset=offset,
            limit=limit,
            total=total,
            has_more=offset + len(events) < total,
        )

    def dashboard(self, user_id: int = 1) -> DashboardResponse:
        now = self.now()
        profile = self.database.get_profile()
        zone = ZoneInfo(profile.timezone)
        local_now = now.astimezone(zone)
        day_start, day_end = _day_bounds(local_now.date(), zone)
        integration_storage = IntegrationStorage(self.database)
        integration_records = integration_storage.list_activities(user_id, limit=500)
        integration_calendar_events: List[ScheduleEvent] = []
        for activity in integration_records:
            if activity.activity_type != "calendar_event" or activity.status == "cancelled":
                continue
            start_at = _stored_iso_datetime(activity.metadata.get("start_at")) or activity.occurred_at
            end_at = _stored_iso_datetime(activity.metadata.get("end_at"))
            if end_at is None or end_at < start_at:
                end_at = start_at + timedelta(hours=1)
            if end_at < day_start:
                continue
            integration_calendar_events.append(
                ScheduleEvent(
                    id=INTEGRATION_ENTITY_ID_OFFSET + activity.id,
                    title=activity.title[:200],
                    detail=activity.summary[:4000],
                    start_at=start_at,
                    end_at=end_at,
                    source=activity.source_name[:100],
                    external_url=activity.source_url,
                    connection_id=INTEGRATION_ENTITY_ID_OFFSET + activity.connected_account_id,
                )
            )
        today_integration_count = sum(
            day_start <= event.start_at < day_end for event in integration_calendar_events
        )
        today_event_count = self.database.count_events(day_start, day_end) + today_integration_count
        # Imported calendars are already bounded during expansion. Keep manually
        # created future events reachable even when they are more than a year out.
        local_schedule = self.database.list_events(day_start, limit=500)
        schedule_total = self.database.count_events(start_at=day_start) + len(
            integration_calendar_events
        )
        schedule = sorted(
            [*local_schedule, *integration_calendar_events],
            key=lambda event: (event.start_at, event.id),
        )[:500]
        upcoming = [event for event in schedule if event.end_at >= now][:25]
        next_event = next((event for event in upcoming if event.end_at >= now), None)
        tasks = self.database.list_tasks()
        open_tasks = [task for task in tasks if not task.completed]
        connections = self.database.list_connections()
        legacy_activities = self.database.list_activities()
        integration_icons = {
            "gmail": AppIconName.GMAIL,
            "google_calendar": AppIconName.GOOGLE_CALENDAR,
            "canvas": AppIconName.CANVAS,
            "slack": AppIconName.SLACK,
            "github": AppIconName.GITHUB,
        }
        integration_names = {
            "gmail": "Gmail",
            "google_calendar": "Google Calendar",
            "canvas": "Canvas",
            "slack": "Slack",
            "github": "GitHub",
        }
        normalized_activities = [
            AppActivity(
                id=INTEGRATION_ENTITY_ID_OFFSET + item.id,
                app=integration_names.get(item.provider, item.source_name)[:200],
                icon=integration_icons.get(item.provider, AppIconName.CALENDAR),
                title=item.title[:200],
                description=item.summary[:4000],
                occurred_at=item.occurred_at,
                external_url=item.source_url,
            )
            for item in integration_records
            if item.status != "cancelled"
        ]
        activities = sorted(
            [*legacy_activities, *normalized_activities],
            key=lambda item: (item.occurred_at, item.id),
            reverse=True,
        )[:50]

        summary = (
            f"You have {today_event_count} {_plural(today_event_count, 'event')} today and "
            f"{len(open_tasks)} open {_plural(len(open_tasks), 'task')}."
        )
        error_connections = [item for item in connections if item.state == ConnectionState.ERROR]
        never_synced = [item for item in connections if item.state == ConnectionState.NEVER_SYNCED]
        ranked_tasks = sorted(open_tasks, key=lambda item: _task_rank(item, now))
        attention_accounts = [
            item
            for item in integration_storage.list_accounts(
                user_id, include_disconnected=False
            )
            if item.connection_status in {"action_required", "expired", "error"}
        ]
        pending_permissions = integration_storage.count_permissions(
            user_id, status="pending"
        )
        if error_connections or attention_accounts:
            note = (
                f"{len(error_connections) + len(attention_accounts)} "
                f"{_plural(len(error_connections) + len(attention_accounts), 'connection')} "
                "needs attention."
            )
        elif pending_permissions:
            note = (
                f"{pending_permissions} {_plural(pending_permissions, 'email')} "
                "ready for privacy review."
            )
        elif never_synced:
            note = (
                f"{len(never_synced)} {_plural(len(never_synced), 'connection')} "
                "has not been synced yet."
            )
        elif ranked_tasks:
            note = f"Top priority: {ranked_tasks[0].title}."
        elif next_event:
            note = f"Next on your schedule: {next_event.title}."
        else:
            note = "Your local workspace has no pending items."

        recommendation: Optional[DashboardRecommendation] = None
        if ranked_tasks:
            task = ranked_tasks[0]
            if task.due_at is not None and task.due_at < now:
                detail = "This task is overdue. Review it before taking on something new."
            elif task.priority == TaskPriority.HIGH:
                detail = "This is your highest-priority open task."
            elif task.due_at is not None:
                local_due = task.due_at.astimezone(zone)
                detail = f"This task is due {local_due.strftime('%a')} at {_clock_label(local_due)}."
            else:
                detail = "This is the next open task in your workspace."
            recommendation = DashboardRecommendation(
                title=task.title,
                detail=detail,
                suggested_action=SuggestedAction(
                    kind=SuggestedActionKind.OPEN_TASK,
                    label="Open task",
                    target_id=task.id,
                ),
            )
        elif next_event:
            recommendation = DashboardRecommendation(
                title=f"Prepare for {next_event.title}",
                detail=_next_event_label(next_event, now, zone),
                suggested_action=SuggestedAction(
                    kind=SuggestedActionKind.OPEN_EVENT,
                    label="Open event",
                    target_id=next_event.id,
                ),
            )

        return DashboardResponse(
            user=DashboardUser(
                name=profile.name,
                workspace_name=profile.workspace_name,
                timezone=profile.timezone,
            ),
            date_label=f"{local_now.strftime('%A, %B')} {local_now.day}",
            greeting=_greeting(local_now.hour),
            next_event=_next_event_label(next_event, now, zone),
            briefing=DailyBriefing(summary=summary, note=note),
            recommendation=recommendation,
            app_activities=activities,
            schedule_events=schedule,
            schedule_event_total=schedule_total,
            schedule_events_truncated=len(schedule) < schedule_total,
            tasks=tasks,
            weekly_progress=self._weekly_progress(now, zone, local_now.date()),
            connections=connections,
        )

    def _weekly_progress(
        self,
        now: datetime,
        zone: ZoneInfo,
        today: date,
    ) -> List[WeeklyProgressPoint]:
        first_day = today - timedelta(days=6)
        start, _ = _day_bounds(first_day, zone)
        _, end = _day_bounds(today, zone)
        completion_times = self.database.completion_times(start, end)
        counts: Dict[date, int] = {first_day + timedelta(days=index): 0 for index in range(7)}
        for completed_at in completion_times:
            local_day = completed_at.astimezone(zone).date()
            if local_day in counts:
                counts[local_day] += 1
        maximum = max(counts.values(), default=0)
        points: List[WeeklyProgressPoint] = []
        for day, count in counts.items():
            value = round((count / maximum) * 100) if maximum else 0
            points.append(
                WeeklyProgressPoint(
                    day=day.strftime("%a")[:1],
                    date=day,
                    value=value,
                    count=count,
                )
            )
        return points

    def answer(self, question: AssistantQuestion) -> AssistantAnswer:
        """Answer using only records read from this local workspace; never take actions."""

        now = self.now()
        profile = self.database.get_profile()
        zone = ZoneInfo(profile.timezone)
        prompt = question.prompt.casefold()
        tasks = self.database.list_tasks()
        open_tasks = sorted(
            (task for task in tasks if not task.completed),
            key=lambda item: _task_rank(item, now),
        )
        upcoming = [
            event
            for event in self.database.list_events(start_at=now, limit=10)
            if event.end_at >= now
        ]
        connections = self.database.list_connections()

        asks_schedule = any(word in prompt for word in ("schedule", "calendar", "event", "meeting"))
        asks_tasks = any(word in prompt for word in ("task", "priority", "urgent", "deadline", "next"))
        asks_connections = any(word in prompt for word in ("connection", "sync", "github", "calendar feed"))

        if asks_connections:
            if not connections:
                return AssistantAnswer(
                    answer="There are no connections configured in this local workspace.",
                    sources=[],
                )
            errors = [item for item in connections if item.state == ConnectionState.ERROR]
            pending = [item for item in connections if item.state == ConnectionState.NEVER_SYNCED]
            source_items = [
                AssistantSource(kind="connection", id=item.id, label=item.account_label)
                for item in connections[:5]
            ]
            if errors:
                connection = errors[0]
                return AssistantAnswer(
                    answer=(
                        f"{len(errors)} {_plural(len(errors), 'connection')} failed its last sync. "
                        f"{connection.account_label}: {connection.error or 'Unknown sync error.'}"
                    ),
                    sources=source_items,
                    suggested_action=SuggestedAction(
                        kind=SuggestedActionKind.SYNC_CONNECTION,
                        label="Retry sync",
                        target_id=connection.id,
                    ),
                )
            if pending:
                connection = pending[0]
                return AssistantAnswer(
                    answer=(
                        f"{len(pending)} {_plural(len(pending), 'connection')} has not been synced yet. "
                        "This assistant cannot sync it without your explicit request."
                    ),
                    sources=source_items,
                    suggested_action=SuggestedAction(
                        kind=SuggestedActionKind.SYNC_CONNECTION,
                        label="Sync connection",
                        target_id=connection.id,
                    ),
                )
            return AssistantAnswer(
                answer=f"All {len(connections)} configured connections completed their last manual sync.",
                sources=source_items,
            )

        if asks_schedule:
            if not upcoming:
                return AssistantAnswer(
                    answer="There are no current or upcoming events in this workspace.",
                    sources=[],
                )
            first = upcoming[0]
            remaining = len(upcoming) - 1
            answer = _next_event_label(first, now, zone) + "."
            if remaining:
                answer += f" There {'is' if remaining == 1 else 'are'} {remaining} more upcoming {_plural(remaining, 'event')} loaded."
            return AssistantAnswer(
                answer=answer,
                sources=[
                    AssistantSource(kind="event", id=item.id, label=item.title)
                    for item in upcoming[:5]
                ],
                suggested_action=SuggestedAction(
                    kind=SuggestedActionKind.OPEN_EVENT,
                    label="Open next event",
                    target_id=first.id,
                ),
            )

        if asks_tasks:
            if not open_tasks:
                return AssistantAnswer(
                    answer="There are no open tasks in this workspace.",
                    sources=[],
                )
            task = open_tasks[0]
            due_text = ""
            if task.due_at is not None:
                local_due = task.due_at.astimezone(zone)
                due_text = f" It is due {local_due.strftime('%A')} at {_clock_label(local_due)}."
            return AssistantAnswer(
                answer=f"Your next task is {task.title}.{due_text}",
                sources=[
                    AssistantSource(kind="task", id=item.id, label=item.title)
                    for item in open_tasks[:5]
                ],
                suggested_action=SuggestedAction(
                    kind=SuggestedActionKind.OPEN_TASK,
                    label="Open task",
                    target_id=task.id,
                ),
            )

        if not tasks and not upcoming and not connections:
            return AssistantAnswer(
                answer="Your local workspace has no tasks, upcoming events, or connections yet.",
                sources=[],
            )
        return AssistantAnswer(
            answer=(
                f"This workspace currently has {len(open_tasks)} open {_plural(len(open_tasks), 'task')}, "
                f"{len(upcoming)} upcoming {_plural(len(upcoming), 'event')}, and "
                f"{len(connections)} configured {_plural(len(connections), 'connection')}."
            ),
            sources=[],
        )
