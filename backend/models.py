"""Strict API contracts for the local Sylas Hub service."""

from __future__ import annotations

from datetime import date, datetime
from enum import Enum
from typing import Annotated, Dict, List, Literal, Optional, Union
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import (
    AwareDatetime,
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StringConstraints,
    field_validator,
    model_validator,
)


def _to_camel(value: str) -> str:
    first, *rest = value.split("_")
    return first + "".join(part.capitalize() for part in rest)


class ApiModel(BaseModel):
    """Base contract: camel-case JSON, no unknown fields, and strict values."""

    model_config = ConfigDict(
        alias_generator=_to_camel,
        extra="forbid",
        populate_by_name=True,
        str_strip_whitespace=True,
        validate_assignment=True,
    )


ShortText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
LongText = Annotated[str, StringConstraints(strip_whitespace=True, max_length=4000)]
SourceName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]


def validate_supported_datetime(value: datetime) -> datetime:
    """Keep timestamps inside a range safe for UTC and IANA-zone conversion."""

    try:
        normalized = value.astimezone(ZoneInfo("UTC"))
    except (OverflowError, OSError, ValueError) as error:
        raise ValueError("datetime is outside the supported range") from error
    if normalized.year < 1900 or normalized.year >= 3000:
        raise ValueError("datetime must be between years 1900 and 2999")
    return value


SupportedDatetime = Annotated[AwareDatetime, AfterValidator(validate_supported_datetime)]


def validate_external_url(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    if len(value) > 2048:
        raise ValueError("externalUrl must not exceed 2048 characters")
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("externalUrl must be an HTTP(S) URL without embedded credentials")
    return value


class TaskStatus(str, Enum):
    TODO = "todo"
    IN_PROGRESS = "in_progress"


class TaskPriority(str, Enum):
    LOW = "low"
    NORMAL = "normal"
    HIGH = "high"


class TaskCreate(ApiModel):
    title: ShortText
    description: LongText = ""
    source: SourceName = "local"
    completed: StrictBool = False
    status: TaskStatus = TaskStatus.TODO
    priority: TaskPriority = TaskPriority.NORMAL
    due_at: Optional[SupportedDatetime] = None


class TaskUpdate(ApiModel):
    title: Optional[ShortText] = None
    description: Optional[LongText] = None
    source: Optional[SourceName] = None
    completed: Optional[StrictBool] = None
    status: Optional[TaskStatus] = None
    priority: Optional[TaskPriority] = None
    due_at: Optional[SupportedDatetime] = None

    @model_validator(mode="after")
    def require_change(self) -> "TaskUpdate":
        if not self.model_fields_set:
            raise ValueError("at least one task field must be provided")
        for required in ("title", "description", "source", "completed", "status", "priority"):
            if required in self.model_fields_set and getattr(self, required) is None:
                raise ValueError(f"{_to_camel(required)} may not be null")
        return self


class DashboardTask(ApiModel):
    id: int = Field(gt=0)
    title: ShortText
    description: LongText
    source: SourceName
    completed: bool
    status: TaskStatus
    priority: TaskPriority
    due_at: Optional[AwareDatetime]
    created_at: AwareDatetime
    updated_at: AwareDatetime
    completed_at: Optional[AwareDatetime]


class EventCreate(ApiModel):
    title: ShortText
    detail: LongText = ""
    start_at: SupportedDatetime
    end_at: SupportedDatetime
    source: SourceName = "local"
    external_url: Optional[str] = None

    _external_url = field_validator("external_url")(validate_external_url)

    @model_validator(mode="after")
    def valid_interval(self) -> "EventCreate":
        if self.end_at <= self.start_at:
            raise ValueError("endAt must be later than startAt")
        return self


class EventUpdate(ApiModel):
    title: Optional[ShortText] = None
    detail: Optional[LongText] = None
    start_at: Optional[SupportedDatetime] = None
    end_at: Optional[SupportedDatetime] = None
    source: Optional[SourceName] = None
    external_url: Optional[str] = None

    _external_url = field_validator("external_url")(validate_external_url)

    @model_validator(mode="after")
    def require_change(self) -> "EventUpdate":
        if not self.model_fields_set:
            raise ValueError("at least one event field must be provided")
        for required in ("title", "detail", "start_at", "end_at", "source"):
            if required in self.model_fields_set and getattr(self, required) is None:
                raise ValueError(f"{_to_camel(required)} may not be null")
        return self


class ScheduleEvent(ApiModel):
    id: int = Field(gt=0)
    title: ShortText
    detail: LongText
    start_at: AwareDatetime
    end_at: AwareDatetime
    source: SourceName
    external_url: Optional[str]
    connection_id: Optional[int] = Field(default=None, gt=0)

    _external_url = field_validator("external_url")(validate_external_url)


class ScheduleEventPage(ApiModel):
    events: List[ScheduleEvent]
    offset: int = Field(ge=0)
    limit: int = Field(ge=1, le=500)
    total: int = Field(ge=0)
    has_more: bool


class ProfileUpdate(ApiModel):
    name: Optional[ShortText] = None
    workspace_name: Optional[ShortText] = None
    timezone: Optional[ShortText] = None

    @field_validator("timezone")
    @classmethod
    def known_timezone(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return value
        try:
            ZoneInfo(value)
        except ZoneInfoNotFoundError as error:
            raise ValueError("timezone must be a valid IANA timezone") from error
        return value

    @model_validator(mode="after")
    def require_change(self) -> "ProfileUpdate":
        if not self.model_fields_set:
            raise ValueError("at least one profile field must be provided")
        if any(getattr(self, name) is None for name in self.model_fields_set):
            raise ValueError("profile fields may not be null")
        return self


class Profile(ApiModel):
    name: ShortText
    workspace_name: ShortText
    timezone: ShortText
    updated_at: AwareDatetime


class DashboardUser(ApiModel):
    name: ShortText
    workspace_name: ShortText
    timezone: ShortText


class ConnectionProvider(str, Enum):
    GITHUB = "github"
    ICALENDAR = "icalendar"


class ConnectionState(str, Enum):
    NEVER_SYNCED = "never_synced"
    CONNECTED = "connected"
    ERROR = "error"


GitHubUsername = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=1,
        max_length=39,
        pattern=r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$",
    ),
]


class GitHubConnectionConfig(ApiModel):
    username: GitHubUsername


class ICalendarConnectionConfig(ApiModel):
    url: Annotated[str, StringConstraints(strip_whitespace=True, min_length=8, max_length=2048)]


ConnectionConfig = Union[GitHubConnectionConfig, ICalendarConnectionConfig]


class ConnectionCreate(ApiModel):
    provider: ConnectionProvider
    account_label: Optional[ShortText] = None
    config: ConnectionConfig

    @model_validator(mode="after")
    def matching_config(self) -> "ConnectionCreate":
        expected = {
            ConnectionProvider.GITHUB: GitHubConnectionConfig,
            ConnectionProvider.ICALENDAR: ICalendarConnectionConfig,
        }[self.provider]
        if not isinstance(self.config, expected):
            raise ValueError(f"config does not match provider {self.provider.value}")
        return self


class Connection(ApiModel):
    id: int = Field(gt=0)
    provider: ConnectionProvider
    state: ConnectionState
    can_sync: bool
    last_synced_at: Optional[AwareDatetime]
    error: Optional[str]
    account_label: ShortText
    config: Dict[str, str]


class ConnectionSyncResult(ApiModel):
    connection: Connection
    imported_activities: int = Field(ge=0)
    imported_events: int = Field(ge=0)


class AppIconName(str, Enum):
    GITHUB = "github"
    CALENDAR = "calendar"
    GMAIL = "gmail"
    GOOGLE_CALENDAR = "google_calendar"
    CANVAS = "canvas"
    SLACK = "slack"


class AppActivity(ApiModel):
    id: int = Field(gt=0)
    app: ShortText
    icon: AppIconName
    title: ShortText
    description: LongText
    occurred_at: AwareDatetime
    external_url: Optional[str]

    _external_url = field_validator("external_url")(validate_external_url)


class DailyBriefing(ApiModel):
    summary: str
    note: str


class SuggestedActionKind(str, Enum):
    OPEN_TASK = "open_task"
    OPEN_EVENT = "open_event"
    SYNC_CONNECTION = "sync_connection"


class SuggestedAction(ApiModel):
    kind: SuggestedActionKind
    label: ShortText
    target_id: Optional[int] = Field(default=None, gt=0)


class DashboardRecommendation(ApiModel):
    title: ShortText
    detail: LongText
    suggested_action: SuggestedAction


class WeeklyProgressPoint(ApiModel):
    day: Annotated[str, StringConstraints(min_length=1, max_length=3)]
    date: date
    value: int = Field(ge=0, le=100)
    count: int = Field(ge=0)


class DashboardResponse(ApiModel):
    user: DashboardUser
    date_label: str
    greeting: str
    next_event: str
    briefing: DailyBriefing
    recommendation: Optional[DashboardRecommendation]
    app_activities: List[AppActivity]
    schedule_events: List[ScheduleEvent]
    schedule_event_total: int = Field(ge=0)
    schedule_events_truncated: bool
    tasks: List[DashboardTask]
    weekly_progress: List[WeeklyProgressPoint]
    connections: List[Connection]


class AssistantQuestion(ApiModel):
    prompt: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]


class AssistantSource(ApiModel):
    kind: Literal["task", "event", "connection"]
    id: int = Field(gt=0)
    label: ShortText


class AssistantAnswer(ApiModel):
    answer: Annotated[str, StringConstraints(min_length=1, max_length=4000)]
    sources: List[AssistantSource]
    suggested_action: Optional[SuggestedAction] = None


class HealthResponse(ApiModel):
    status: Literal["ok"] = "ok"


class ReadinessResponse(ApiModel):
    status: Literal["ready", "not_ready"]
    database: Literal["ok", "error"]
