"""Public API contracts for connected applications.

Credential material is intentionally absent from every response model in this
module. Provider payloads are normalized before crossing this boundary.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Dict, List, Literal, Optional

from pydantic import AwareDatetime, Field, StringConstraints, field_validator, model_validator
from typing_extensions import Annotated

from backend.models import ApiModel, ShortText, validate_external_url


class IntegrationId(str, Enum):
    GMAIL = "gmail"
    GOOGLE_CALENDAR = "google_calendar"
    CANVAS = "canvas"
    SLACK = "slack"
    GITHUB = "github"


class IntegrationAvailability(str, Enum):
    AVAILABLE = "available"
    BETA = "beta"
    DISABLED = "disabled"
    NOT_CONFIGURED = "not_configured"


class ConnectionStatus(str, Enum):
    CONNECTED = "connected"
    SYNC_PENDING = "sync_pending"
    SYNCING = "syncing"
    ACTION_REQUIRED = "action_required"
    EXPIRED = "expired"
    ERROR = "error"
    DISCONNECTED = "disconnected"


class SyncStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


class PermissionStatus(str, Enum):
    PENDING = "pending"
    ALLOWED_ONCE = "allowed_once"
    ALWAYS_ALLOWED = "always_allowed"
    DENIED = "denied"
    EXPIRED = "expired"


class PermissionScope(str, Enum):
    THIS_ITEM = "this_item"
    THIS_THREAD = "this_thread"
    THIS_SENDER = "this_sender"
    THIS_DOMAIN = "this_domain"
    THIS_CATEGORY = "this_category"
    THIS_CONNECTED_ACCOUNT = "this_connected_account"


class GmailPrivacyMode(str, Enum):
    METADATA_ONLY = "metadata_only"
    ASK_BEFORE_READING = "ask_before_reading"
    AUTO_READ_PERMITTED = "automatically_read_permitted_categories"


class GmailPermittedCategory(str, Enum):
    """Narrow Gmail labels that a user may explicitly authorize.

    Broad mailbox labels such as ``INBOX``, ``ALL`` and ``UNREAD`` are
    deliberately absent: selecting automatic mode must never authorize the
    user's whole inbox.
    """

    PERSONAL = "CATEGORY_PERSONAL"
    UPDATES = "CATEGORY_UPDATES"
    PROMOTIONS = "CATEGORY_PROMOTIONS"
    SOCIAL = "CATEGORY_SOCIAL"
    FORUMS = "CATEGORY_FORUMS"
    IMPORTANT = "IMPORTANT"
    STARRED = "STARRED"


class GmailPrivacyAccountGrantResponse(ApiModel):
    connected_account_id: int = Field(gt=0)
    allowed_senders: List[str] = Field(max_length=500)
    allowed_categories: List[GmailPermittedCategory] = Field(max_length=7)


class GmailPrivacySettingsResponse(ApiModel):
    content_access_mode: GmailPrivacyMode
    account_grants: List[GmailPrivacyAccountGrantResponse]
    available_categories: List[GmailPermittedCategory] = Field(max_length=7)
    updated_at: Optional[AwareDatetime]


class GmailPrivacySettingsPatchRequest(ApiModel):
    content_access_mode: Optional[GmailPrivacyMode] = None
    connected_account_id: Optional[int] = Field(default=None, gt=0)
    allowed_senders: Optional[List[str]] = Field(default=None, max_length=500)
    allowed_categories: Optional[List[GmailPermittedCategory]] = Field(
        default=None,
        max_length=7,
    )

    @field_validator("allowed_senders")
    @classmethod
    def validate_allowed_senders(cls, values: Optional[List[str]]) -> Optional[List[str]]:
        if values is None:
            return None
        normalized: List[str] = []
        for raw_value in values:
            if not isinstance(raw_value, str):
                raise ValueError("allowed senders must be email addresses")
            value = raw_value.strip().casefold()
            if (
                not value
                or len(value) > 320
                or value.count("@") != 1
                or any(character.isspace() for character in value)
            ):
                raise ValueError("allowed senders must be valid email addresses")
            local_part, domain = value.split("@", 1)
            if not local_part or not domain or "." not in domain:
                raise ValueError("allowed senders must be valid email addresses")
            if value not in normalized:
                normalized.append(value)
        return normalized

    @field_validator("allowed_categories")
    @classmethod
    def deduplicate_categories(
        cls,
        values: Optional[List[GmailPermittedCategory]],
    ) -> Optional[List[GmailPermittedCategory]]:
        if values is None:
            return None
        return list(dict.fromkeys(values))

    @model_validator(mode="after")
    def require_change(self) -> "GmailPrivacySettingsPatchRequest":
        if (
            self.content_access_mode is None
            and self.allowed_senders is None
            and self.allowed_categories is None
        ):
            raise ValueError("at least one Gmail privacy setting is required")
        if (
            (self.allowed_senders is not None or self.allowed_categories is not None)
            and self.connected_account_id is None
        ):
            raise ValueError("connectedAccountId is required when changing account grants")
        return self


class IntegrationDefinitionResponse(ApiModel):
    id: IntegrationId
    display_name: ShortText
    description: str = Field(max_length=500)
    icon: ShortText
    provider: ShortText
    availability: IntegrationAvailability
    configured: bool
    configuration_message: Optional[str] = Field(default=None, max_length=500)
    required_environment_variables: List[str]
    requested_scopes: List[str]
    capabilities: List[str]
    can_read_content: bool
    can_modify_content: bool
    supports_background_sync: bool
    requires_instance_origin: bool = False
    beta: bool = False


class IntegrationRegistryResponse(ApiModel):
    integrations: List[IntegrationDefinitionResponse]
    mock_mode: bool


class ConnectedAccountResponse(ApiModel):
    id: int = Field(gt=0)
    integration_type: IntegrationId
    external_account_id: Optional[str] = Field(default=None, max_length=500)
    external_account_email: Optional[str] = Field(default=None, max_length=320)
    external_account_name: Optional[str] = Field(default=None, max_length=300)
    workspace_or_instance_name: Optional[str] = Field(default=None, max_length=300)
    workspace_or_instance_url: Optional[str] = Field(default=None, max_length=2048)
    granted_scopes: List[str]
    connection_status: ConnectionStatus
    last_successful_sync_at: Optional[AwareDatetime]
    last_attempted_sync_at: Optional[AwareDatetime]
    last_error_code: Optional[str] = Field(default=None, max_length=100)
    last_error_message_safe: Optional[str] = Field(default=None, max_length=500)
    connected_at: AwareDatetime
    disconnected_at: Optional[AwareDatetime]
    is_mock: bool = False

    _workspace_url = field_validator("workspace_or_instance_url")(validate_external_url)


class ConnectedAccountListResponse(ApiModel):
    connections: List[ConnectedAccountResponse]


CanvasOrigin = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=8, max_length=2048),
]


class IntegrationConnectRequest(ApiModel):
    instance_url: Optional[CanvasOrigin] = None


class AuthorizationStartResponse(ApiModel):
    authorization_url: str = Field(min_length=1, max_length=4096)
    expires_at: AwareDatetime


class IntegrationActivityResponse(ApiModel):
    id: int = Field(gt=0)
    connected_account_id: int = Field(gt=0)
    provider: str = Field(min_length=1, max_length=100)
    external_activity_id: str = Field(min_length=1, max_length=500)
    activity_type: str = Field(min_length=1, max_length=100)
    title: str = Field(min_length=1, max_length=300)
    summary: str = Field(max_length=2000)
    source_name: str = Field(min_length=1, max_length=300)
    source_url: Optional[str] = Field(default=None, max_length=2048)
    occurred_at: AwareDatetime
    importance: str = Field(max_length=40)
    status: Optional[str] = Field(default=None, max_length=100)
    requires_attention: bool
    contains_sensitive_content: bool
    content_access_state: str = Field(max_length=100)
    metadata: Dict[str, object]

    _source_url = field_validator("source_url")(validate_external_url)


class ActivityPageResponse(ApiModel):
    activities: List[IntegrationActivityResponse]
    offset: int = Field(ge=0)
    limit: int = Field(ge=1, le=100)
    total: int = Field(ge=0)
    has_more: bool


class ContentPermissionResponse(ApiModel):
    id: int = Field(gt=0)
    connected_account_id: int = Field(gt=0)
    provider: str = Field(min_length=1, max_length=100)
    external_content_id: str = Field(min_length=1, max_length=500)
    content_type: str = Field(min_length=1, max_length=100)
    sender_name: Optional[str] = Field(default=None, max_length=300)
    sender_address: Optional[str] = Field(default=None, max_length=320)
    subject_or_title: str = Field(min_length=1, max_length=500)
    received_at: AwareDatetime
    sensitivity_reason: str = Field(min_length=1, max_length=500)
    permission_status: PermissionStatus
    permission_scope: PermissionScope
    expires_at: Optional[AwareDatetime]
    decided_at: Optional[AwareDatetime]
    open_url: Optional[str] = Field(default=None, max_length=2048)

    _open_url = field_validator("open_url")(validate_external_url)


class ContentPermissionListResponse(ApiModel):
    permissions: List[ContentPermissionResponse]
    offset: int = Field(ge=0)
    limit: int = Field(ge=1, le=100)
    total: int = Field(ge=0)
    has_more: bool


class IntegrationSyncResponse(ApiModel):
    id: int = Field(gt=0)
    connected_account_id: int = Field(gt=0)
    provider: str = Field(min_length=1, max_length=100)
    sync_type: str = Field(min_length=1, max_length=100)
    status: SyncStatus
    started_at: Optional[AwareDatetime]
    completed_at: Optional[AwareDatetime]
    items_examined: int = Field(ge=0)
    items_created: int = Field(ge=0)
    items_updated: int = Field(ge=0)
    safe_error_code: Optional[str] = Field(default=None, max_length=100)
    safe_error_message: Optional[str] = Field(default=None, max_length=500)
    retry_count: int = Field(ge=0)


class IntegrationSyncEnqueuedResponse(ApiModel):
    sync: IntegrationSyncResponse


class ActivitySummaryResponse(ApiModel):
    unread: int = Field(ge=0)
    requires_attention: int = Field(ge=0)
    pending_permissions: int = Field(ge=0)
    by_provider: Dict[str, int]


class TodayIntegrationData(ApiModel):
    events: List[IntegrationActivityResponse]
    tasks: List[IntegrationActivityResponse]
    deadlines: List[IntegrationActivityResponse]


class IntegrationDashboardResponse(ApiModel):
    connected_apps: List[ConnectedAccountResponse]
    activity: List[IntegrationActivityResponse]
    pending_permissions: List[ContentPermissionResponse]
    today: TodayIntegrationData
    sync_status: Dict[str, IntegrationSyncResponse]
    attention_required: List[ConnectedAccountResponse]
    mock_mode: bool


class AuthLoginRequest(ApiModel):
    email: Optional[
        Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=254)]
    ] = None
    password: Annotated[
        str,
        StringConstraints(strip_whitespace=False, min_length=1, max_length=1024),
    ]


class AuthSignupRequest(ApiModel):
    email: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=3, max_length=254),
    ]
    username: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=5, max_length=15),
    ]
    password: Annotated[
        str,
        StringConstraints(strip_whitespace=False, min_length=12, max_length=1024),
    ]


class AuthSessionResponse(ApiModel):
    authenticated: Literal[True] = True
    user_id: int = Field(gt=0)
    csrf_token: str = Field(min_length=32, max_length=200)


class ErrorDetail(ApiModel):
    code: str = Field(min_length=1, max_length=100)
    message: str = Field(min_length=1, max_length=500)


class ErrorResponse(ApiModel):
    error: ErrorDetail
