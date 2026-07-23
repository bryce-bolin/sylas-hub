"""Central declarations for every connected app exposed by Sylas Hub."""

from __future__ import annotations

import os
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Dict, Iterator, Mapping, Optional, Sequence, Tuple

from .base import scopes_tuple
from .config import (
    IntegrationConfigurationStatus,
    IntegrationSettings,
    OAuthEnvironmentVariables,
    provider_configuration_status,
)
from .encryption import APP_ENCRYPTION_KEY


class IntegrationAvailability(str, Enum):
    AVAILABLE = "available"
    BETA = "beta"
    DISABLED = "disabled"


@dataclass(frozen=True)
class IntegrationDefinition:
    integration_id: str
    display_name: str
    description: str
    icon_identifier: str
    provider: str
    availability: IntegrationAvailability
    oauth_environment: OAuthEnvironmentVariables
    required_environment_variables: Tuple[str, ...]
    requested_oauth_permissions: Tuple[str, ...]
    supported_capabilities: Tuple[str, ...]
    can_read_content: bool
    can_modify_content: bool
    supports_background_sync: bool
    requires_instance_origin: bool = False

    def configuration_status(
        self,
        environ: Optional[Mapping[str, str]] = None,
        *,
        settings: Optional[IntegrationSettings] = None,
    ) -> IntegrationConfigurationStatus:
        return provider_configuration_status(
            self.integration_id,
            self.oauth_environment,
            required_environment_variables=self.required_environment_variables,
            environ=environ,
            settings=settings,
        )

    def is_configured(
        self,
        environ: Optional[Mapping[str, str]] = None,
        *,
        settings: Optional[IntegrationSettings] = None,
    ) -> bool:
        return self.configuration_status(environ, settings=settings).configured

    @property
    def current_availability(self) -> IntegrationAvailability:
        return self.availability

    @property
    def requested_scopes(self) -> Tuple[str, ...]:
        return self.requested_oauth_permissions

    @property
    def capabilities(self) -> Tuple[str, ...]:
        return self.supported_capabilities

    def as_public_dict(
        self,
        environ: Optional[Mapping[str, str]] = None,
        *,
        settings: Optional[IntegrationSettings] = None,
    ) -> Dict[str, object]:
        """Return registry metadata and safe configuration state, never values."""

        status = self.configuration_status(environ, settings=settings)
        return {
            "integrationId": self.integration_id,
            "displayName": self.display_name,
            "description": self.description,
            "iconIdentifier": self.icon_identifier,
            "provider": self.provider,
            "availability": self.availability.value,
            "requiredEnvironmentVariables": list(self.required_environment_variables),
            "requestedOAuthPermissions": list(self.requested_oauth_permissions),
            "supportedCapabilities": list(self.supported_capabilities),
            "canReadContent": self.can_read_content,
            "canModifyContent": self.can_modify_content,
            "supportsBackgroundSync": self.supports_background_sync,
            "requiresInstanceOrigin": self.requires_instance_origin,
            "configured": status.configured,
            "mockMode": status.mock_mode,
            "missingEnvironmentVariables": list(status.missing_environment_variables),
            "configurationError": status.configuration_error,
        }


def _required(oauth: OAuthEnvironmentVariables) -> Tuple[str, ...]:
    return (*oauth.names, APP_ENCRYPTION_KEY)


GOOGLE_OAUTH_ENVIRONMENT = OAuthEnvironmentVariables(
    client_id="GOOGLE_OAUTH_CLIENT_ID",
    client_secret="GOOGLE_OAUTH_CLIENT_SECRET",
    redirect_uri="GOOGLE_OAUTH_REDIRECT_URI",
)
CANVAS_OAUTH_ENVIRONMENT = OAuthEnvironmentVariables(
    client_id="CANVAS_OAUTH_CLIENT_ID",
    client_secret="CANVAS_OAUTH_CLIENT_SECRET",
    redirect_uri="CANVAS_OAUTH_REDIRECT_URI",
)
SLACK_OAUTH_ENVIRONMENT = OAuthEnvironmentVariables(
    client_id="SLACK_CLIENT_ID",
    client_secret="SLACK_CLIENT_SECRET",
    redirect_uri="SLACK_REDIRECT_URI",
)
GITHUB_OAUTH_ENVIRONMENT = OAuthEnvironmentVariables(
    client_id="GITHUB_CLIENT_ID",
    client_secret="GITHUB_CLIENT_SECRET",
    redirect_uri="GITHUB_REDIRECT_URI",
)
CANVAS_ALLOWED_ORIGINS = "CANVAS_ALLOWED_ORIGINS"


INTEGRATION_DEFINITIONS: Tuple[IntegrationDefinition, ...] = (
    IntegrationDefinition(
        integration_id="gmail",
        display_name="Gmail",
        description="Review email metadata and explicitly permitted message content.",
        icon_identifier="gmail",
        provider="google",
        availability=IntegrationAvailability.AVAILABLE,
        oauth_environment=GOOGLE_OAUTH_ENVIRONMENT,
        required_environment_variables=_required(GOOGLE_OAUTH_ENVIRONMENT),
        requested_oauth_permissions=scopes_tuple(
            (
                "openid",
                "email",
                "https://www.googleapis.com/auth/gmail.readonly",
            )
        ),
        supported_capabilities=("read_email_metadata", "read_email_content"),
        can_read_content=True,
        can_modify_content=False,
        supports_background_sync=True,
    ),
    IntegrationDefinition(
        integration_id="google_calendar",
        display_name="Google Calendar",
        description="Import read-only calendars and upcoming event details.",
        icon_identifier="google-calendar",
        provider="google",
        availability=IntegrationAvailability.AVAILABLE,
        oauth_environment=GOOGLE_OAUTH_ENVIRONMENT,
        required_environment_variables=_required(GOOGLE_OAUTH_ENVIRONMENT),
        requested_oauth_permissions=scopes_tuple(
            (
                "openid",
                "email",
                "https://www.googleapis.com/auth/calendar.readonly",
            )
        ),
        supported_capabilities=("read_calendar_events",),
        can_read_content=True,
        can_modify_content=False,
        supports_background_sync=True,
    ),
    IntegrationDefinition(
        integration_id="canvas",
        display_name="Canvas",
        description="Import a student's courses, assignments, and announcements.",
        icon_identifier="canvas",
        provider="canvas",
        availability=IntegrationAvailability.AVAILABLE,
        oauth_environment=CANVAS_OAUTH_ENVIRONMENT,
        required_environment_variables=(
            *_required(CANVAS_OAUTH_ENVIRONMENT),
            CANVAS_ALLOWED_ORIGINS,
        ),
        requested_oauth_permissions=scopes_tuple(
            (
                "url:GET|/api/v1/users/self/profile",
                "url:GET|/api/v1/courses",
                "url:GET|/api/v1/courses/:course_id/assignments",
                "url:GET|/api/v1/announcements",
                "url:GET|/api/v1/users/self/upcoming_events",
            )
        ),
        supported_capabilities=(
            "read_courses",
            "read_assignments",
            "read_announcements",
            "read_calendar_events",
        ),
        can_read_content=True,
        can_modify_content=False,
        supports_background_sync=True,
        requires_instance_origin=True,
    ),
    IntegrationDefinition(
        integration_id="slack",
        display_name="Slack",
        description="Connect and validate an authorized Slack workspace identity.",
        icon_identifier="slack",
        provider="slack",
        availability=IntegrationAvailability.BETA,
        oauth_environment=SLACK_OAUTH_ENVIRONMENT,
        required_environment_variables=_required(SLACK_OAUTH_ENVIRONMENT),
        requested_oauth_permissions=scopes_tuple(("users:read",)),
        supported_capabilities=("read_workspace_identity",),
        can_read_content=False,
        can_modify_content=False,
        supports_background_sync=False,
    ),
    IntegrationDefinition(
        integration_id="github",
        display_name="GitHub",
        description="Import notifications, review requests, and repository activity.",
        icon_identifier="github",
        provider="github",
        availability=IntegrationAvailability.BETA,
        oauth_environment=GITHUB_OAUTH_ENVIRONMENT,
        required_environment_variables=_required(GITHUB_OAUTH_ENVIRONMENT),
        requested_oauth_permissions=scopes_tuple(("notifications", "read:user")),
        supported_capabilities=("read_notifications", "read_repository_activity"),
        can_read_content=False,
        can_modify_content=False,
        supports_background_sync=True,
    ),
)


class IntegrationRegistry:
    def __init__(self, definitions: Sequence[IntegrationDefinition]) -> None:
        values = tuple(definitions)
        by_id = {definition.integration_id: definition for definition in values}
        if len(by_id) != len(values):
            raise ValueError("Integration IDs must be unique")
        self._definitions = values
        self._by_id: Mapping[str, IntegrationDefinition] = MappingProxyType(by_id)

    def __iter__(self) -> Iterator[IntegrationDefinition]:
        return iter(self._definitions)

    def __len__(self) -> int:
        return len(self._definitions)

    def get(self, integration_id: str) -> IntegrationDefinition:
        try:
            return self._by_id[integration_id]
        except KeyError as error:
            raise KeyError(f"Unknown integration: {integration_id}") from error

    def list(self) -> Tuple[IntegrationDefinition, ...]:
        return self._definitions

    def public_catalog(
        self,
        environ: Optional[Mapping[str, str]] = None,
    ) -> Tuple[Dict[str, object], ...]:
        source = os.environ if environ is None else environ
        settings = IntegrationSettings.from_environment(source)
        return tuple(
            definition.as_public_dict(source, settings=settings)
            for definition in self._definitions
        )


DEFAULT_INTEGRATION_REGISTRY = IntegrationRegistry(INTEGRATION_DEFINITIONS)
INTEGRATIONS: Mapping[str, IntegrationDefinition] = MappingProxyType(
    {definition.integration_id: definition for definition in INTEGRATION_DEFINITIONS}
)


def get_integration(integration_id: str) -> IntegrationDefinition:
    return DEFAULT_INTEGRATION_REGISTRY.get(integration_id)


def list_integrations() -> Tuple[IntegrationDefinition, ...]:
    return DEFAULT_INTEGRATION_REGISTRY.list()
