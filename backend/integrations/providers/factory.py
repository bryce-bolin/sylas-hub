"""Construct configured provider adapters without leaking secrets to callers."""

from __future__ import annotations

import os
from datetime import datetime
from typing import Callable, Mapping, Optional

import httpx

from ..base import IntegrationProvider
from ..config import OAuthClientConfiguration, validate_provider_environment
from ..registry import IntegrationDefinition, IntegrationRegistry
from ..security import Resolver
from .canvas import CanvasProvider
from .github import GitHubProvider
from .gmail import GmailProvider
from .google_calendar import GoogleCalendarProvider
from .slack import SlackProvider


class ProviderFactory:
    def __init__(
        self,
        *,
        registry: IntegrationRegistry,
        http_client: httpx.Client,
        clock: Callable[[], datetime],
        timeout_seconds: float = 15.0,
        environ: Optional[Mapping[str, str]] = None,
        canvas_resolver: Optional[Resolver] = None,
        resolve_canvas_origins: bool = True,
    ) -> None:
        self.registry = registry
        self.http_client = http_client
        self.clock = clock
        self.timeout_seconds = timeout_seconds
        self.environ = os.environ if environ is None else environ
        self.canvas_resolver = canvas_resolver
        self.resolve_canvas_origins = resolve_canvas_origins

    def configuration(self, definition: IntegrationDefinition) -> OAuthClientConfiguration:
        return validate_provider_environment(
            definition.integration_id,
            definition.oauth_environment,
            required_environment_variables=definition.required_environment_variables,
            environ=self.environ,
        )

    def create(self, integration_id: str) -> IntegrationProvider:
        definition = self.registry.get(integration_id)
        configuration = self.configuration(definition)
        common = {
            "client_id": configuration.client_id,
            "client_secret": configuration.client_secret,
            "redirect_uri": configuration.redirect_uri,
            "scopes": definition.requested_oauth_permissions,
            "http_client": self.http_client,
            "timeout_seconds": self.timeout_seconds,
            "clock": self.clock,
        }
        if integration_id == "gmail":
            return GmailProvider(integration_id=integration_id, **common)
        if integration_id == "google_calendar":
            return GoogleCalendarProvider(integration_id=integration_id, **common)
        if integration_id == "canvas":
            return CanvasProvider(
                **common,
                resolver=self.canvas_resolver,
                resolve_origins=self.resolve_canvas_origins,
            )
        if integration_id == "slack":
            return SlackProvider(**common)
        if integration_id == "github":
            return GitHubProvider(**common)
        raise KeyError(f"Unknown integration: {integration_id}")

