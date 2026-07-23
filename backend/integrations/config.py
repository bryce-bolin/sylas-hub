"""Environment parsing and provider OAuth configuration validation."""

from __future__ import annotations

import hmac
import os
from dataclasses import dataclass, field
from enum import Enum
from typing import Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from .encryption import APP_ENCRYPTION_KEY, EncryptionConfigurationError, parse_encryption_key
from .security import CanvasOriginError, canonical_hostname


SYLAS_ENVIRONMENT = "SYLAS_ENVIRONMENT"
SYLAS_INTEGRATION_MOCK_MODE = "SYLAS_INTEGRATION_MOCK_MODE"


class IntegrationConfigurationError(RuntimeError):
    """Connected-app configuration is absent, malformed, or unsafe."""


class MissingIntegrationConfiguration(IntegrationConfigurationError):
    def __init__(self, integration_id: str, variable_names: Sequence[str]) -> None:
        self.integration_id = integration_id
        self.variable_names = tuple(variable_names)
        joined = ", ".join(self.variable_names)
        super().__init__(f"{integration_id} is missing required environment variables: {joined}.")


class RuntimeEnvironment(str, Enum):
    DEVELOPMENT = "development"
    TEST = "test"
    PRODUCTION = "production"


@dataclass(frozen=True)
class IntegrationSettings:
    environment: RuntimeEnvironment = RuntimeEnvironment.DEVELOPMENT
    mock_mode: bool = False

    @classmethod
    def from_environment(
        cls,
        environ: Optional[Mapping[str, str]] = None,
    ) -> "IntegrationSettings":
        source = os.environ if environ is None else environ
        raw_environment = source.get(SYLAS_ENVIRONMENT, RuntimeEnvironment.DEVELOPMENT.value)
        if raw_environment != raw_environment.strip():
            raise IntegrationConfigurationError(
                f"{SYLAS_ENVIRONMENT} must be development, test, or production."
            )
        try:
            environment = RuntimeEnvironment(raw_environment.lower())
        except ValueError as error:
            raise IntegrationConfigurationError(
                f"{SYLAS_ENVIRONMENT} must be development, test, or production."
            ) from error
        mock_mode = _environment_boolean(
            source.get(SYLAS_INTEGRATION_MOCK_MODE),
            variable_name=SYLAS_INTEGRATION_MOCK_MODE,
            default=False,
        )
        if environment == RuntimeEnvironment.PRODUCTION and mock_mode:
            raise IntegrationConfigurationError(
                "Integration mock mode is forbidden when SYLAS_ENVIRONMENT=production."
            )
        return cls(environment=environment, mock_mode=mock_mode)


# More explicit alias for callers that distinguish these from general app settings.
IntegrationRuntimeSettings = IntegrationSettings


def _environment_boolean(
    value: Optional[str],
    *,
    variable_name: str,
    default: bool,
) -> bool:
    if value is None:
        return default
    if value != value.strip():
        raise IntegrationConfigurationError(
            f"{variable_name} must be a boolean (true or false)."
        )
    normalized = value.casefold()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise IntegrationConfigurationError(f"{variable_name} must be a boolean (true or false).")


@dataclass(frozen=True)
class OAuthEnvironmentVariables:
    client_id: str
    client_secret: str
    redirect_uri: str

    @property
    def names(self) -> Tuple[str, str, str]:
        return self.client_id, self.client_secret, self.redirect_uri


@dataclass(frozen=True)
class OAuthClientConfiguration:
    integration_id: str
    client_id: str
    client_secret: str = field(repr=False)
    redirect_uri: str

    def __repr__(self) -> str:
        return (
            f"OAuthClientConfiguration(integration_id={self.integration_id!r}, "
            f"client_id={self.client_id!r}, client_secret=<redacted>, "
            f"redirect_uri={self.redirect_uri!r})"
        )


@dataclass(frozen=True)
class IntegrationConfigurationStatus:
    integration_id: str
    configured: bool
    mock_mode: bool = False
    missing_environment_variables: Tuple[str, ...] = ()
    configuration_error: Optional[str] = None


def validate_redirect_uri(value: str) -> str:
    """Validate an exact, absolute HTTPS OAuth redirect URI.

    The original string is returned rather than normalized.  Provider
    authorization and token exchange must use this exact configured value.
    """

    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or len(value) > 2048
        or "\\" in value
        or any(character.isspace() or ord(character) < 0x20 for character in value)
    ):
        raise IntegrationConfigurationError("OAuth redirect URI must be an exact HTTPS URL.")
    try:
        parsed = urlsplit(value)
    except ValueError as error:
        raise IntegrationConfigurationError("OAuth redirect URI is malformed.") from error
    if parsed.scheme.lower() != "https" or not parsed.netloc or parsed.hostname is None:
        raise IntegrationConfigurationError("OAuth redirect URI must be an exact HTTPS URL.")
    if parsed.username is not None or parsed.password is not None:
        raise IntegrationConfigurationError("OAuth redirect URI must not contain credentials.")
    if parsed.fragment:
        raise IntegrationConfigurationError("OAuth redirect URI must not contain a fragment.")
    try:
        canonical_hostname(parsed.hostname)
        port = parsed.port
    except (CanvasOriginError, ValueError) as error:
        raise IntegrationConfigurationError("OAuth redirect URI has an invalid host or port.") from error
    if parsed.netloc.endswith(":") or (port is not None and not 1 <= port <= 65_535):
        raise IntegrationConfigurationError("OAuth redirect URI has an invalid host or port.")
    return value


def redirect_uri_matches(configured: str, candidate: str) -> bool:
    """Compare two already-safe redirect URIs without URL normalization."""

    try:
        expected = validate_redirect_uri(configured)
        received = validate_redirect_uri(candidate)
    except IntegrationConfigurationError:
        return False
    return hmac.compare_digest(expected.encode("utf-8"), received.encode("utf-8"))


exact_redirect_uri_matches = redirect_uri_matches


def _required_value(
    source: Mapping[str, str],
    variable_name: str,
    integration_id: str,
) -> str:
    value = source.get(variable_name)
    if value is None or not value.strip():
        raise MissingIntegrationConfiguration(integration_id, (variable_name,))
    if (
        value != value.strip()
        or len(value) > 4096
        or any(ord(character) < 0x20 for character in value)
    ):
        # Never include the value: this function validates client secrets too.
        raise IntegrationConfigurationError(
            f"{integration_id} has an invalid value for {variable_name}."
        )
    return value


def missing_environment_variables(
    variable_names: Sequence[str],
    environ: Optional[Mapping[str, str]] = None,
) -> Tuple[str, ...]:
    source = os.environ if environ is None else environ
    return tuple(
        name
        for name in variable_names
        if source.get(name) is None or not str(source.get(name, "")).strip()
    )


def validate_provider_environment(
    integration_id: str,
    oauth_environment: OAuthEnvironmentVariables,
    *,
    required_environment_variables: Sequence[str] = (),
    environ: Optional[Mapping[str, str]] = None,
) -> OAuthClientConfiguration:
    """Load one provider config after validating every secret-bearing input."""

    source = os.environ if environ is None else environ
    required = tuple(dict.fromkeys((*required_environment_variables, *oauth_environment.names)))
    missing = missing_environment_variables(required, source)
    if missing:
        raise MissingIntegrationConfiguration(integration_id, missing)

    client_id = _required_value(source, oauth_environment.client_id, integration_id)
    client_secret = _required_value(source, oauth_environment.client_secret, integration_id)
    redirect_uri = validate_redirect_uri(
        _required_value(source, oauth_environment.redirect_uri, integration_id)
    )
    if APP_ENCRYPTION_KEY in required:
        try:
            parse_encryption_key(_required_value(source, APP_ENCRYPTION_KEY, integration_id))
        except EncryptionConfigurationError as error:
            raise IntegrationConfigurationError(str(error)) from error
    return OAuthClientConfiguration(
        integration_id=integration_id,
        client_id=client_id,
        client_secret=client_secret,
        redirect_uri=redirect_uri,
    )


def provider_configuration_status(
    integration_id: str,
    oauth_environment: OAuthEnvironmentVariables,
    *,
    required_environment_variables: Sequence[str],
    environ: Optional[Mapping[str, str]] = None,
    settings: Optional[IntegrationSettings] = None,
) -> IntegrationConfigurationStatus:
    source = os.environ if environ is None else environ
    active_settings = settings or IntegrationSettings.from_environment(source)
    if active_settings.mock_mode:
        return IntegrationConfigurationStatus(
            integration_id=integration_id,
            configured=True,
            mock_mode=True,
        )
    missing = missing_environment_variables(required_environment_variables, source)
    if missing:
        return IntegrationConfigurationStatus(
            integration_id=integration_id,
            configured=False,
            missing_environment_variables=missing,
        )
    try:
        validate_provider_environment(
            integration_id,
            oauth_environment,
            required_environment_variables=required_environment_variables,
            environ=source,
        )
    except IntegrationConfigurationError as error:
        return IntegrationConfigurationStatus(
            integration_id=integration_id,
            configured=False,
            configuration_error=str(error),
        )
    return IntegrationConfigurationStatus(integration_id=integration_id, configured=True)


def get_provider_configuration(
    integration_id: str,
    environ: Optional[Mapping[str, str]] = None,
) -> OAuthClientConfiguration:
    """Convenience loader backed by the central registry."""

    from .registry import get_integration

    definition = get_integration(integration_id)
    return validate_provider_environment(
        definition.integration_id,
        definition.oauth_environment,
        required_environment_variables=definition.required_environment_variables,
        environ=environ,
    )
