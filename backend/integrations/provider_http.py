"""Bounded HTTP helpers that expose only sanitized provider failures."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Dict, Iterable, Mapping, Optional, Set

import httpx


MAX_PROVIDER_RESPONSE_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class ProviderRequestError(RuntimeError):
    code: str
    safe_message: str
    action_required: bool = False
    retry_after_seconds: Optional[int] = None

    def __str__(self) -> str:
        return self.safe_message


@dataclass(frozen=True)
class JsonResponse:
    data: Any
    status_code: int
    headers: Mapping[str, str]


def create_http_client(timeout_seconds: float) -> httpx.Client:
    return httpx.Client(
        timeout=httpx.Timeout(timeout_seconds),
        follow_redirects=False,
        trust_env=False,
        headers={"User-Agent": "Sylas-Hub/0.3"},
    )


def _read_limited(response: httpx.Response, maximum_bytes: int) -> bytes:
    content = bytearray()
    for chunk in response.iter_bytes():
        if len(content) + len(chunk) > maximum_bytes:
            raise ProviderRequestError(
                "provider_response_too_large",
                "The provider returned more data than Sylas can safely process.",
            )
        content.extend(chunk)
    return bytes(content)


def _retry_after(headers: Mapping[str, str]) -> Optional[int]:
    value = headers.get("retry-after")
    if value is None:
        return None
    try:
        parsed = int(value)
    except ValueError:
        return None
    return min(max(parsed, 1), 3600)


def _is_rate_limited(status_code: int, headers: Mapping[str, str]) -> bool:
    if status_code == 429:
        return True
    if status_code != 403:
        return False
    # GitHub reports exhausted primary limits as HTTP 403 with these headers,
    # while secondary limits commonly use Retry-After with the same status.
    remaining = headers.get("x-ratelimit-remaining")
    return "retry-after" in headers or (
        remaining is not None and remaining.strip() == "0"
    )


def request_json(
    client: httpx.Client,
    method: str,
    url: str,
    *,
    expected_statuses: Iterable[int] = (200,),
    headers: Optional[Mapping[str, str]] = None,
    params: Optional[Mapping[str, object]] = None,
    data: Optional[Mapping[str, object]] = None,
    json_body: Optional[object] = None,
    extensions: Optional[Mapping[str, object]] = None,
    timeout_seconds: float = 15.0,
    maximum_bytes: int = MAX_PROVIDER_RESPONSE_BYTES,
    provider_name: str = "The provider",
) -> JsonResponse:
    """Issue one no-redirect request and parse a bounded JSON body.

    Raw bodies, request headers, tokens, and provider error descriptions are
    deliberately never copied into exceptions.
    """

    accepted: Set[int] = set(expected_statuses)
    merged_headers: Dict[str, str] = {"Accept": "application/json"}
    if headers:
        merged_headers.update(headers)
    try:
        with client.stream(
            method,
            url,
            headers=merged_headers,
            params=params,
            data=data,
            json=json_body,
            extensions=extensions,
            timeout=httpx.Timeout(timeout_seconds),
            follow_redirects=False,
        ) as response:
            if response.is_redirect:
                raise ProviderRequestError(
                    "unexpected_redirect",
                    f"{provider_name} returned an unexpected redirect.",
                    action_required=True,
                )
            if response.status_code not in accepted:
                if response.status_code == 401:
                    raise ProviderRequestError(
                        "authorization_revoked",
                        f"{provider_name} authorization has expired or was revoked.",
                        action_required=True,
                    )
                if _is_rate_limited(response.status_code, response.headers):
                    raise ProviderRequestError(
                        "provider_rate_limited",
                        f"{provider_name} temporarily rate-limited this request.",
                        retry_after_seconds=_retry_after(response.headers),
                    )
                if response.status_code == 403:
                    raise ProviderRequestError(
                        "provider_forbidden",
                        f"{provider_name} denied access to the requested resource.",
                        action_required=True,
                    )
                if response.status_code == 410:
                    raise ProviderRequestError(
                        "provider_state_expired",
                        f"{provider_name} synchronization state expired and must be rebuilt.",
                    )
                if response.status_code >= 500:
                    raise ProviderRequestError(
                        "provider_unavailable",
                        f"{provider_name} is temporarily unavailable.",
                    )
                raise ProviderRequestError(
                    "provider_request_failed",
                    f"{provider_name} could not complete the request.",
                    action_required=response.status_code in {400, 404, 409, 410, 422},
                )
            raw = _read_limited(response, maximum_bytes)
            response_headers = dict(response.headers)
            status_code = response.status_code
    except ProviderRequestError:
        raise
    except httpx.TimeoutException:
        raise ProviderRequestError(
            "provider_timeout",
            f"{provider_name} did not respond before the request deadline.",
        ) from None
    except httpx.RequestError:
        raise ProviderRequestError(
            "provider_unreachable",
            f"{provider_name} could not be reached.",
        ) from None

    if not raw:
        parsed: Any = None
    else:
        try:
            parsed = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ProviderRequestError(
                "malformed_provider_response",
                f"{provider_name} returned an invalid response.",
            ) from None
    return JsonResponse(parsed, status_code, response_headers)


def require_object(value: object, provider_name: str) -> Mapping[str, object]:
    if not isinstance(value, dict):
        raise ProviderRequestError(
            "malformed_provider_response",
            f"{provider_name} returned an unexpected response shape.",
        )
    return value


def require_list(value: object, provider_name: str) -> list:
    if not isinstance(value, list):
        raise ProviderRequestError(
            "malformed_provider_response",
            f"{provider_name} returned an unexpected response shape.",
        )
    return value
