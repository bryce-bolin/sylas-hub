"""URL and SSRF defenses for institution-hosted Canvas integrations.

Canvas is unusual among the initial providers because each account chooses its
own API origin.  Callers must validate with ``resolve=True`` before sending
credentials, disable automatic redirects, and pass each redirect location
through :func:`validate_canvas_redirect`.  An HTTP client should additionally
pin a validated address (while preserving the TLS SNI/Host name) to close the
gap between DNS validation and connection establishment.
"""

from __future__ import annotations

import ipaddress
import queue
import re
import socket
import threading
from typing import Callable, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import SplitResult, urljoin, urlsplit, urlunsplit


Resolver = Callable[[str, int], Iterable[object]]
_HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class CanvasOriginError(ValueError):
    """A Canvas origin or derived URL is not safe to use."""


class CanvasResolutionError(CanvasOriginError):
    """A Canvas host could not be resolved entirely to public addresses."""


def _unsafe_characters(value: str) -> bool:
    return any(character.isspace() or ord(character) < 0x20 for character in value) or "\\" in value


def canonical_hostname(value: str) -> str:
    """Return a lower-case ASCII host, rejecting ambiguous host syntax."""

    if not isinstance(value, str) or not value or _unsafe_characters(value):
        raise CanvasOriginError("Canvas URL has an invalid host name.")
    hostname = value.rstrip(".").lower()
    if not hostname or "%" in hostname:
        raise CanvasOriginError("Canvas URL has an invalid host name.")
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        address = None
    if address is not None:
        return address.compressed
    try:
        ascii_hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError as error:
        raise CanvasOriginError("Canvas URL has an invalid host name.") from error
    if len(ascii_hostname) > 253:
        raise CanvasOriginError("Canvas URL has an invalid host name.")
    labels = ascii_hostname.split(".")
    if any(not _HOST_LABEL.fullmatch(label) for label in labels):
        raise CanvasOriginError("Canvas URL has an invalid host name.")
    return ascii_hostname


def _default_resolver(hostname: str, port: int) -> Sequence[object]:
    return socket.getaddrinfo(
        hostname,
        port,
        family=socket.AF_UNSPEC,
        type=socket.SOCK_STREAM,
    )


def _resolved_address(value: object) -> str:
    if isinstance(value, str):
        return value.split("%", 1)[0]
    if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return str(value)
    if isinstance(value, tuple):
        # socket.getaddrinfo returns (..., sockaddr), while a test/custom
        # resolver may return a sockaddr directly.
        candidate: object = value[4] if len(value) >= 5 else value
        if isinstance(candidate, tuple) and candidate:
            return str(candidate[0]).split("%", 1)[0]
    raise CanvasResolutionError("Canvas host resolution returned an invalid address.")


def resolve_public_addresses(
    hostname: str,
    port: int = 443,
    *,
    timeout_seconds: float = 5.0,
    resolver: Optional[Resolver] = None,
) -> Tuple[str, ...]:
    """Resolve a host under a deadline and require every result to be global."""

    if not 0 < timeout_seconds <= 60:
        raise ValueError("Canvas DNS timeout must be greater than 0 and at most 60 seconds.")
    active_resolver = resolver or _default_resolver
    outcome: "queue.Queue[Tuple[bool, object]]" = queue.Queue(maxsize=1)

    def resolve() -> None:
        try:
            outcome.put((True, list(active_resolver(hostname, port))))
        except Exception as error:
            outcome.put((False, error))

    worker = threading.Thread(target=resolve, name="sylas-canvas-dns", daemon=True)
    worker.start()
    worker.join(timeout_seconds)
    if worker.is_alive():
        raise CanvasResolutionError("Canvas host resolution exceeded the configured timeout.")
    succeeded, payload = outcome.get_nowait()
    if not succeeded:
        raise CanvasResolutionError("Canvas host could not be resolved.") from None
    results = payload
    assert isinstance(results, list)
    if not results:
        raise CanvasResolutionError("Canvas host could not be resolved.")

    public: List[str] = []
    for result in results:
        raw_address = _resolved_address(result)
        try:
            address = ipaddress.ip_address(raw_address)
        except ValueError as error:
            raise CanvasResolutionError(
                "Canvas host resolution returned an invalid address."
            ) from error
        # Fail closed on mixed public/private answers; selecting only a public
        # answer would leave rebinding and resolver-order vulnerabilities.
        if not address.is_global:
            raise CanvasResolutionError(
                "Canvas institution must resolve only to public internet addresses."
            )
        rendered = address.compressed
        if rendered not in public:
            public.append(rendered)
    return tuple(public)


def _origin_parts(value: str) -> Tuple[str, int]:
    if not isinstance(value, str) or not value or value != value.strip() or _unsafe_characters(value):
        raise CanvasOriginError("Canvas institution must be an HTTPS origin.")
    if len(value) > 2048:
        raise CanvasOriginError("Canvas institution URL is too long.")
    try:
        parsed = urlsplit(value)
    except ValueError as error:
        raise CanvasOriginError("Canvas institution URL is malformed.") from error
    if parsed.scheme.lower() != "https" or not parsed.netloc or parsed.hostname is None:
        raise CanvasOriginError("Canvas institution must be an HTTPS origin.")
    if parsed.username is not None or parsed.password is not None:
        raise CanvasOriginError("Canvas institution URL must not contain credentials.")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise CanvasOriginError(
            "Canvas institution must be an origin without a path, query, or fragment."
        )
    if parsed.netloc.endswith(":"):
        raise CanvasOriginError("Canvas institution URL has an invalid port.")
    hostname = canonical_hostname(parsed.hostname)
    if hostname == "localhost" or hostname.endswith(".localhost") or hostname.endswith(".local"):
        raise CanvasOriginError("Canvas institution must use a public host name.")
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        address = None
    if address is not None and not address.is_global:
        raise CanvasOriginError("Canvas institution must use a public internet address.")
    try:
        port = parsed.port or 443
    except ValueError as error:
        raise CanvasOriginError("Canvas institution URL has an invalid port.") from error
    return hostname, port


def _render_origin(hostname: str, port: int) -> str:
    rendered_host = f"[{hostname}]" if ":" in hostname else hostname
    netloc = rendered_host if port == 443 else f"{rendered_host}:{port}"
    return f"https://{netloc}"


def validate_canvas_origin(
    value: str,
    *,
    resolve: bool = False,
    resolver: Optional[Resolver] = None,
    resolve_timeout: float = 5.0,
) -> str:
    """Validate and canonicalize one institution origin.

    The return value never contains a path, query, fragment, or credentials.
    When ``resolve`` is true, every current DNS result must be globally routable.
    """

    hostname, port = _origin_parts(value)
    if resolve and not _is_ip_literal(hostname):
        resolve_public_addresses(
            hostname,
            port,
            timeout_seconds=resolve_timeout,
            resolver=resolver,
        )
    return _render_origin(hostname, port)


def _is_ip_literal(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        return False
    return True


def _candidate_parts(value: str) -> Tuple[SplitResult, str, int]:
    if not isinstance(value, str) or not value or value != value.strip() or _unsafe_characters(value):
        raise CanvasOriginError("Canvas URL is malformed.")
    try:
        parsed = urlsplit(value)
    except ValueError as error:
        raise CanvasOriginError("Canvas URL is malformed.") from error
    if parsed.scheme.lower() != "https" or not parsed.netloc or parsed.hostname is None:
        raise CanvasOriginError("Canvas URL must use HTTPS.")
    if parsed.username is not None or parsed.password is not None:
        raise CanvasOriginError("Canvas URL must not contain credentials.")
    if parsed.fragment:
        raise CanvasOriginError("Canvas URL must not contain a fragment.")
    hostname = canonical_hostname(parsed.hostname)
    try:
        port = parsed.port or 443
    except ValueError as error:
        raise CanvasOriginError("Canvas URL has an invalid port.") from error
    return parsed, hostname, port


def validate_same_origin_canvas_url(origin: str, candidate: str) -> str:
    """Require an absolute candidate URL to remain on the configured origin."""

    origin_host, origin_port = _origin_parts(origin)
    parsed, candidate_host, candidate_port = _candidate_parts(candidate)
    if candidate_host != origin_host or candidate_port != origin_port:
        raise CanvasOriginError("Canvas URL must remain on the configured institution origin.")
    canonical_origin = _render_origin(origin_host, origin_port)
    path = parsed.path or "/"
    return urlunsplit(("https", canonical_origin.removeprefix("https://"), path, parsed.query, ""))


def join_canvas_url(origin: str, path_and_query: str) -> str:
    """Join an absolute API path without allowing authority replacement."""

    canonical_origin = validate_canvas_origin(origin)
    if (
        not isinstance(path_and_query, str)
        or not path_and_query
        or path_and_query != path_and_query.strip()
        or _unsafe_characters(path_and_query)
    ):
        raise CanvasOriginError("Canvas API path is malformed.")
    try:
        parsed = urlsplit(path_and_query)
    except ValueError as error:
        raise CanvasOriginError("Canvas API path is malformed.") from error
    if parsed.scheme or parsed.netloc or parsed.fragment or not parsed.path.startswith("/"):
        raise CanvasOriginError("Canvas API path must be absolute and must not replace the origin.")
    candidate = urlunsplit(("https", canonical_origin.removeprefix("https://"), parsed.path, parsed.query, ""))
    return validate_same_origin_canvas_url(canonical_origin, candidate)


def validate_canvas_redirect(origin: str, current_url: str, location: str) -> str:
    """Resolve one manual redirect and reject every cross-origin destination."""

    validate_same_origin_canvas_url(origin, current_url)
    if not isinstance(location, str) or not location or _unsafe_characters(location):
        raise CanvasOriginError("Canvas redirect destination is malformed.")
    candidate = urljoin(current_url, location)
    return validate_same_origin_canvas_url(origin, candidate)


# Compatibility aliases with names used in product requirements/provider code.
validate_canvas_instance_url = validate_canvas_origin
build_canvas_api_url = join_canvas_url
validate_canvas_same_origin_url = validate_same_origin_canvas_url
