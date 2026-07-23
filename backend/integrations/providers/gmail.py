"""Privacy-conscious Gmail metadata synchronization."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.header import decode_header, make_header
from email.utils import parseaddr, parsedate_to_datetime
from html.parser import HTMLParser
from typing import List, Mapping, Optional
from urllib.parse import quote

from ..base import IntegrationIdentity, NormalizedActivity, SyncResult, TokenBundle
from ..provider_http import ProviderRequestError, request_json, require_list, require_object
from .google import GoogleOAuthProvider


UTC = timezone.utc
GMAIL_API_ROOT = "https://gmail.googleapis.com/gmail/v1/users/me"
MAX_MESSAGES_PER_SYNC = 50
MAX_LIST_PAGES = 5
MAX_REVIEW_CONTENT_BYTES = 256 * 1024


@dataclass(frozen=True)
class RetrievedEmailContent:
    message_id: str
    sender: str
    subject: str
    text: str = field(repr=False)

    def __repr__(self) -> str:
        return (
            f"RetrievedEmailContent(message_id={self.message_id!r}, "
            "sender=<redacted>, subject=<redacted>, text=<redacted>)"
        )


class _HTMLTextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: List[str] = []
        self._ignored_depth = 0

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag.casefold() in {"script", "style", "noscript"}:
            self._ignored_depth += 1

    def handle_endtag(self, tag: str) -> None:
        if tag.casefold() in {"script", "style", "noscript"} and self._ignored_depth:
            self._ignored_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._ignored_depth == 0:
            self.parts.append(data)


def _decode_body_data(value: object) -> bytes:
    if not isinstance(value, str) or not value:
        return b""
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, TypeError):
        return b""


def _body_text(payload: Mapping[str, object]) -> str:
    candidates = {"text/plain": [], "text/html": []}
    examined = 0

    def visit(part: Mapping[str, object], depth: int = 0) -> None:
        nonlocal examined
        if depth > 10 or examined >= 50:
            return
        examined += 1
        filename = part.get("filename")
        body = part.get("body")
        mime_type = part.get("mimeType")
        if (not isinstance(filename, str) or not filename) and isinstance(body, dict):
            # attachmentId means the content is an attachment and is never fetched.
            if "attachmentId" not in body and mime_type in candidates:
                decoded = _decode_body_data(body.get("data"))
                if decoded:
                    candidates[mime_type].append(decoded)
        raw_parts = part.get("parts")
        if isinstance(raw_parts, list):
            for child in raw_parts:
                if isinstance(child, dict):
                    visit(child, depth + 1)

    visit(payload)
    selected_type = "text/plain" if candidates["text/plain"] else "text/html"
    raw = b"\n".join(candidates[selected_type])[:MAX_REVIEW_CONTENT_BYTES]
    decoded_text = raw.decode("utf-8", errors="replace")
    if selected_type == "text/html":
        parser = _HTMLTextExtractor()
        parser.feed(decoded_text)
        decoded_text = " ".join(parser.parts)
    return " ".join(decoded_text.split())[:20_000]


def _header_text(value: object, maximum: int) -> str:
    if not isinstance(value, str):
        return ""
    try:
        decoded = str(make_header(decode_header(value)))
    except (LookupError, UnicodeError, ValueError):
        decoded = value
    return " ".join(decoded.split())[:maximum]


def _message_headers(payload: Mapping[str, object]) -> Mapping[str, str]:
    body = payload.get("payload")
    if not isinstance(body, dict):
        return {}
    raw_headers = body.get("headers")
    if not isinstance(raw_headers, list):
        return {}
    headers = {}
    for item in raw_headers:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        value = item.get("value")
        if isinstance(name, str) and isinstance(value, str):
            headers[name.casefold()] = value
    return headers


def _received_at(payload: Mapping[str, object], headers: Mapping[str, str]) -> datetime:
    raw_internal = payload.get("internalDate")
    if isinstance(raw_internal, str):
        try:
            milliseconds = int(raw_internal)
            if milliseconds > 0:
                return datetime.fromtimestamp(milliseconds / 1000, tz=UTC)
        except (ValueError, OverflowError, OSError):
            pass
    raw_date = headers.get("date")
    if raw_date:
        try:
            parsed = parsedate_to_datetime(raw_date)
            if parsed.tzinfo is not None:
                return parsed.astimezone(UTC)
        except (TypeError, ValueError, OverflowError):
            pass
    return datetime.now(UTC)


class GmailProvider(GoogleOAuthProvider):
    provider_name = "Gmail"

    def sync_metadata(
        self,
        tokens: TokenBundle,
        identity: IntegrationIdentity,
        *,
        cursor: Optional[str] = None,
    ) -> SyncResult:
        message_ids: List[str] = []
        page_token = cursor
        pages = 0
        next_cursor = None
        authorization = {"Authorization": f"Bearer {tokens.access_token}"}

        while pages < MAX_LIST_PAGES and len(message_ids) < MAX_MESSAGES_PER_SYNC:
            params = {
                "maxResults": min(50, MAX_MESSAGES_PER_SYNC - len(message_ids)),
                "q": "newer_than:30d",
            }
            if page_token:
                params["pageToken"] = page_token
            response = request_json(
                self.http_client,
                "GET",
                f"{GMAIL_API_ROOT}/messages",
                headers=authorization,
                params=params,
                timeout_seconds=self.timeout_seconds,
                provider_name=self.provider_name,
            )
            payload = require_object(response.data, self.provider_name)
            raw_messages = payload.get("messages", [])
            for item in require_list(raw_messages, self.provider_name):
                if isinstance(item, dict) and isinstance(item.get("id"), str):
                    message_id = item["id"][:200]
                    if message_id and message_id not in message_ids:
                        message_ids.append(message_id)
                        if len(message_ids) >= MAX_MESSAGES_PER_SYNC:
                            break
            raw_next = payload.get("nextPageToken")
            page_token = raw_next if isinstance(raw_next, str) and raw_next else None
            next_cursor = page_token
            pages += 1
            if page_token is None:
                break

        activities = []
        metadata_items = []
        for message_id in message_ids:
            response = request_json(
                self.http_client,
                "GET",
                f"{GMAIL_API_ROOT}/messages/{quote(message_id, safe='')}",
                headers=authorization,
                params={
                    "format": "metadata",
                    "metadataHeaders": ["From", "Subject", "Date"],
                },
                timeout_seconds=self.timeout_seconds,
                provider_name=self.provider_name,
            )
            raw_message = require_object(response.data, self.provider_name)
            try:
                activity = self.normalize_activity(raw_message)
            except (TypeError, ValueError, KeyError):
                continue
            activities.append(activity)
            metadata_items.append(activity.metadata)

        return SyncResult(
            metadata_items=tuple(metadata_items),
            activities=tuple(activities),
            next_cursor=next_cursor,
            items_examined=len(message_ids),
        )

    def retrieve_message_for_review(
        self,
        tokens: TokenBundle,
        message_id: str,
    ) -> RetrievedEmailContent:
        """Retrieve one authorized body into memory without fetching attachments."""

        response = request_json(
            self.http_client,
            "GET",
            f"{GMAIL_API_ROOT}/messages/{quote(message_id, safe='')}",
            headers={"Authorization": f"Bearer {tokens.access_token}"},
            params={"format": "full"},
            timeout_seconds=self.timeout_seconds,
            provider_name=self.provider_name,
        )
        payload = require_object(response.data, self.provider_name)
        if payload.get("id") != message_id:
            raise ProviderRequestError(
                "malformed_provider_response",
                "Gmail returned an unexpected message response.",
            )
        headers = _message_headers(payload)
        body = payload.get("payload")
        text = _body_text(body) if isinstance(body, dict) else ""
        return RetrievedEmailContent(
            message_id=message_id,
            sender=_header_text(headers.get("from"), 500),
            subject=_header_text(headers.get("subject"), 300),
            text=text,
        )

    def normalize_activity(self, payload: Mapping[str, object]) -> NormalizedActivity:
        external_id = payload.get("id")
        thread_id = payload.get("threadId")
        if not isinstance(external_id, str) or not external_id:
            raise ValueError("Gmail message is missing an ID")
        if not isinstance(thread_id, str) or not thread_id:
            thread_id = external_id
        headers = _message_headers(payload)
        subject = _header_text(headers.get("subject"), 300) or "Email without a subject"
        raw_sender = _header_text(headers.get("from"), 500)
        sender_name, sender_address = parseaddr(raw_sender)
        sender_name = _header_text(sender_name, 300)
        sender_address = sender_address.strip().lower()[:320]
        display_sender = sender_name or sender_address or "Unknown sender"
        raw_labels = payload.get("labelIds")
        labels = tuple(
            label[:100]
            for label in raw_labels
            if isinstance(label, str) and label
        ) if isinstance(raw_labels, list) else ()
        unread = "UNREAD" in labels
        important = bool({"IMPORTANT", "STARRED"}.intersection(labels))
        requires_attention = unread and important
        reason = (
            "Gmail marked this unread message as important."
            if requires_attention
            else "Unread message metadata may warrant review."
        )
        # Gmail supports a stable thread route without including a token. The
        # account selector is intentionally numeric so an email address is not
        # leaked into a URL or browser history.
        gmail_url = (
            "https://mail.google.com/mail/u/0/#inbox/"
            f"{quote(thread_id[:200], safe='')}"
        )
        return NormalizedActivity(
            external_activity_id=external_id[:200],
            activity_type="email_received",
            title=f"Email from {display_sender}"[:300],
            summary="Unread email metadata" if unread else "Email metadata",
            source_name="Gmail",
            source_url=gmail_url,
            occurred_at=_received_at(payload, headers),
            importance="high" if important else "normal",
            status="unread" if unread else "read",
            requires_attention=requires_attention,
            contains_sensitive_content=False,
            content_access_state="metadata_only",
            metadata={
                "message_id": external_id[:200],
                "thread_id": thread_id[:200],
                "sender_name": sender_name,
                "sender_address": sender_address,
                "subject": subject,
                "labels": list(labels),
                "unread": unread,
                "flagged_reason": reason,
                "open_url": gmail_url,
                "body_stored": False,
            },
        )
