"""Explicit boundary for processing content a user has authorized."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Mapping, Optional

from .providers.gmail import RetrievedEmailContent


@dataclass(frozen=True)
class ContentProcessingResult:
    summary: str
    action_candidate: Optional[str]
    metadata: Mapping[str, object] = field(default_factory=dict)


class ApprovedContentProcessor(ABC):
    @abstractmethod
    def process_email(self, content: RetrievedEmailContent) -> ContentProcessingResult:
        raise NotImplementedError


class LocalPlaceholderContentProcessor(ApprovedContentProcessor):
    """A no-model placeholder that deliberately persists no body-derived text."""

    def process_email(self, content: RetrievedEmailContent) -> ContentProcessingResult:
        normalized = content.text.casefold()
        action_candidate = None
        if any(term in normalized for term in ("due ", "deadline", "by tomorrow")):
            action_candidate = "Review a possible deadline in this email."
        elif "?" in content.text:
            action_candidate = "Review and respond to a possible question in this email."
        return ContentProcessingResult(
            summary=(
                "Content reviewed locally. An approved AI summarization service is not "
                "configured, so no body text was retained."
            ),
            action_candidate=action_candidate,
            metadata={
                "processor": "local_placeholder",
                "body_stored": False,
                "model_used": False,
            },
        )

