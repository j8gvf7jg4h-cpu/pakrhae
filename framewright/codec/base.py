"""The FrameCodec seam (DESIGN_SPEC §3.2).

Everything protocol-specific sits behind one interface with four operations:
``claims(bytes)``, ``iter_slices(stream)``, ``parse(slice)`` and ``encode(frame)``.
The diagnostic engine never imports a codec by name; it asks the registry.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from ..model import Frame


@dataclass
class RawSlice:
    """A candidate frame boundary produced by a splitter."""

    offset: int
    data: bytes
    kind_hint: str | None = None
    boundary: str | None = None  # boundary error code decided by the splitter
    message: str | None = None
    meta: dict = field(default_factory=dict)


class FrameCodec(ABC):
    name: str = ""

    @abstractmethod
    def claims(self, data: bytes) -> bool:
        """Cheap check whether this codec is a plausible reading of ``data``."""

    @abstractmethod
    def iter_slices(self, data: bytes):
        """Yield RawSlice objects covering every byte of ``data`` exactly once."""

    @abstractmethod
    def parse(self, sl: RawSlice, index: int, pending=None) -> Frame:
        """Parse one slice into a Frame (fields, findings; no cross-frame state)."""

    @abstractmethod
    def encode(self, frame: Frame) -> bytes:
        """Re-encode an accepted frame from its parsed fields."""
