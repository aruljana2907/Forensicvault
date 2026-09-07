"""
Secure Erasure Overwrite Patterns Registry.

Defines standardized data sanitization overwrite patterns (e.g. Zero-fill,
DoD 5220.22-M 3-pass, Random) with streaming chunk-based byte generators.
Extensible architecture allowing easy registration of future standards.
"""

import os
from dataclasses import dataclass, field
from typing import Optional, Union


@dataclass(frozen=True)
class WipePass:
    """
    Defines a single overwrite pass within a sanitization standard.
    """
    pass_number: int
    pass_type: str  # 'fixed' or 'random'
    byte_val: Optional[int] = None  # e.g. 0x00, 0xFF
    description: str = ""

    def get_bytes(self, length: int) -> bytes:
        """
        Generate `length` bytes of pattern data for this pass.
        """
        if self.pass_type == "fixed":
            val = self.byte_val if self.byte_val is not None else 0x00
            return bytes([val]) * length
        elif self.pass_type == "random":
            return os.urandom(length)
        else:
            raise ValueError(f"Unknown pass_type: '{self.pass_type}'")


@dataclass
class WipePattern:
    """
    Standardized multi-pass erasure pattern specification.
    """
    name: str
    display_name: str
    passes: list[WipePass] = field(default_factory=list)
    description: str = ""
    standard_reference: str = ""

    @property
    def pass_count(self) -> int:
        return len(self.passes)

    def get_pass_chunk(self, pass_idx: int, chunk_size: int) -> bytes:
        """
        Generate a chunk of pattern bytes for the given pass index (0-indexed).
        """
        if pass_idx < 0 or pass_idx >= len(self.passes):
            raise IndexError(f"Pass index {pass_idx} out of range (0..{len(self.passes) - 1})")
        return self.passes[pass_idx].get_bytes(chunk_size)


# ---------------------------------------------------------------------------
# Standard Overwrite Pattern Definitions
# ---------------------------------------------------------------------------

# 1. Single-Pass Zero-Fill (Standard Clear)
ZERO_FILL = WipePattern(
    name="zero_fill",
    display_name="Single-Pass Zero-Fill",
    passes=[
        WipePass(
            pass_number=1,
            pass_type="fixed",
            byte_val=0x00,
            description="Write zeros (0x00) across all sectors",
        )
    ],
    description="Overwrites all allocated file clusters with binary zeros (0x00) in a single pass.",
    standard_reference="Standard Sanitization (NIST 800-88 Rev 1 Clear)",
)

# 2. DoD 5220.22-M (3-Pass NISPOM Standard)
# Pass 1: Fixed byte (zeros 0x00)
# Pass 2: Complement of fixed byte (ones 0xFF)
# Pass 3: Cryptographically random data
DOD_5220_22_M = WipePattern(
    name="dod_5220_22_m",
    display_name="DoD 5220.22-M (3-Pass)",
    passes=[
        WipePass(
            pass_number=1,
            pass_type="fixed",
            byte_val=0x00,
            description="Pass 1/3: Overwrite with binary zeros (0x00)",
        ),
        WipePass(
            pass_number=2,
            pass_type="fixed",
            byte_val=0xFF,
            description="Pass 2/3: Overwrite with binary ones (0xFF)",
        ),
        WipePass(
            pass_number=3,
            pass_type="random",
            byte_val=None,
            description="Pass 3/3: Overwrite with cryptographically secure random bytes",
        ),
    ],
    description=(
        "U.S. National Industrial Security Program Operating Manual (DoD 5220.22-M) "
        "3-pass sanitization standard: zeros, ones, and pseudo-random sequence."
    ),
    standard_reference="DoD 5220.22-M (NISPOM)",
)

# 3. Single-Pass Random Fill
RANDOM_FILL = WipePattern(
    name="random_fill",
    display_name="Single-Pass Random Data",
    passes=[
        WipePass(
            pass_number=1,
            pass_type="random",
            byte_val=None,
            description="Overwrite with cryptographically secure random data",
        )
    ],
    description="Overwrites all data with high-entropy pseudo-random bytes in a single pass.",
    standard_reference="Pseudo-Random Sanitization",
)

# 4. NIST SP 800-88 Rev 1 (Clear)
NIST_800_88 = WipePattern(
    name="nist_800_88",
    display_name="NIST SP 800-88 Rev 1 (Clear)",
    passes=[
        WipePass(
            pass_number=1,
            pass_type="fixed",
            byte_val=0x00,
            description="Overwrite with binary zeros (0x00) across all addressable storage locations",
        )
    ],
    description="NIST Special Publication 800-88 Revision 1 Clear: single-pass logical overwrite with binary zeros.",
    standard_reference="NIST SP 800-88 Rev 1 Clear",
)


# ---------------------------------------------------------------------------
# Registry & Helper Lookup
# ---------------------------------------------------------------------------

WIPE_PATTERNS: dict[str, WipePattern] = {
    ZERO_FILL.name: ZERO_FILL,
    DOD_5220_22_M.name: DOD_5220_22_M,
    RANDOM_FILL.name: RANDOM_FILL,
    NIST_800_88.name: NIST_800_88,
}


def register_wipe_pattern(pattern: WipePattern) -> None:
    """
    Register a new or custom WipePattern in the global registry.
    """
    if not isinstance(pattern, WipePattern):
        raise TypeError("Pattern must be an instance of WipePattern")
    WIPE_PATTERNS[pattern.name] = pattern


def get_wipe_pattern(pattern: Union[str, WipePattern]) -> WipePattern:
    """
    Resolve a pattern name or object into a validated WipePattern.
    """
    if isinstance(pattern, WipePattern):
        return pattern
    if isinstance(pattern, str):
        key = pattern.strip().lower()
        if key in WIPE_PATTERNS:
            return WIPE_PATTERNS[key]
        raise ValueError(
            f"Unknown wipe pattern '{pattern}'. Available patterns: {list(WIPE_PATTERNS.keys())}"
        )
    raise TypeError(f"Invalid pattern type {type(pattern)}. Expected str or WipePattern.")
