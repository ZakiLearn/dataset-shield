"""Detection rules, validators, entropy fallback, masking, and ignore config."""

from __future__ import annotations

import fnmatch
import math
import os
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Literal, Sequence

try:
    import dataset_shield_native as _native
except ImportError:  # pragma: no cover - optional native accelerator
    _native = None  # type: ignore[assignment]

Severity = Literal["low", "medium", "high"]
Category = Literal["secret", "pii", "entropy", "injection"]

SEVERITY_RANK: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
}

ZERO_WIDTH_CHARS = ("\u200b", "\u200c", "\u200d", "\ufeff")
ZERO_WIDTH_PATTERN = re.compile(r"[\u200b\u200c\u200d\ufeff]+")

_SENSITIVE_KEY_TOKENS = (
    "api_key",
    "apikey",
    "secret",
    "token",
    "password",
    "passwd",
)

_ID_NUMBER_KEY_TOKENS = ("nik", "ktp", "npwp")

# Official Indonesian BPS/Dukcapil 2-digit province codes (38 provinces).
VALID_NIK_PROVINCE_CODES: frozenset[int] = frozenset(
    {
        11, 12, 13, 14, 15, 16, 17, 18, 19, 21,
        31, 32, 33, 34, 35, 36,
        51, 52, 53,
        61, 62, 63, 64, 65,
        71, 72, 73, 74, 75, 76,
        81, 82,
        91, 92, 93, 94, 95, 96,
    }
)

_KNOWN_MASK_PREFIXES = (
    "sk-proj-",
    "sk-ant-",
    "sk_live_",
    "ghp_",
    "AKIA",
    "eyJ",
)

_MONTH_MAX_DAYS: dict[int, int] = {
    1: 31,
    2: 29,
    3: 31,
    4: 30,
    5: 31,
    6: 30,
    7: 31,
    8: 31,
    9: 30,
    10: 31,
    11: 30,
    12: 31,
}

_LIST_INDEX_RE = re.compile(r"\[\d+\]")
_REDACTED_PLACEHOLDER_RE = re.compile(r"^\[REDACTED_[A-Z0-9_]+\]$")


ValidatorFn = Callable[[str, str | None], bool]


@dataclass(frozen=True)
class RuleSpec:
    """Definition of a single ordered detection rule."""

    name: str
    severity: Severity
    category: Category
    placeholder: str
    description: str
    pattern: re.Pattern[str]
    validator: ValidatorFn | None = None


@dataclass(frozen=True)
class MatchSpan:
    """A validated, deduplicated match span inside a text value."""

    rule: str
    severity: Severity
    category: Category
    start: int
    end: int
    text: str
    placeholder: str


def extract_leaf_key(key_name: str | None) -> str:
    """Return the lowercased leaf key name stripped of list indices."""
    if not key_name:
        return ""
    leaf = key_name.rsplit(".", 1)[-1]
    return _LIST_INDEX_RE.sub("", leaf).strip().lower()


def is_sensitive_key(key_name: str | None) -> bool:
    """Return True when the field key suggests a credential or secret value."""
    leaf = extract_leaf_key(key_name)
    if not leaf:
        return False
    return any(tok in leaf for tok in _SENSITIVE_KEY_TOKENS)


def is_npwp_key(key_name: str | None) -> bool:
    """Return True when the field key explicitly labels an NPWP value."""
    leaf = extract_leaf_key(key_name)
    return bool(leaf) and "npwp" in leaf


def _is_id_number_key(key_name: str | None) -> bool:
    leaf = extract_leaf_key(key_name)
    return bool(leaf) and any(tok in leaf for tok in _ID_NUMBER_KEY_TOKENS)


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy H(X) = -sum(p(x) * log2(p(x))) in bits per char."""
    if not value:
        return 0.0
    length = len(value)
    counts = Counter(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _luhn_checksum_valid(digits: str) -> bool:
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        num = ord(ch) - 48
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def validate_luhn(match_text: str, key_name: str | None = None) -> bool:
    """Validate a candidate payment card number using length, prefix, and Luhn mod 10."""
    digits = match_text.replace(" ", "").replace("-", "")
    if not digits.isdigit():
        return False
    if not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    if digits[0] not in "23456":
        return False
    # Prevent unformatted Indonesian NIK/NPWP numbers in labeled ID fields from colliding.
    is_unformatted = digits == match_text
    if is_unformatted and len(digits) in (15, 16) and _is_id_number_key(key_name):
        return False
    return _luhn_checksum_valid(digits)


def validate_nik(match_text: str, key_name: str | None = None) -> bool:
    """Validate an Indonesian 16-digit NIK (PPKKCC + DDMMYY [+40 female] + serial)."""
    del key_name  # Unused; NIK format validation is key-independent.
    if len(match_text) != 16 or not match_text.isdigit():
        return False
    pp = int(match_text[0:2])
    kk = int(match_text[2:4])
    cc = int(match_text[4:6])
    if pp not in VALID_NIK_PROVINCE_CODES or kk == 0 or cc == 0:
        return False

    dd = int(match_text[6:8])
    mm = int(match_text[8:10])
    if mm < 1 or mm > 12:
        return False

    if 1 <= dd <= 31:
        actual_day = dd
    elif 41 <= dd <= 71:
        actual_day = dd - 40
    else:
        return False

    if actual_day > _MONTH_MAX_DAYS[mm]:
        return False

    serial = match_text[12:16]
    if serial == "0000":
        return False

    return True


def validate_raw_npwp(match_text: str, key_name: str | None = None) -> bool:
    """Validate raw 15-digit legacy or 16-digit NIK-integrated NPWP inside NPWP keys."""
    if not is_npwp_key(key_name):
        return False
    if not match_text.isdigit():
        return False
    if len(match_text) == 15:
        return match_text != "0" * 15
    if len(match_text) == 16:
        return validate_nik(match_text)
    return False


def validate_phone(match_text: str, key_name: str | None = None) -> bool:
    """Validate global E.164 and Indonesian +62/08 phone number digit counts."""
    del key_name  # Unused; phone validation is key-independent.
    digits = "".join(ch for ch in match_text if ch.isdigit())
    if match_text.startswith("+"):
        return 8 <= len(digits) <= 15
    if match_text.startswith("08"):
        return 10 <= len(digits) <= 13
    return False


# Ordered strictly from most specific to most general so overlapping spans
# are captured once by the highest-priority rule.
ORDERED_RULES: tuple[RuleSpec, ...] = (
    RuleSpec(
        name="PRIVATE_KEY",
        severity="high",
        category="secret",
        placeholder="[REDACTED_PRIVATE_KEY]",
        description="PEM-encoded private key header or block.",
        pattern=re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----)?"
        ),
    ),
    RuleSpec(
        name="ANTHROPIC_KEY",
        severity="high",
        category="secret",
        placeholder="[REDACTED_ANTHROPIC_KEY]",
        description="Anthropic API key (sk-ant-...).",
        pattern=re.compile(r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b"),
    ),
    RuleSpec(
        name="STRIPE_KEY",
        severity="high",
        category="secret",
        placeholder="[REDACTED_STRIPE_KEY]",
        description="Stripe live secret API key (sk_live_...).",
        pattern=re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b"),
    ),
    RuleSpec(
        name="GITHUB_PAT",
        severity="high",
        category="secret",
        placeholder="[REDACTED_GITHUB_PAT]",
        description="GitHub personal access token (github_pat_... / ghp_...).",
        pattern=re.compile(r"\b(?:github_pat_[A-Za-z0-9_]{20,}|ghp_[A-Za-z0-9]{20,})\b"),
    ),
    RuleSpec(
        name="AWS_ACCESS_KEY",
        severity="high",
        category="secret",
        placeholder="[REDACTED_AWS_ACCESS_KEY]",
        description="AWS IAM access key ID (AKIA...).",
        pattern=re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
    RuleSpec(
        name="OPENAI_KEY",
        severity="high",
        category="secret",
        placeholder="[REDACTED_OPENAI_KEY]",
        description="OpenAI API key (sk-proj-... / sk-...).",
        pattern=re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
    ),
    RuleSpec(
        name="GENERIC_JWT",
        severity="high",
        category="secret",
        placeholder="[REDACTED_JWT]",
        description="JSON Web Token with 3 base64url segments.",
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
    RuleSpec(
        name="EMAIL",
        severity="medium",
        category="pii",
        placeholder="[REDACTED_EMAIL]",
        description="Email address (excludes Git SCP-style SSH remote URLs).",
        pattern=re.compile(
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b(?!:[A-Za-z0-9_./~-]+)"
        ),
    ),
    RuleSpec(
        name="CREDIT_CARD",
        severity="high",
        category="pii",
        placeholder="[REDACTED_CREDIT_CARD]",
        description="Payment card number passing Luhn mod-10 validation.",
        pattern=re.compile(r"\b(?:\d[ -]?){12,18}\d\b"),
        validator=validate_luhn,
    ),
    RuleSpec(
        name="NPWP",
        severity="high",
        category="pii",
        placeholder="[REDACTED_NPWP]",
        description="Indonesian formatted legacy 15-digit NPWP (XX.XXX.XXX.X-XXX.XXX).",
        pattern=re.compile(r"\b\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3}\b"),
    ),
    RuleSpec(
        name="NPWP",
        severity="high",
        category="pii",
        placeholder="[REDACTED_NPWP]",
        description="Indonesian raw 15-digit or 16-digit NIK-integrated NPWP in NPWP-labeled keys.",
        pattern=re.compile(r"(?<!\d)\d{15,16}(?!\d)"),
        validator=validate_raw_npwp,
    ),
    RuleSpec(
        name="NIK",
        severity="high",
        category="pii",
        placeholder="[REDACTED_NIK]",
        description="Indonesian 16-digit NIK (including +40 female birth day encoding).",
        pattern=re.compile(r"(?<!\d)\d{16}(?!\d)"),
        validator=validate_nik,
    ),
    RuleSpec(
        name="IPV4_INTERNAL",
        severity="medium",
        category="pii",
        placeholder="[REDACTED_INTERNAL_IP]",
        description="Internal RFC1918 IPv4 address (10.x, 172.16-31.x, 192.168.x).",
        pattern=re.compile(
            r"(?<![\d.])(?:"
            r"10(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}|"
            r"172\.(?:1[6-9]|2\d|3[01])(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){2}|"
            r"192\.168(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){2}"
            r")(?![\d.])"
        ),
    ),
    RuleSpec(
        name="PHONE",
        severity="medium",
        category="pii",
        placeholder="[REDACTED_PHONE]",
        description="Global E.164 or Indonesian +62 / 08 phone number.",
        pattern=re.compile(
            r"(?<![\w+])(?:"
            r"\+[1-9]\d{0,2}[\s.-]?(?:\(?\d{1,4}\)?[\s.-]?){1,4}\d{2,4}|"
            r"08\d{2}[\s.-]?\d{3,4}[\s.-]?\d{3,5}"
            r")(?![\w])"
        ),
        validator=validate_phone,
    ),
    RuleSpec(
        name="PROMPT_INJECTION",
        severity="medium",
        category="injection",
        placeholder="[REDACTED_PROMPT_INJECTION]",
        description="Case-insensitive prompt instruction-override heuristic.",
        pattern=re.compile(
            r"\b(?:"
            r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|"
            r"disregard\s+(?:the\s+|all\s+)?(?:system\s+prompt|previous\s+instructions)|"
            r"forget\s+(?:all\s+)?(?:previous|prior)\s+instructions|"
            r"override\s+(?:the\s+)?system\s+prompt"
            r")\b",
            re.IGNORECASE,
        ),
    ),
    RuleSpec(
        name="ZERO_WIDTH_CHAR",
        severity="low",
        category="injection",
        placeholder="",
        description="Invisible zero-width or BOM Unicode characters.",
        pattern=ZERO_WIDTH_PATTERN,
    ),
)

RULE_METADATA: dict[str, tuple[Severity, str, str]] = {
    rule.name: (rule.severity, rule.description, rule.placeholder) for rule in ORDERED_RULES
}
RULE_METADATA["HIGH_ENTROPY_SECRET"] = (
    "medium",
    "High Shannon entropy value inside a sensitive key.",
    "[REDACTED_HIGH_ENTROPY_SECRET]",
)


def _overlaps(start: int, end: int, existing: Sequence[MatchSpan]) -> bool:
    for span in existing:
        if start < span.end and end > span.start:
            return True
    return False


def active_engine() -> Literal["rust", "python"]:
    """Return the active scanning engine ('rust' or 'python').

    Controlled via ``DATASET_SHIELD_ENGINE`` (``auto``, ``rust``, or ``python``).
    Defaults to ``rust`` when ``dataset_shield_native`` is installed.
    """
    choice = os.environ.get("DATASET_SHIELD_ENGINE", "auto").strip().lower()
    if choice == "python":
        return "python"
    if choice == "rust":
        if _native is None:
            raise RuntimeError("Rust native engine requested but dataset_shield_native is not installed.")
        return "rust"
    return "rust" if _native is not None else "python"


def scan_text(
    text: str,
    key_name: str | None = None,
    ignored_rules: frozenset[str] | set[str] | None = None,
    entropy_threshold: float = 4.2,
) -> list[MatchSpan]:
    """Scan a string value with ordered rules, span deduplication, and entropy fallback.

    Args:
        text: Input string to inspect.
        key_name: Optional dot-separated column or JSON key path for context-aware rules.
        ignored_rules: Uppercase rule names to suppress for this file/scan.
        entropy_threshold: Minimum Shannon entropy for HIGH_ENTROPY_SECRET fallback.

    Returns:
        Deduplicated list of MatchSpan objects sorted by start offset.
    """
    if not text:
        return []

    if active_engine() == "rust":
        ignored_list = sorted(ignored_rules) if ignored_rules else None
        raw_spans = _native.scan_text(text, key_name, ignored_list, entropy_threshold)
        return [
            MatchSpan(
                rule=rule,
                severity=severity,
                category=category,
                start=start,
                end=end,
                text=matched_text,
                placeholder=placeholder,
            )
            for rule, severity, category, start, end, matched_text, placeholder in raw_spans
        ]

    return _scan_text_python(
        text,
        key_name=key_name,
        ignored_rules=ignored_rules,
        entropy_threshold=entropy_threshold,
    )


def _scan_text_python(
    text: str,
    key_name: str | None = None,
    ignored_rules: frozenset[str] | set[str] | None = None,
    entropy_threshold: float = 4.2,
) -> list[MatchSpan]:
    if not text:
        return []

    ignored = {r.upper() for r in ignored_rules} if ignored_rules else set()
    spans: list[MatchSpan] = []

    for rule in ORDERED_RULES:
        if rule.name in ignored:
            continue
        for match in rule.pattern.finditer(text):
            start, end = match.span()
            if _overlaps(start, end, spans):
                continue
            matched_text = match.group(0)
            if rule.validator is not None and not rule.validator(matched_text, key_name):
                continue
            spans.append(
                MatchSpan(
                    rule=rule.name,
                    severity=rule.severity,
                    category=rule.category,
                    start=start,
                    end=end,
                    text=matched_text,
                    placeholder=rule.placeholder,
                )
            )

    if (
        "HIGH_ENTROPY_SECRET" not in ignored
        and is_sensitive_key(key_name)
        and not any(s.category in ("secret", "pii") for s in spans)
    ):
        stripped = text.strip()
        if (
            len(stripped) >= 16
            and not any(ch.isspace() for ch in stripped)
            and not _REDACTED_PLACEHOLDER_RE.match(stripped)
            and shannon_entropy(stripped) >= entropy_threshold
        ):
            start = text.index(stripped)
            end = start + len(stripped)
            if not _overlaps(start, end, spans):
                spans.append(
                    MatchSpan(
                        rule="HIGH_ENTROPY_SECRET",
                        severity="medium",
                        category="entropy",
                        start=start,
                        end=end,
                        text=stripped,
                        placeholder="[REDACTED_HIGH_ENTROPY_SECRET]",
                    )
                )

    spans.sort(key=lambda s: (s.start, s.end))
    return spans


def mask_secret(value: str, rule_name: str = "") -> str:
    """Return a masked representation that never reveals a raw secret value."""
    if rule_name == "ZERO_WIDTH_CHAR":
        return f"<zero-width:{len(value)} chars>"

    length = len(value)
    if length <= 8:
        return "****"
    if length <= 15:
        return f"{value[:2]}****{value[-2:]}"

    prefix = value[:4]
    for known in _KNOWN_MASK_PREFIXES:
        if value.startswith(known):
            prefix = known
            break
    prefix = prefix[:8]
    return f"{prefix}****{value[-4:]}"


def _normalize_glob_target(file_path: Path, root: Path | None) -> tuple[str, str]:
    posix_name = file_path.name
    if root is not None:
        try:
            rel = file_path.resolve().relative_to(root.resolve()).as_posix()
            return rel, posix_name
        except ValueError:
            pass
    return file_path.as_posix(), posix_name


def _matches_glob(pattern: str, rel_path: str, basename: str) -> bool:
    norm_pat = pattern.replace("\\", "/").lstrip("./")
    if "/" not in norm_pat:
        return fnmatch.fnmatch(basename, norm_pat) or fnmatch.fnmatch(rel_path, norm_pat)
    return fnmatch.fnmatch(rel_path, norm_pat)


def _looks_like_rule_name(token: str) -> bool:
    return bool(token) and token == token.upper() and all(
        ch.isalnum() or ch == "_" for ch in token
    )


@dataclass
class IgnoreConfig:
    """Parsed .datasetshieldignore and CLI rule-suppression configuration."""

    global_rules: set[str] = field(default_factory=set)
    file_globs: list[str] = field(default_factory=list)
    scoped_rules: list[tuple[str, str]] = field(default_factory=list)

    @classmethod
    def from_file(cls, path: Path) -> IgnoreConfig:
        """Parse a UTF-8 .datasetshieldignore file."""
        config = cls()
        if not path.is_file():
            return config

        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue

            if ":" in line:
                rule_part, glob_part = line.split(":", 1)
                rule_name = rule_part.strip().upper()
                pattern = glob_part.strip()
                if rule_name and pattern:
                    config.scoped_rules.append((rule_name, pattern))
                continue

            if any(ch in line for ch in ("/", "\\", "*", "?", ".")):
                config.file_globs.append(line)
            elif _looks_like_rule_name(line):
                config.global_rules.add(line.upper())
            else:
                config.file_globs.append(line)

        return config

    def should_skip_file(self, file_path: Path, root: Path | None = None) -> bool:
        """Return True if the file matches any ignored path/glob entry."""
        if not self.file_globs:
            return False
        rel_path, basename = _normalize_glob_target(file_path, root)
        return any(_matches_glob(pat, rel_path, basename) for pat in self.file_globs)

    def ignored_rules_for_file(self, file_path: Path, root: Path | None = None) -> frozenset[str]:
        """Return all uppercase rule names suppressed for a specific file."""
        rules = set(self.global_rules)
        if self.scoped_rules:
            rel_path, basename = _normalize_glob_target(file_path, root)
            for rule_name, pattern in self.scoped_rules:
                if _matches_glob(pattern, rel_path, basename):
                    rules.add(rule_name)
        return frozenset(rules)


def load_ignore_config(
    target: Path,
    ignore_file: Path | None = None,
    cli_ignore_rules: Sequence[str] | None = None,
) -> IgnoreConfig:
    """Load ignore rules from .datasetshieldignore (or --ignore-file) plus CLI flags."""
    if ignore_file is not None:
        config = IgnoreConfig.from_file(ignore_file)
    else:
        base_dir = target if target.is_dir() else target.parent
        candidate = base_dir / ".datasetshieldignore"
        config = IgnoreConfig.from_file(candidate) if candidate.is_file() else IgnoreConfig()

    if cli_ignore_rules:
        for rule in cli_ignore_rules:
            cleaned = rule.strip().upper()
            if cleaned:
                config.global_rules.add(cleaned)

    return config
