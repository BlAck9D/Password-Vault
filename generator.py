from __future__ import annotations

import secrets
import string
from dataclasses import dataclass


AMBIGUOUS = {"0", "O", "o", "1", "l", "I"}
DEFAULT_SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/"

# Small built-in word list for passphrases (no external download).
# Users who need a larger/custom list can extend later.
PASSPHRASE_WORDS = [
    "able",
    "about",
    "account",
    "across",
    "action",
    "active",
    "adapt",
    "advice",
    "after",
    "again",
    "agent",
    "agree",
    "ahead",
    "alarm",
    "album",
    "alert",
    "alpha",
    "always",
    "amend",
    "amount",
    "anchor",
    "animal",
    "annual",
    "answer",
    "anyone",
    "apply",
    "arena",
    "argue",
    "armor",
    "around",
    "arrive",
    "artist",
    "assist",
    "atlas",
    "attack",
    "august",
    "author",
    "avoid",
    "awake",
    "balance",
    "banana",
    "barrel",
    "basic",
    "basket",
    "battle",
    "beacon",
    "beauty",
    "because",
    "before",
    "behind",
    "belief",
    "below",
    "benefit",
    "better",
    "beyond",
    "binary",
    "bishop",
    "blanket",
    "border",
    "borrow",
    "bottle",
    "bottom",
    "branch",
    "brave",
    "bread",
    "bridge",
    "bright",
    "bronze",
    "budget",
    "build",
    "bullet",
    "bundle",
    "camera",
    "cancel",
    "cannon",
    "canvas",
    "carbon",
    "careful",
    "cargo",
    "castle",
    "casual",
    "catalog",
    "caught",
    "center",
    "chance",
    "change",
    "chapter",
    "charge",
    "chase",
    "cheer",
    "chief",
    "choose",
    "circle",
    "citizen",
    "civil",
    "classic",
    "climb",
    "clinic",
    "clock",
    "closer",
    "cloud",
    "coffee",
    "collect",
    "color",
    "comfort",
    "common",
    "compass",
    "confirm",
    "control",
    "cookie",
    "corner",
    "correct",
    "cotton",
    "couch",
    "course",
    "create",
    "credit",
    "crisp",
    "custom",
    "damage",
    "danger",
    "decide",
    "define",
    "degree",
    "deliver",
    "demand",
    "depend",
    "device",
    "differ",
    "dinner",
    "direct",
    "doctor",
    "domain",
    "double",
    "dragon",
    "driven",
    "during",
    "early",
    "easily",
    "either",
    "enable",
    "energy",
    "engine",
    "enough",
    "ensure",
    "escape",
    "estate",
    "ethics",
    "exact",
    "expand",
    "expert",
    "export",
    "extend",
    "factor",
    "family",
    "famous",
    "faster",
    "father",
    "fellow",
    "female",
    "filter",
    "final",
    "finger",
    "finish",
    "first",
    "fiscal",
    "flight",
    "flower",
    "focus",
    "follow",
    "forest",
    "forget",
    "format",
    "future",
    "garden",
    "gather",
    "gentle",
    "genuine",
    "global",
    "golden",
    "govern",
    "ground",
    "growth",
    "handle",
    "happen",
    "harbor",
    "harder",
    "health",
    "height",
    "hidden",
    "honest",
    "honor",
    "horizon",
    "humble",
    "impact",
    "improve",
    "include",
    "index",
    "inform",
    "inside",
    "install",
    "intend",
    "invest",
    "invite",
    "island",
    "itself",
    "jacket",
    "jungle",
    "kernel",
    "kitchen",
    "ladder",
    "language",
    "laptop",
    "later",
    "launch",
    "leader",
    "learn",
    "legend",
    "length",
    "letter",
    "level",
    "library",
    "little",
    "local",
    "logic",
    "lucky",
    "lunar",
    "magic",
    "major",
    "manage",
    "manual",
    "market",
    "matter",
    "member",
    "memory",
    "mental",
    "method",
    "middle",
    "minute",
    "mirror",
    "mobile",
    "modern",
    "moment",
    "monitor",
    "mostly",
    "motion",
    "mountain",
    "museum",
    "mutual",
    "native",
    "nature",
    "nearby",
    "never",
    "newest",
    "noble",
    "notice",
    "number",
    "object",
    "office",
    "often",
    "online",
    "openly",
    "option",
    "orange",
    "origin",
    "output",
    "oxygen",
    "packet",
    "paper",
    "parent",
    "party",
    "people",
    "period",
    "phone",
    "planet",
    "player",
    "please",
    "policy",
    "pretty",
    "pride",
    "primary",
    "private",
    "problem",
    "process",
    "profit",
    "proper",
    "public",
    "puzzle",
    "quick",
    "quiet",
    "random",
    "rather",
    "record",
    "reduce",
    "region",
    "remove",
    "repair",
    "repeat",
    "report",
    "rescue",
    "result",
    "return",
    "reveal",
    "review",
    "safety",
    "sample",
    "screen",
    "secure",
    "select",
    "server",
    "shadow",
    "signal",
    "simple",
    "single",
    "skill",
    "smooth",
    "social",
    "socket",
    "solid",
    "source",
    "space",
    "spare",
    "stable",
    "status",
    "steady",
    "street",
    "submit",
    "sudden",
    "summer",
    "system",
    "target",
    "tenant",
    "thread",
    "thrive",
    "ticket",
    "timely",
    "today",
    "topic",
    "total",
    "touch",
    "travel",
    "treat",
    "unique",
    "update",
    "useful",
    "usual",
    "valid",
    "value",
    "vector",
    "verify",
    "version",
    "victory",
    "visual",
    "volume",
    "wander",
    "wealth",
    "weapon",
    "window",
    "winner",
    "within",
    "yellow",
    "zeal",
]


@dataclass(frozen=True)
class GenerateOptions:
    mode: str = "password"  # "password" | "passphrase"
    length: int = 20
    lower: bool = True
    upper: bool = True
    digits: bool = True
    symbols: bool = True
    avoid_ambiguous: bool = True
    exclude: str = ""
    min_classes: int = 0  # 0 = auto (typically 3 of 4 when available)

    # Passphrase-only options
    words: int = 4
    separator: str = "-"
    capitalize: bool = False
    add_number: bool = False


class GenerateError(ValueError):
    pass


def generate_password(opts: GenerateOptions) -> str:
    if opts.mode == "passphrase":
        return generate_passphrase(opts)

    if opts.length < 8:
        raise GenerateError("Length must be at least 8")

    pools: list[str] = []
    if opts.lower:
        pools.append(string.ascii_lowercase)
    if opts.upper:
        pools.append(string.ascii_uppercase)
    if opts.digits:
        pools.append(string.digits)
    if opts.symbols:
        pools.append(DEFAULT_SYMBOLS)

    if not pools:
        raise GenerateError("Select at least one character set")

    def _filter(pool: str) -> str:
        s = pool
        if opts.avoid_ambiguous:
            s = "".join(ch for ch in s if ch not in AMBIGUOUS)
        if opts.exclude:
            excluded = set(opts.exclude)
            s = "".join(ch for ch in s if ch not in excluded)
        return s

    pools = [_filter(p) for p in pools]
    if any(len(p) == 0 for p in pools):
        raise GenerateError("A selected character set became empty after filtering")

    all_chars = "".join(pools)
    if len(all_chars) == 0:
        raise GenerateError("No characters available after filtering/exclusions")

    # Ensure at least N distinct classes (auto: 3 if possible), then fill the rest.
    min_classes = opts.min_classes
    if min_classes <= 0:
        min_classes = 3 if len(pools) >= 3 else len(pools)
    if min_classes > len(pools):
        raise GenerateError(
            f"--min-classes ({min_classes}) cannot exceed enabled sets ({len(pools)})"
        )

    required_pools = (
        pools if min_classes == len(pools) else secrets.SystemRandom().sample(pools, k=min_classes)
    )
    chars = [secrets.choice(p) for p in required_pools]
    chars.extend(secrets.choice(all_chars) for _ in range(opts.length - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def generate_passphrase(opts: GenerateOptions) -> str:
    if opts.words < 3:
        raise GenerateError("Passphrase must use at least 3 words")
    if not opts.separator:
        raise GenerateError("Separator cannot be empty")
    if len(PASSPHRASE_WORDS) < 64:
        raise GenerateError("Passphrase word list is unexpectedly small")

    words = [secrets.choice(PASSPHRASE_WORDS) for _ in range(opts.words)]
    if opts.capitalize:
        words = [w[:1].upper() + w[1:] for w in words]

    phrase = opts.separator.join(words)
    if opts.add_number:
        phrase = phrase + opts.separator + str(secrets.randbelow(10))
    return phrase

