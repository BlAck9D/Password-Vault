from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class StrengthReport:
    score: int  # 0..4
    guesses: int | None
    warning: str | None
    suggestions: list[str]


class StrengthError(RuntimeError):
    pass


def check_strength(password: str) -> StrengthReport:
    if not isinstance(password, str) or not password:
        raise StrengthError("Password must be a non-empty string")

    try:
        from zxcvbn import zxcvbn  # type: ignore
    except Exception as e:  # pragma: no cover
        raise StrengthError(
            "Missing dependency 'zxcvbn'. Install it with: python -m pip install zxcvbn"
        ) from e

    res = zxcvbn(password)
    score = int(res.get("score", 0))

    guesses_val = res.get("guesses")
    guesses = int(guesses_val) if isinstance(guesses_val, (int, float)) else None

    feedback = res.get("feedback") or {}
    warning = feedback.get("warning")
    if not isinstance(warning, str) or not warning.strip():
        warning = None

    suggestions_raw = feedback.get("suggestions")
    suggestions: list[str] = []
    if isinstance(suggestions_raw, list):
        for s in suggestions_raw:
            if isinstance(s, str) and s.strip():
                suggestions.append(s.strip())

    if len(password) < 12:
        suggestions.insert(0, "Use 12+ characters; longer is usually much stronger.")

    return StrengthReport(score=score, guesses=guesses, warning=warning, suggestions=suggestions)

