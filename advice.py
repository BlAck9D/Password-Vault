from __future__ import annotations

from dataclasses import dataclass

from sps.strength import StrengthReport, check_strength


@dataclass(frozen=True)
class Advice:
    title: str
    bullets: list[str]
    strength: StrengthReport


def advise_password(password: str) -> Advice:
    strength = check_strength(password)
    bullets: list[str] = []

    if strength.score <= 1:
        bullets.append("This looks weak. Prefer a long passphrase or a generated password.")
    if len(password) < 14:
        bullets.append("Increase length (14–20+ characters is a good default).")
    if password.lower() == password or password.upper() == password:
        bullets.append("Mix character types, or (better) use a longer passphrase.")
    if strength.warning:
        bullets.append(strength.warning)

    bullets.extend(strength.suggestions)

    # De-duplicate while preserving order
    seen: set[str] = set()
    deduped: list[str] = []
    for b in bullets:
        b = b.strip()
        if not b or b in seen:
            continue
        seen.add(b)
        deduped.append(b)

    title = "Password advice"
    if strength.score >= 3:
        title = "Looks strong (sanity-check)"

    return Advice(title=title, bullets=deduped, strength=strength)

