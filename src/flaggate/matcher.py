"""Fuzzy matching and semantic flag suggestion engine (zero external deps)."""

from __future__ import annotations

from difflib import SequenceMatcher
from typing import Iterable, List, Optional, Tuple


def _norm(s: str) -> str:
    return s.lstrip("-/").lower().replace("_", "-")


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur.append(min(cur[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = cur
    return prev[-1]


# Lightweight semantic synonyms for super-helpful fix suggestions when edit distance is high
SEMANTIC_HINTS = {
    "shallow": ("depth",),
    "quiet": ("silent", "quiet"),
    "silent": ("quiet", "silent"),
    "port": ("p", "publish", "port"),
    "background": ("detach", "d"),
    "auto-remove": ("rm",),
    "force-safe": ("force-with-lease",),
    "draft-mode": ("draft",),
    "output-file": ("output", "o"),
    "files-only": ("name-only",),
    "compact": ("oneline", "short", "s"),
    "decompress": ("extract", "x", "z"),
    "extract-all": ("extract", "x"),
    "recursive": ("r", "recurse"),
    "overwrite": ("y", "force", "f"),
    "method": ("request", "X"),
    "identity": ("i",),
    "dryrun": ("dry-run", "n"),
    "no-layers": ("no-cache",),
}


def suggest_flags(
    bad_flag: str,
    valid_flags: Iterable[str],
    limit: int = 3,
) -> List[str]:
    """Rank up to `limit` closest valid CLI flags for an invalid flag."""
    candidates = sorted(set(valid_flags))
    if not candidates:
        return []

    bn = _norm(bad_flag)
    bad_words = set(w for w in bn.split("-") if w)
    scored: List[Tuple[float, str]] = []

    syn_targets = set(SEMANTIC_HINTS.get(bn, ()))

    for cand in candidates:
        cn = _norm(cand)
        if not cn:
            continue
        # Don't suggest unrelated single-letter flags unless exact semantic/case hit
        if len(cn) == 1 and len(bn) > 1 and cn not in syn_targets:
            if bad_flag.startswith("--") or bn != cn:
                continue

        ratio = SequenceMatcher(None, bn, cn).ratio()
        dist = _levenshtein(bn, cn)
        cand_words = set(w for w in cn.split("-") if w)
        overlap = len(bad_words & cand_words) / max(1, len(bad_words | cand_words)) if bad_words and cand_words else 0.0

        score = ratio * 0.55 + overlap * 0.35
        if cn.startswith(bn) or bn.startswith(cn):
            score += 0.18
        if dist <= 2 and max(len(bn), len(cn)) >= 4:
            score += 0.25
        if cn in syn_targets:
            score += 0.65
        # Case swap hint (`-p` vs `-P`)
        if bad_flag.lstrip("-").lower() == cand.lstrip("-").lower() and bad_flag != cand:
            score += 0.85

        if score >= 0.42:
            scored.append((score, cand))

    scored.sort(key=lambda item: (-item[0], len(item[1]), item[1]))
    return [cand for _, cand in scored[:limit]]


def suggest_subcommands(
    bad_subcmd: str,
    valid_subcommands: Iterable[str],
    limit: int = 3,
) -> List[str]:
    """Rank closest valid subcommands for a likely typo/hallucination."""
    return suggest_flags(bad_subcmd, valid_subcommands, limit=limit)


def best_flag_match(bad_flag: str, valid_flags: Iterable[str]) -> Optional[str]:
    matches = suggest_flags(bad_flag, valid_flags, limit=1)
    return matches[0] if matches else None
