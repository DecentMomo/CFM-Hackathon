"""Small, dependency-free version comparison and range matching."""
from __future__ import annotations

import re
from itertools import zip_longest
from typing import Any


def parse_version(value: Any) -> tuple[tuple[int, ...], tuple[tuple[int, object], ...]]:
    text = str(value).strip().lower().lstrip("v")
    core, sep, pre = text.partition("-")
    numbers = tuple(int(x) for x in re.findall(r"\d+", core)) or (0,)
    prerelease = ()
    if sep:
        prerelease = tuple(
            (0, int(token)) if token.isdigit() else (1, token)
            for token in re.split(r"[._-]", pre) if token
        )
    return numbers, prerelease


def compare_versions(left: Any, right: Any) -> int:
    ln, lp = parse_version(left)
    rn, rp = parse_version(right)
    for a, b in zip_longest(ln, rn, fillvalue=0):
        if a != b:
            return -1 if a < b else 1
    if not lp and not rp:
        return 0
    if not lp:
        return 1
    if not rp:
        return -1
    for a, b in zip_longest(lp, rp, fillvalue=None):
        if a is None:
            return -1
        if b is None:
            return 1
        if a != b:
            return -1 if a < b else 1
    return 0


def version_in_range(version: Any, spec: dict[str, Any]) -> bool:
    if spec.get("min") is not None:
        cmp = compare_versions(version, spec["min"])
        if cmp < 0 or (cmp == 0 and not spec.get("include_min", True)):
            return False
    if spec.get("max") is not None:
        cmp = compare_versions(version, spec["max"])
        if cmp > 0 or (cmp == 0 and not spec.get("include_max", False)):
            return False
    return True


def version_in_ranges(version: Any, ranges: list[dict[str, Any]]) -> bool:
    return any(version_in_range(version, item) for item in ranges)
