"""Shared safeguards for supervised binary model training splits."""
from __future__ import annotations

from collections.abc import Mapping, Sequence


def validate_binary_splits(
    splits: Mapping[str, Sequence[object]], *, min_per_class: int = 2
) -> dict[str, dict[int, int]]:
    """Fail closed when any split is empty, malformed, or lacks either class."""
    if not isinstance(min_per_class, int) or isinstance(min_per_class, bool) or min_per_class < 1:
        raise ValueError("min_per_class must be a positive integer")
    if not splits:
        raise ValueError("at least one named split is required")
    validated: dict[str, dict[int, int]] = {}
    for name, values in splits.items():
        if not isinstance(name, str) or not name.strip():
            raise ValueError("split names must be non-empty strings")
        counts = {0: 0, 1: 0}
        try:
            iterator = iter(values)
        except TypeError as exc:
            raise ValueError(f"{name} split must be iterable") from exc
        for value in iterator:
            # Accept Python/numpy integer labels while rejecting bools and coercions
            # such as 0.5 -> 0 or "1" -> 1.
            if isinstance(value, bool) or not hasattr(value, "__index__"):
                raise ValueError(f"{name} split contains a non-integer binary label")
            label = int(value)
            if label not in counts:
                raise ValueError(f"{name} split contains unsupported label {label}")
            counts[label] += 1
        if any(count < min_per_class for count in counts.values()):
            raise ValueError(
                f"{name} split must contain at least {min_per_class} examples of each class; got {counts}"
            )
        validated[name] = counts
    return validated
