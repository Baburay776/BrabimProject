"""Compare the contract a worker accepted with one they are shown later."""
import json
from dataclasses import dataclass

from .offers import check_signatures
from .storage import canonical_bytes


@dataclass
class Difference:
    kind: str  # "changed", "added" or "removed"
    term: str
    old: object = None
    new: object = None

    def __str__(self):
        # json.dumps escapes control characters hidden in an untrusted contract.
        old, new = json.dumps(self.old), json.dumps(self.new)
        detail = {"changed": f"{old} -> {new}", "added": f"(not in original) -> {new}",
                  "removed": f"{old} -> (missing)"}[self.kind]
        return f"{self.kind.upper():8} {self.term}: {detail}"


def compare_contracts(original, later: dict, trust, now=None):
    """Return (differences, warnings). Raises if the original cannot be trusted."""
    warnings = check_signatures(original, trust, 3, now, allow_lapsed=True)
    if set(later) == {"offer", "signatures"} and isinstance(later["offer"], dict):
        later = later["offer"]  # a signed file was given; compare its terms
    return find_differences(original["offer"], later), warnings


def find_differences(original: dict, later: dict) -> list:
    old, new = _flatten(original), _flatten(later)
    differences = []
    for path in sorted(old.keys() | new.keys()):
        term = ascii(".".join(path))[1:-1]
        if path not in new:
            differences.append(Difference("removed", term, old=old[path]))
        elif path not in old:
            differences.append(Difference("added", term, new=new[path]))
        # Compare bytes, because Python treats 1 and True as equal.
        elif canonical_bytes(old[path]) != canonical_bytes(new[path]):
            differences.append(Difference("changed", term, old[path], new[path]))
    return differences


def _flatten(value: dict, prefix=()) -> dict:
    """Turn nested terms into {("other_terms", "housing"): "free"}."""
    result = {}
    for key, item in value.items():
        path = (*prefix, key)
        if isinstance(item, dict) and item:
            result.update(_flatten(item, path))
        elif not (path == ("other_terms",) and item == {}):  # "no extra terms" is not a term
            result[path] = item
    return result
