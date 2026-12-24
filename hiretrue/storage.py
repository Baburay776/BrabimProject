"""Small helpers for reading and writing files and strict JSON."""
import json
import os
from pathlib import Path

from .errors import HireTrueError


def write_new(path, data: bytes) -> None:
    """Create a file, refusing to overwrite one (that could destroy a key)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    # O_EXCL makes "check it is absent, then create it" one atomic action.
    # Mode 0600 means owner-only on Linux; Windows uses the folder's permissions.
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        descriptor = os.open(path, flags, 0o600)
    except FileExistsError:
        raise HireTrueError("FILE_EXISTS", f"{path} already exists; not overwriting it") from None
    with os.fdopen(descriptor, "wb") as file:
        file.write(data)


def replace_file(path, data: bytes) -> None:
    """Swap in new contents in one move, so readers never see half a file."""
    path = Path(path)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_bytes(data)
    os.replace(temporary, path)


def read_file(path) -> bytes:
    try:
        return Path(path).read_bytes()
    except OSError as error:
        raise HireTrueError("FILE_UNREADABLE", f"cannot read {path}: {error.strerror}") from None


def _no_duplicate_keys(pairs):
    # Two "salary" entries could make two programs read two different contracts.
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _reject_number(text):
    raise ValueError(f"number not allowed: {text}")


def parse_json(data: bytes, floats_as_text: bool = False) -> dict:
    """Parse a JSON object, rejecting anything with an ambiguous meaning."""
    try:
        value = json.loads(
            data.decode("utf-8-sig"),  # Notepad and PowerShell may add a BOM
            object_pairs_hook=_no_duplicate_keys,
            parse_float=str if floats_as_text else _reject_number,
            parse_constant=_reject_number,
        )
    except (ValueError, RecursionError) as error:
        raise HireTrueError("BAD_FORMAT", f"not valid HireTrue JSON: {error}") from None
    if not isinstance(value, dict):
        raise HireTrueError("BAD_FORMAT", "expected a JSON object")
    return value


def pretty_json(value: dict) -> bytes:
    """Readable JSON for saving. Signatures use canonical_bytes instead."""
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")


def canonical_bytes(value) -> bytes:
    """The single byte format we sign: sorted keys, no spaces, UTF-8."""
    _reject_floats(value)
    try:
        text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return text.encode("utf-8")
    except (TypeError, ValueError) as error:
        raise HireTrueError("BAD_FORMAT", f"cannot encode value: {error}") from None


def _reject_floats(value) -> None:
    if isinstance(value, float):
        raise HireTrueError("BAD_FORMAT", "floats are not allowed; use whole minor units")
    if isinstance(value, dict):
        for item in value.values():
            _reject_floats(item)
    if isinstance(value, (list, tuple)):
        for item in value:
            _reject_floats(item)
