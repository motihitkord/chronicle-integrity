"""Portable archive contract. The only side effect is reading named files."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO

SCHEMA = 1
MANIFEST = "manifest.json"
DEFAULT_FILES = {
    "public_log": "public/events.jsonl",
    "private_log": "private/events.jsonl",
    "public_snapshot": "public/snapshot.json",
    "private_snapshot": "private/snapshot.json",
}
LIMITS = {
    "manifest": 64 * 1024,
    "public_log": 32 * 1024 * 1024,
    "private_log": 32 * 1024 * 1024,
    "public_snapshot": 4 * 1024 * 1024,
    "private_snapshot": 4 * 1024 * 1024,
}
MAX_RECORD_BYTES = 256 * 1024
MAX_EVENTS = 100_000
MAX_SEQ = 2**53 - 1
PORTABLE_PART = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}", re.ASCII)
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", re.ASCII)
SHA = re.compile(r"[0-9a-f]{64}", re.ASCII)
RESERVED = {
    "con", "prn", "aux", "nul",
    *(f"com{n}" for n in range(1, 10)),
    *(f"lpt{n}" for n in range(1, 10)),
}


class ArchiveError(Exception):
    """A local archive, format, or integrity check failed."""


def _fail(label: str, reason: str) -> None:
    # Labels are internal constants or line numbers, never data from the archive.
    raise ArchiveError(f"{label}: {reason}")


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _nonfinite(_: str) -> None:
    raise ValueError("non-finite JSON number")


def _float(value: str) -> float:
    result = float(value)
    if not (-float("inf") < result < float("inf")):
        raise ValueError("non-finite JSON number")
    return result


def _object(raw: bytes, label: str) -> dict[str, Any]:
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                           parse_constant=_nonfinite, parse_float=_float)
    except (ValueError, RecursionError):
        _fail(label, "invalid UTF-8 JSON, duplicate key or non-finite number")
    if not isinstance(value, dict):
        _fail(label, "expected an object")
    return value


def _keys(obj: dict[str, Any], required: set[str], optional: set[str], label: str) -> None:
    if not required <= obj.keys() <= required | optional:
        _fail(label, "missing or unexpected fields")


def _identifier(value: object, label: str) -> str:
    if not isinstance(value, str) or ID.fullmatch(value) is None:
        _fail(label, "invalid identifier")
    return value


def _seq(value: object, label: str, *, genesis: bool = False) -> int:
    if type(value) is not int or not (0 if genesis else 1) <= value <= MAX_SEQ:
        _fail(label, "sequence must be a bounded integer")
    return value


def _parts(value: object, label: str) -> tuple[str, ...]:
    if not isinstance(value, str) or len(value) > 480:
        _fail(label, "invalid relative path")
    parts = tuple(value.split("/"))
    if len(parts) > 8 or any(
        PORTABLE_PART.fullmatch(part) is None or part.endswith(".")
        or part.split(".")[0].lower() in RESERVED for part in parts
    ):
        _fail(label, "path must use portable relative components without traversal")
    return parts


def _reparse(info: os.stat_result) -> bool:
    return bool(getattr(info, "st_file_attributes", 0) &
                getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


def _from_file(stream: BinaryIO, label: str) -> tuple[bytes, tuple[int, int] | None]:
    info = os.fstat(stream.fileno())
    if not stat.S_ISREG(info.st_mode):
        _fail(label, "expected a regular file")
    if info.st_size > LIMITS[label]:
        _fail(label, "file exceeds the size limit")
    data = stream.read(LIMITS[label] + 1)
    after = os.fstat(stream.fileno())
    if len(data) > LIMITS[label]:
        _fail(label, "file exceeds the size limit")
    if (info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (
        after.st_size, after.st_mtime_ns, after.st_ctime_ns
    ) or len(data) != after.st_size:
        _fail(label, "file changed while reading; stop archive writes and retry")
    identity = (info.st_dev, info.st_ino) if info.st_ino else None
    return data, identity


def _read_posix(root: Path, parts: tuple[str, ...], label: str) -> tuple[bytes, tuple[int, int] | None]:
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    # Walk from the filesystem root. None of the components may be swapped for a
    # symlink during the walk. O_NONBLOCK avoids waiting on a named pipe.
    parent = os.open(root.anchor, directory_flags)
    try:
        for part in (*root.parts[1:], *parts[:-1]):
            child = os.open(part, directory_flags, dir_fd=parent)
            os.close(parent)
            parent = child
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            return _from_file(stream, label)
    finally:
        os.close(parent)


def _read_portable(root: Path, parts: tuple[str, ...], label: str) -> tuple[bytes, tuple[int, int] | None]:
    parent = root
    for index, part in enumerate(parts):
        parent = parent / part
        info = parent.lstat()
        if stat.S_ISLNK(info.st_mode) or _reparse(info):
            _fail(label, "links and reparse points are not allowed")
        expected = stat.S_ISREG if index == len(parts) - 1 else stat.S_ISDIR
        if not expected(info.st_mode):
            _fail(label, "unsupported member type")
    if not parent.resolve(strict=True).is_relative_to(root):
        _fail(label, "member is outside the archive directory")
    with parent.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        if not os.path.samestat(info, opened):
            _fail(label, "file changed while opening")
        return _from_file(stream, label)


def _read(root: Path, parts: tuple[str, ...], label: str) -> tuple[bytes, tuple[int, int] | None]:
    try:
        if (os.name == "posix" and os.open in os.supports_dir_fd
                and all(hasattr(os, key) for key in ("O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK"))):
            return _read_posix(root, parts, label)
        return _read_portable(root, parts, label)
    except (OSError, RuntimeError, ValueError):
        _fail(label, "cannot open a regular file inside the archive directory")


def _root(path: Path) -> Path:
    try:
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or _reparse(info):
            _fail("archive", "expected a directory, not a link")
        return path.resolve(strict=True)
    except (OSError, RuntimeError, ValueError):
        _fail("archive", "cannot open archive directory")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


HEADER_KEYS = {"schema", "archive_id", "checkpoint_id", "through_seq"}


@dataclass(frozen=True)
class Header:
    archive_id: str
    checkpoint_id: str
    through_seq: int


def _header(obj: dict[str, Any], label: str) -> Header:
    if type(obj["schema"]) is not int or obj["schema"] != SCHEMA:
        _fail(label, "expected schema 1")
    return Header(
        _identifier(obj["archive_id"], label),
        _identifier(obj["checkpoint_id"], label),
        _seq(obj["through_seq"], label, genesis=True),
    )


def _snapshot(data: bytes, visibility: str) -> Header:
    label = f"{visibility}_snapshot"
    obj = _object(data, label)
    _keys(obj, HEADER_KEYS | {"visibility"}, {"state"}, label)
    if obj["visibility"] != visibility:
        _fail(label, "snapshot visibility does not match its role")
    return _header(obj, label)


def _events(data: bytes, label: str) -> dict[int, str]:
    events: dict[int, str] = {}
    identifiers: set[str] = set()
    previous = 0
    start = 0
    line_no = 0
    while start < len(data):
        line_no += 1
        where = f"{label} line {line_no}"
        if line_no > MAX_EVENTS:
            _fail(label, "too many records")
        end = data.find(b"\n", start)
        if end < 0:
            _fail(where, "every event must end with a newline")
        if end - start > MAX_RECORD_BYTES:
            _fail(where, "record exceeds the size limit")
        obj = _object(data[start:end], where)
        _keys(obj, {"id", "seq"}, {"payload"}, where)
        seq = _seq(obj["seq"], where)
        event = _identifier(obj["id"], where)
        if event in identifiers:
            _fail(where, "duplicate event ID")
        if seq <= previous:
            _fail(where, "sequence is not strictly increasing")
        previous = seq
        identifiers.add(event)
        events[seq] = event
        start = end + 1
    return events


def _validate(files: dict[str, bytes]) -> Header:
    public = _snapshot(files["public_snapshot"], "public")
    private = _snapshot(files["private_snapshot"], "private")
    if public != private:
        _fail("snapshots", "archive ID, checkpoint ID or through-sequence differs")
    private_events = _events(files["private_log"], "private_log")
    public_events = _events(files["public_log"], "public_log")
    last_seq = next(reversed(private_events), 0)
    if last_seq != private.through_seq:
        _fail("private_log", "last sequence does not match the paired snapshots")
    for index, (seq, event) in enumerate(public_events.items(), start=1):
        if private_events.get(seq) != event:
            _fail(f"public_log line {index}", "event has no matching private sequence and ID")
    return public


def _member_data(
    root: Path, paths: dict[str, str], digests: dict[str, str] | None = None,
    reserved_identity: tuple[int, int] | None = None,
) -> dict[str, bytes]:
    normalized: set[str] = {MANIFEST.casefold()}
    identities = {reserved_identity} if reserved_identity is not None else set()
    files: dict[str, bytes] = {}
    for label, path in paths.items():
        parts = _parts(path, label)
        folded = PurePosixPath(*parts).as_posix().casefold()
        if folded in normalized:
            _fail(label, "member path repeats another role or the manifest")
        normalized.add(folded)
        data, identity = _read(root, parts, label)
        if identity is not None:
            if identity in identities:
                _fail(label, "member aliases another role or the manifest")
            identities.add(identity)
        if digests is not None and _sha(data) != digests[label]:
            _fail(label, "SHA-256 mismatch")
        files[label] = data
    return files


@dataclass(frozen=True)
class Bundle:
    header: Header
    files: dict[str, bytes]


def verify(path: Path) -> Bundle:
    """Validate manifest, the four checksums, roles, and log compatibility."""
    root = _root(path)
    raw, identity = _read(root, (MANIFEST,), "manifest")
    obj = _object(raw, "manifest")
    _keys(obj, HEADER_KEYS | {"files"}, set(), "manifest")
    expected = _header(obj, "manifest")
    desc = obj["files"]
    if not isinstance(desc, dict) or desc.keys() != DEFAULT_FILES.keys():
        _fail("manifest", "expected four named file roles")
    paths: dict[str, str] = {}
    digests: dict[str, str] = {}
    for label in DEFAULT_FILES:
        item = desc[label]
        if not isinstance(item, dict):
            _fail(label, "expected a manifest entry")
        _keys(item, {"path", "sha256"}, set(), label)
        if not isinstance(item["sha256"], str) or SHA.fullmatch(item["sha256"]) is None:
            _fail(label, "invalid SHA-256 field")
        paths[label], digests[label] = item["path"], item["sha256"]
    files = _member_data(root, paths, digests, identity)
    observed = _validate(files)
    if observed != expected:
        _fail("manifest", "header does not match the paired snapshots")
    return Bundle(observed, files)


def seal(path: Path) -> str:
    """Emit a manifest for the default layout after validating it; no file writes."""
    root = _root(path)
    files = _member_data(root, DEFAULT_FILES)
    header = _validate(files)
    return json.dumps({
        "schema": SCHEMA,
        "archive_id": header.archive_id,
        "checkpoint_id": header.checkpoint_id,
        "through_seq": header.through_seq,
        "files": {
            key: {"path": DEFAULT_FILES[key], "sha256": _sha(data)}
            for key, data in files.items()
        },
    }, indent=2) + "\n"


def compare(previous: Path, current: Path) -> None:
    """Verify both bundles, then test byte-for-byte append-only event history."""
    old = verify(previous)
    new = verify(current)
    if old.header.archive_id != new.header.archive_id:
        _fail("comparison", "archive IDs differ")
    if new.header.through_seq < old.header.through_seq:
        _fail("comparison", "checkpoint moves history backward")
    for label in ("public_log", "private_log"):
        if not new.files[label].startswith(old.files[label]):
            _fail(label, "current history does not preserve the previous byte prefix")
    if old.header.checkpoint_id == new.header.checkpoint_id and old.files != new.files:
        _fail("comparison", "changed data reuses the previous checkpoint ID")
