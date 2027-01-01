"""Integration tests run the real module entry point in fresh temporary archives."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class CLI(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.previous = shutil.copytree(ROOT / "examples" / "previous", self.dir / "previous")
        self.current = shutil.copytree(ROOT / "examples" / "current", self.dir / "current")

    def call(self, *args: object) -> subprocess.CompletedProcess[str]:
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        return subprocess.run(
            [sys.executable, "-m", "chronicle_integrity", *(str(a) for a in args)],
            cwd=ROOT, env=env, capture_output=True, text=True, check=False, timeout=10,
        )

    def read_json(self, path: Path) -> dict:
        return json.loads(path.read_text(encoding="utf-8"))

    def write_json(self, path: Path, data: dict) -> None:
        path.write_bytes((json.dumps(data, indent=2) + "\n").encode())

    def hash_member(self, archive: Path, role: str) -> None:
        path = archive / "manifest.json"
        manifest = self.read_json(path)
        member = manifest["files"][role]
        member["sha256"] = hashlib.sha256((archive / member["path"]).read_bytes()).hexdigest()
        self.write_json(path, manifest)

    def fail_check(self, *args: object, contains: str) -> subprocess.CompletedProcess[str]:
        result = self.call(*args)
        self.assertEqual(result.returncode, 1, result)
        self.assertEqual(result.stdout, "")
        self.assertIn(contains, result.stderr)
        self.assertNotIn(str(self.dir), result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        return result

    def test_verify_read_only(self) -> None:
        before = {p.relative_to(self.current): p.read_bytes()
                  for p in self.current.rglob("*") if p.is_file()}
        result = self.call("verify", self.current)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "Archive verified.\n")
        self.assertEqual(result.stderr, "")
        after = {p.relative_to(self.current): p.read_bytes()
                 for p in self.current.rglob("*") if p.is_file()}
        self.assertEqual(before, after)

    def test_seal_stdout_only(self) -> None:
        manifest = self.current / "manifest.json"
        original = manifest.read_bytes()
        manifest.unlink()
        result = self.call("seal", self.current)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.encode(), original)
        self.assertFalse(manifest.exists())
        self.assertNotIn("paper lantern", result.stdout)
        manifest.write_bytes(result.stdout.encode())
        self.assertEqual(self.call("verify", self.current).returncode, 0)

    def test_seal_invalid_archive_does_not_emit_manifest(self) -> None:
        (self.current / "public" / "events.jsonl").write_bytes(b'{}\n')
        self.fail_check("seal", self.current, contains="public_log line 1")

    def test_compare_append_success(self) -> None:
        result = self.call("compare", self.previous, self.current)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("append-only", result.stdout)

    def test_compare_same_checkpoint_success(self) -> None:
        result = self.call("compare", self.current, self.current)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_compare_private_edit_with_valid_manifest(self) -> None:
        p = self.current / "private" / "events.jsonl"
        p.write_bytes(p.read_bytes().replace(b"spare wick", b"spare match"))
        self.hash_member(self.current, "private_log")
        self.assertEqual(self.call("verify", self.current).returncode, 0)
        self.fail_check("compare", self.previous, self.current, contains="private_log: current history")

    def test_compare_public_edit_with_valid_manifest(self) -> None:
        p = self.current / "public" / "events.jsonl"
        p.write_bytes(p.read_bytes().replace(b"The cabinet opened", b"The cabinet shut"))
        self.hash_member(self.current, "public_log")
        self.fail_check("compare", self.previous, self.current, contains="public_log: current history")

    def test_compare_checkpoint_id_reuse(self) -> None:
        for path in (self.current / "manifest.json", self.current / "public" / "snapshot.json",
                     self.current / "private" / "snapshot.json"):
            data = self.read_json(path)
            data["checkpoint_id"] = "afternoon"
            self.write_json(path, data)
        self.hash_member(self.current, "public_snapshot")
        self.hash_member(self.current, "private_snapshot")
        self.fail_check("compare", self.previous, self.current, contains="reuses the previous checkpoint ID")

    def test_compare_rejects_wrong_archive(self) -> None:
        for path in (self.current / "manifest.json", self.current / "public" / "snapshot.json",
                     self.current / "private" / "snapshot.json"):
            data = self.read_json(path)
            data["archive_id"] = "another-log"
            self.write_json(path, data)
        self.hash_member(self.current, "public_snapshot")
        self.hash_member(self.current, "private_snapshot")
        self.fail_check("compare", self.previous, self.current, contains="archive IDs differ")

    def test_compare_rejects_rollback(self) -> None:
        self.fail_check("compare", self.current, self.previous, contains="moves history backward")

    def test_checksum_mismatch(self) -> None:
        p = self.current / "private" / "snapshot.json"
        p.write_bytes(p.read_bytes() + b" ")
        self.fail_check("verify", self.current, contains="private_snapshot: SHA-256 mismatch")

    def test_missing_member(self) -> None:
        (self.current / "private" / "events.jsonl").unlink()
        self.fail_check("verify", self.current, contains="private_log: cannot open")

    def test_missing_manifest(self) -> None:
        (self.current / "manifest.json").unlink()
        self.fail_check("verify", self.current, contains="manifest: cannot open")

    def test_duplicate_event_id(self) -> None:
        p = self.current / "private" / "events.jsonl"
        p.write_bytes(p.read_bytes().replace(b'"id": "note-4"', b'"id": "note-1"'))
        self.hash_member(self.current, "private_log")
        self.fail_check("verify", self.current, contains="private_log line 4: duplicate event ID")

    def test_out_of_order_sequence(self) -> None:
        p = self.current / "private" / "events.jsonl"
        p.write_bytes(p.read_bytes().replace(b'"seq": 4', b'"seq": 2'))
        self.hash_member(self.current, "private_log")
        self.fail_check("verify", self.current, contains="sequence is not strictly increasing")

    def test_bool_is_not_a_sequence(self) -> None:
        p = self.current / "private" / "events.jsonl"
        p.write_bytes(p.read_bytes().replace(b'"seq": 4', b'"seq": true'))
        self.hash_member(self.current, "private_log")
        self.fail_check("verify", self.current, contains="sequence must be a bounded integer")

    def test_missing_public_private_match(self) -> None:
        p = self.current / "public" / "events.jsonl"
        p.write_bytes(p.read_bytes().replace(b'"id": "note-3"', b'"id": "false-public-event"'))
        self.hash_member(self.current, "public_log")
        result = self.fail_check("verify", self.current, contains="no matching private sequence and ID")
        self.assertNotIn("false-public-event", result.stderr)

    def test_private_last_seq_matches_snapshot(self) -> None:
        p = self.current / "private" / "events.jsonl"
        p.write_bytes(p.read_bytes().replace(b'"seq": 4', b'"seq": 5'))
        self.hash_member(self.current, "private_log")
        self.fail_check("verify", self.current, contains="last sequence does not match")

    def test_snapshot_mismatch(self) -> None:
        p = self.current / "public" / "snapshot.json"
        obj = self.read_json(p)
        obj["checkpoint_id"] = "different"
        self.write_json(p, obj)
        self.hash_member(self.current, "public_snapshot")
        self.fail_check("verify", self.current, contains="snapshots: archive ID, checkpoint ID or through-sequence differs")

    def test_snapshot_visibility(self) -> None:
        p = self.current / "public" / "snapshot.json"
        obj = self.read_json(p)
        obj["visibility"] = "private"
        self.write_json(p, obj)
        self.hash_member(self.current, "public_snapshot")
        self.fail_check("verify", self.current, contains="snapshot visibility does not match")

    def test_manifest_header_mismatch(self) -> None:
        p = self.current / "manifest.json"
        obj = self.read_json(p)
        obj["checkpoint_id"] = "different"
        self.write_json(p, obj)
        self.fail_check("verify", self.current, contains="manifest: header does not match")

    def test_paths_fail_closed(self) -> None:
        p = self.current / "manifest.json"
        for path in ("../outside", "/outside", "private/../../outside",
                     "private\\events.jsonl", "C:/outside", "private//events.jsonl",
                     "private/COM1.txt", "private/file.", "private/./events.jsonl"):
            with self.subTest(path=path):
                obj = self.read_json(p)
                obj["files"]["private_log"]["path"] = path
                self.write_json(p, obj)
                result = self.fail_check("verify", self.current, contains="without traversal")
                self.assertNotIn(path, result.stderr)

    def test_file_symlink_rejected(self) -> None:
        member = self.current / "private" / "events.jsonl"
        elsewhere = self.dir / "outside.jsonl"
        member.rename(elsewhere)
        try:
            member.symlink_to(elsewhere)
        except (OSError, NotImplementedError) as error:
            self.skipTest(str(error))
        self.fail_check("verify", self.current, contains="private_log:")

    def test_directory_symlink_rejected(self) -> None:
        folder = self.current / "private"
        elsewhere = self.dir / "outside"
        folder.rename(elsewhere)
        try:
            folder.symlink_to(elsewhere, target_is_directory=True)
        except (OSError, NotImplementedError) as error:
            self.skipTest(str(error))
        self.fail_check("verify", self.current, contains="private_log:")

    def test_hard_link_cannot_alias_another_role(self) -> None:
        pub = self.current / "public" / "events.jsonl"
        priv = self.current / "private" / "events.jsonl"
        pub.unlink()
        try:
            os.link(priv, pub)
        except (OSError, NotImplementedError) as error:
            self.skipTest(str(error))
        self.hash_member(self.current, "public_log")
        self.fail_check("verify", self.current, contains="aliases another role")

    def test_distinct_paths_are_required(self) -> None:
        p = self.current / "manifest.json"
        obj = self.read_json(p)
        obj["files"]["private_log"] = obj["files"]["public_log"]
        self.write_json(p, obj)
        self.fail_check("verify", self.current, contains="member path repeats another role")

    def test_custom_portable_member_paths(self) -> None:
        p = self.current / "manifest.json"
        data = self.read_json(p)
        nested = self.current / "other_logs"
        nested.mkdir()
        (self.current / "public" / "events.jsonl").rename(nested / "reader-1.jsonl")
        data["files"]["public_log"]["path"] = "other_logs/reader-1.jsonl"
        self.write_json(p, data)
        result = self.call("verify", self.current)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_duplicate_json_keys_redacted(self) -> None:
        p = self.current / "private" / "events.jsonl"
        p.write_bytes(p.read_bytes().replace(b'"seq": 4', b'"seq": 4, "seq": 9'))
        self.hash_member(self.current, "private_log")
        result = self.fail_check("verify", self.current, contains="duplicate key")
        self.assertNotIn("offstage", result.stderr)

    def test_missing_linefeed(self) -> None:
        p = self.current / "private" / "events.jsonl"
        p.write_bytes(p.read_bytes().rstrip(b"\n"))
        self.hash_member(self.current, "private_log")
        self.fail_check("verify", self.current, contains="every event must end with a newline")

    def test_crlf_jsonl_is_supported(self) -> None:
        for label in ("public", "private"):
            p = self.current / label / "events.jsonl"
            p.write_bytes(p.read_bytes().replace(b"\n", b"\r\n"))
            self.hash_member(self.current, f"{label}_log")
        self.assertEqual(self.call("verify", self.current).returncode, 0)

    def test_non_utf8_and_nonfinite_are_rejected(self) -> None:
        p = self.current / "private" / "events.jsonl"
        last = p.read_bytes()
        for raw in (last.replace(b'"seq": 4', b'"seq": NaN'),
                    last.replace(b'"seq": 4', b'"seq": 1e50000'),
                    last.replace(b"offstage", b"\xff")):
            with self.subTest(content=raw[-50:]):
                p.write_bytes(raw)
                self.hash_member(self.current, "private_log")
                self.fail_check("verify", self.current, contains="invalid UTF-8 JSON")

    def test_empty_genesis(self) -> None:
        for label in ("public", "private"):
            (self.current / label / "events.jsonl").write_bytes(b"")
            p = self.current / label / "snapshot.json"
            data = self.read_json(p)
            data["through_seq"] = 0
            self.write_json(p, data)
        result = self.call("seal", self.current)
        self.assertEqual(result.returncode, 0, result.stderr)
        (self.current / "manifest.json").write_bytes(result.stdout.encode())
        self.assertEqual(self.call("verify", self.current).returncode, 0)

    def test_cli_usage_exit_code(self) -> None:
        result = self.call("compare", self.previous)
        self.assertEqual(result.returncode, 2, result.stderr)


if __name__ == "__main__":
    unittest.main()
