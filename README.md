# Chronicle Integrity

A small, offline command-line tool for people who keep long-running story,
roleplay, or other event-driven records. It checks that a pair of snapshots and
two event logs describe the same checkpoint, and that a newer archive did not
silently rewrite an older history. It does not interpret the story.

Use Python 3.10 or newer. No runtime dependencies, account, or network required.

## Try it

From this repository's root:

```sh
python -m chronicle_integrity verify examples/previous
python -m chronicle_integrity verify examples/current
python -m chronicle_integrity compare examples/previous examples/current
python -m unittest discover -s tests -v
```

The fixtures are entirely fictional. To install the command in a Python
environment with compatible build tools, run `python -m pip install .` and use
`chronicle-integrity` in place of `python -m chronicle_integrity`. Local builds
use setuptools; running from source does not need pip or setuptools.

## Check your own checkpoint

1. Copy your exported data into a **local** directory. Use the format below, or
   write a converter for your export. The tool does not import existing
   application formats automatically.
2. Create and review a manifest. For the default layout:
   ```sh
   python -m chronicle_integrity seal checkpoint > manifest.new.json
   ```
   Only after a successful exit, move the generated file to
   `checkpoint/manifest.json`. Generate it outside the destination first:
   shell redirection can truncate an existing file before a command runs.
3. Run `python -m chronicle_integrity verify checkpoint`. Keep a trusted copy
   in another directory. When saving again, append events, create paired
   snapshots using a new checkpoint ID, and generate a manifest for the new
   directory.
4. Run `python -m chronicle_integrity compare checkpoint checkpoint-next`
   before replacing your trusted backup. Both archives are verified; the two
   older logs must be exact byte prefixes of their successors.

The program does not edit, migrate, upload, or repair archives. `seal` writes
only to standard output. Exit codes: `0` success, `1` invalid/unreadable data,
`2` command-line usage error. Error messages report roles and line numbers,
not event payloads, snapshot state, identifiers, or paths from the archive.

## Format: version 1

Default layout for `seal` and the examples:

```text
checkpoint/
  manifest.json
  public/events.jsonl
  public/snapshot.json
  private/events.jsonl
  private/snapshot.json
```

All files must be UTF-8 JSON (or one JSON object per line for JSONL), without a
BOM or duplicate keys. JSONL may use LF or CRLF. Each event line must end in a
newline. An empty stream is a zero-byte file. Identifiers are 1–128 characters:
an ASCII letter or digit, then any ASCII letters, digits, dots, underscores,
hyphens or colons. Sequences are positive integers up to 9,007,199,254,740,991,
strictly increasing within each log; gaps are allowed.

An event has an `id`, a `seq`, and an optional JSON `payload`:

```jsonl
{"id":"note-3","seq":3,"payload":{"summary":"A paper lantern was lit."}}
```

The private log is the reference stream. Every public event must have the same
ID and sequence as a private event; it may have different or omitted payload.
The check compares identity, **not** whether a payload is safe for another
reader. It is not a redactor.

A snapshot is a single object. Both snapshots must agree on `schema`,
`archive_id`, `checkpoint_id` and `through_seq`, and declare their respective
`visibility`. The optional `state` can be any JSON value:

```json
{
  "schema": 1,
  "archive_id": "lantern-log",
  "checkpoint_id": "evening",
  "through_seq": 3,
  "visibility": "public",
  "state": {"lights_lit": 1}
}
```

`through_seq` is the private log's last sequence, or `0` for an empty private
stream. The public stream can end earlier. A manifest is one JSON object with
the same four header fields and a `files` object. The four file roles are
`public_log`, `private_log`, `public_snapshot`, and `private_snapshot`. Each
entry has a `path` (a relative slash-separated portable path inside the
archive) and a lowercase `sha256` digest of the complete file bytes. See the
[example manifest](examples/current/manifest.json) for exact structure.
`verify` supports alternative member paths in a manifest; `seal` uses the
default layout.

A comparison requires equal archive IDs and no backward movement of the
sequence. Unchanged checkpoints can be compared; changed file contents require
a new checkpoint ID. Snapshots may evolve; the tool does not prove that a
snapshot's state follows from its event payloads. Keep the earlier archive
unchanged and do not reformat its event lines or convert line endings. Review
the repository's `.gitattributes`: it keeps the checksummed sample files
byte-for-byte on Git checkout, even with automatic CRLF conversion.
Re-sealing altered history
may pass standalone verification, but will not pass comparison to a trusted
earlier copy.

## Privacy and limitations

- “Public” and “private” are local stream roles, not publication settings.
  Keep private logs, snapshots, and their manifest local and share only a
  separate, reviewed export. The tool cannot check a redaction or grant access
  rights.
- SHA-256 checks for byte differences against a trusted manifest. It is not
  encryption, a signature, a proof of origin, or a timestamping service.
- Paths with traversal, symbolic links, and non-regular files are rejected.
  Where supported, POSIX reads open directory components without following
  symlinks. On other systems the portable checks assume no concurrent hostile
  reconfiguration. Run checks against a stable archive, owned by you; do not
  verify while a writer is updating it.
- Version 1 checks complete, local archives. Limits: 64 KiB for the manifest,
  4 MiB per snapshot, and 32 MiB/100,000 events per log, at most 256 KiB per
  event. Logs are held in memory, including both copies during comparison.
  Rotation, signing, merging, encryption and ZIP extraction are out of scope.

## Contributing

Reproduce a problem using synthetic data and include the command and expected
exit status. Never attach actual private logs, manifests, or snapshots. Keep
the CLI dependency-free and add a test for observable behavior changes.
