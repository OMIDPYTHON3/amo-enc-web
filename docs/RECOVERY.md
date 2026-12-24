# Recovery guide

`amo-enc-web` is designed so that an interruption never silently destroys the only copy
of a file. Encryption is: write a temp container → fsync → verify every chunk → atomic
rename → unlink original. Decryption is: write a temp plaintext → fsync → verify SHA-256
→ atomic rename → unlink container. This document explains the states a crash can leave
behind and how to recover from each.

## Temp file naming

| Leftover | Written by | Source still on disk? |
|---|---|---|
| `name.ext.amo-tmp` (or `.amo-tmp.N`) | encryption | normally yes — `name.ext` |
| `name.ext.dec-tmp` (or `.dec-tmp.N`) | decryption | normally yes — `name.ext.amo` is still there (plus `name.ext.dec-tmp` is plaintext) |

The `.N` suffix (`1`, `2`, …) is a collision fallback: existing temp files are never
reused or overwritten, so a retry while a stale leftover exists uses the next free name.

> **Important:** `.dec-tmp` files are **plaintext** on disk. Clean them promptly after a
> failed decryption or crash.

## What a crash leaves behind

Encryption (`encrypt_file`), in order:

1. Temp container is created and chunks are written. Crash here → original `name.ext`
   and leftover `name.ext.amo-tmp`. **The original is intact.** Action: delete the
   leftover and retry encryption, or just delete the leftover (it is incomplete and
   unreadable).
2. Temp file is fsynced, then verified by decrypting every chunk and comparing SHA-256.
   Crash during verification → same as (1); original intact.
3. Temp file is atomically renamed to `name.ext.amo`. Crash here → both `name.ext` and a
   complete, valid `name.ext.amo` exist. **Decrypting is refused because the destination
   exists, and encrypting is refused because the container exists.** Action: compare the
   two (e.g. open `.amo` in the viewer, or decrypt it to another location tool-free is not
   available) and delete the redundant one — if the `.amo` is good, remove `name.ext`;
   if you want to keep the plaintext, remove `name.ext.amo`.
4. Original `name.ext` is unlinked. Done.

Verification happens on step 2, and step 3 only renames after success, so a crash cannot
leave a *partial* `.amo` under the final name. A `.amo` that exists is complete unless the
filesystem itself loses data (power loss without barriers, hardware failure), in which
case the header or a chunk tag fails authentication and the viewer returns an error.

Decryption (`decrypt_file`), in order:

1. Header/key checked and chunk 0 authenticated before creating anything. Failure →
   nothing written.
2. Temp plaintext `name.ext.dec-tmp` is written chunk by chunk. Crash here → `.amo`
   source intact plus a partial `.dec-tmp`. Action: delete the `.dec-tmp` and retry.
3. Temp plaintext fsynced and SHA-256 verified. Crash here → `.amo` intact and a
   complete `.dec-tmp`. Action: delete `.dec-tmp` and retry, or rename it to `name.ext`
   yourself if you accept it.
4. Renamed to `name.ext` (refusing to overwrite any existing file). Crash here → both
   `name.ext` and `name.ext.amo`. Action: remove whichever copy you do not need.
5. `.amo` unlinked. Done.

Any *error* (not a crash) inside the app removes its own temp file before returning, and
a failed decryption job leaves the `.amo` and any pre-existing `.amo` destination untouched.

## Using the Recovery page / API

The **Recovery** page in the web UI (and `GET /api/recovery`) scans all allowed roots
recursively (never following symlinks) for names matching the temp patterns above. Each
item shows its root, relative path, size, modification time, kind (`encrypt`/`decrypt`)
and target name (`name.ext`).

- **Remove selected** or **Remove all** calls `POST /api/recovery/cleanup` with
  `{ "root": <index> }` (all leftovers in that root) or
  `{ "root": <index>, "paths": ["sub/a.txt.amo-tmp", ...] }`.
- Cleanup refuses any path that is not an exact temp-suffix file, returning `400`
  `refusing to remove non-temporary file: <path>`. Paths outside the root or touching a
  symlink are rejected with `403`. Real files and valid `.amo` containers are never
  removed by Recovery.
- Response: `{ "ok": true, "removed": <count> }`.
- Deleting leftovers is always explicit — nothing is auto-deleted at startup, because
  automatic cleanup after an unexpected failure could delete data a user wanted to
  inspect (for example a complete `.dec-tmp` from step 3 above).

The Dashboard `incomplete` stat counts leftovers; `GET /api/stats` performs a live
recursive scan of every allowed root each time it is called.

## Manual recovery recipes

Run these on the server (paths relative to an allowed root). Stop the server first if
you are unsure which files are in use.

**Find leftovers by hand**

```sh
find /srv/files \( -name '*.amo-tmp' -o -name '*.amo-tmp.*' \
                 -o -name '*.dec-tmp' -o -name '*.dec-tmp.*' \) -type f -ls
```

**Interrupted encryption (original present, `.amo-tmp` present)**

```sh
# The original is authoritative; the temp container is useless.
rm -f 'movie.mkv.amo-tmp'
# Then re-run Encrypt from the UI, or leave the file plaintext.
```

**Interrupted decryption (`.amo` present, `.dec-tmp` present)**

```sh
# Prefer removing the partial plaintext and re-running Decrypt from the UI,
# so the SHA-256 is verified by the app.
rm -f 'movie.mkv.dec-tmp'
```

**Both plaintext and `.amo` exist after a crash between rename and unlink**

- If the `.amo` opens and plays correctly in the viewer: the encryption finished; delete
  the plaintext copy (`rm 'movie.mkv'`).
- If you want to keep plaintext: delete the container (`rm 'movie.mkv.amo'`).

**Do not** blindly delete `.amo` files whose extension looks odd until you have checked
they are valid containers (a `.amo` file starts with the bytes `AMOENC1\0`):

```sh
head -c 8 movie.mkv.amo | xxd
```

## Testing a container without the UI

The container header is JSON; you can inspect it with standard tools:

```sh
# skip 8-byte magic + 4-byte length
dd if=movie.mkv.amo bs=1 skip=12 count=$(od -An -tu4 -j8 -N4 movie.mkv.amo | tr -d ' ') 2>/dev/null | jq .
```

If the header parses and the file opens in the viewer, chunk 0 authenticated. Seeking to
the end exercises the last chunk; a full download exercises and SHA-256-verifies every
byte.

## Backups and disaster scenarios

- **Back up `config.toml` together with your master password.** The file contains the
  KDF salt and parameters used to derive the master key from the password. Without the
  original `config.toml`, containers cannot be decrypted (the KDF salt in the header is
  informational; the server derives the master key from `config.toml`).
- **Re-running `--setup`** generates a new random KDF salt and rewrites `config.toml`.
  Existing `.amo` files encrypted under the old config become unreadable. Decrypt what you
  need first, or keep a copy of the old `config.toml` and restore it when you need those
  files.
- **Lost master password**: there is no recovery key or back door. Files are
  unrecoverable.
- **Corrupted container** (bit rot, bad sector): authentication will fail for the
  affected header or chunk (HTTP `422`; if the corruption is in a later chunk the stream
  aborts at that chunk). The rest of the disk and other files are unaffected. Restore
  from backup if available.
- **Corrupted KDF salt / verifier in `config.toml`**: restore `config.toml` from backup.
  The SQLite database only stores metadata/activity and can be deleted and rebuilt; it
  is not needed for decryption.
- **Database loss** (`<data>/amo-enc-web.sqlite`): harmless for file contents. The store
  is recreated on next start; listings and stats are computed from the filesystem, not
  from the database.

## Verification checklist after recovery

1. Recovery page shows no leftovers (or only ones you intentionally keep).
2. Files page lists the file under its expected name/kind (`plain` or `encrypted`).
3. For encrypted media: open it, seek near the end, and download it once to ensure every
   chunk authenticates and the full SHA-256 matches (the download verifies each chunk as
   it streams; decryption jobs verify the SHA-256 explicitly).
