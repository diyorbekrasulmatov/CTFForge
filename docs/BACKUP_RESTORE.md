# CTFForge Backup, Restore & Disaster Recovery Runbook

> **Vault Key Requirement:** Encrypted flags (`flags.value_encrypted`), secret settings (`settings.value_encrypted`), offline review scopes (`scopes.target_encrypted`), and mock AI provider credentials (`ai_providers.api_key_encrypted`) are encrypted with `MultiFernet` (`CTFFORGE_ENCRYPTION_KEYS`). Backup bundles intentionally **do NOT contain `.env` or encryption keys**. Store `CTFFORGE_ENCRYPTION_KEYS` separately in your password manager or offline vault.

---

## 1. Creating a Verified Backup (`scripts/backup.sh`)

### Local SQLite WAL (`dev-local`)
Uses Python's online `sqlite3.Connection.backup()` API (safe while WAL mode is active), verifies `PRAGMA integrity_check`, archives `data/blobs/` into `blobs.tar`, sets `0700`/`0600` permissions, and writes + verifies `SHA256SUMS.txt`:

```bash
./scripts/backup.sh \
  --output-dir /path/to/private-backups \
  --db-path data/ctfforge.db \
  --blobs-dir data/blobs
```

### PostgreSQL (`prod`)
Uses `pg_dump --format=custom --no-owner --no-privileges` via `CTFFORGE_PG_BACKUP_URL` (or standard `PGHOST`/`PGUSER`/`PGDATABASE`/`PGPASSFILE`) in the environment so database passwords never appear in process command lines (automatically strips SQLAlchemy's `+psycopg` scheme):

```bash
CTFFORGE_PG_BACKUP_URL="$CTFFORGE_DATABASE_URL" ./scripts/backup.sh \
  --output-dir /path/to/private-backups \
  --pg \
  --blobs-dir /var/lib/ctfforge/blobs
```

---

## 2. Verifying a Backup Before Restore

```bash
(cd /path/to/private-backups/ctfforge-backup-<timestamp> && sha256sum -c SHA256SUMS.txt)
```

---

## 3. Restoring a Backup (`scripts/restore.sh`)

`scripts/restore.sh` fails closed on:
- Missing or mismatched `SHA256SUMS.txt` (before touching the target directory).
- Non-empty target directory unless `--force-replace` is explicitly passed.
- Any symlink, hardlink, device node, or path-traversal entry inside `blobs.tar`.
- Failed SQLite `PRAGMA integrity_check` after copy.

### Rehearse restore into a clean directory (recommended first)
```bash
./scripts/restore.sh \
  --backup-dir /path/to/private-backups/ctfforge-backup-<timestamp> \
  --target-dir /tmp/ctfforge-restore-rehearsal
```

### Production SQLite replacement (stop server first)
```bash
./scripts/restore.sh \
  --backup-dir /path/to/private-backups/ctfforge-backup-<timestamp> \
  --target-dir data \
  --force-replace
```

### Production PostgreSQL restore
`scripts/restore.sh` restores `blobs/` and prints the exact `pg_restore` command to run against your target PostgreSQL database.

---

## 4. MultiFernet Key Rotation Procedure

1. Take a verified backup first (`scripts/backup.sh`).
2. Generate a new Fernet key (`python3 -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'`).
3. Prepend the new key to `CTFFORGE_ENCRYPTION_KEYS` (`NEW_KEY,OLD_KEY`) in `.env` (`0600`).
4. `VaultCipher` (`MultiFernet`) immediately encrypts new writes with `NEW_KEY` while transparently decrypting existing rows with `OLD_KEY`.
5. Keep `OLD_KEY` in `CTFFORGE_ENCRYPTION_KEYS` until all encrypted rows (`flags`, `settings`, `scopes`, `ai_providers`) are re-encrypted under `NEW_KEY`.

---

## 5. Rollback Procedure After a Failed Upgrade

1. Stop the CTFForge process / containers immediately.
2. Restore the pre-upgrade backup into a clean directory and verify integrity (`scripts/restore.sh`).
3. If rolling back an Alembic migration on a disposable/staging database:
   ```bash
   PYTHONPATH=backend backend/.venv/bin/python3 -B -m alembic -c backend/alembic.ini downgrade <previous_revision>
   ```
4. Never run destructive migrations on `data/ctfforge.db` without first creating and verifying a backup.

---

## 6. Upgrading from v0.1.0 to v0.2.0

v0.2.0 has no database migration, so the same data works with both versions.

1. Stop CTFForge.
2. Create a backup as described in section 1. Keep a separate copy of `.env`, because backups do not contain your encryption keys.
3. Update the code and its packages. `make setup` keeps your existing `.env` and data:
   ```bash
   git fetch --tags
   git checkout v0.2.0
   make setup
   ```
4. Check and start:
   ```bash
   ./ctfforge --check
   ./ctfforge --auth
   ```

To go back, stop CTFForge, run `git checkout v0.1.0` and `make setup`, then start it again. Your data stays in place. Restore the backup only if something is damaged.
