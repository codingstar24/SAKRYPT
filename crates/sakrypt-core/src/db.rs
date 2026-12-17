//! Local SQLite metadata repository (`WAL` mode, metadata only — NEVER stores plaintext secrets, §24).

use std::path::Path;

use rusqlite::{Connection, OptionalExtension as _, params};
use serde::{Deserialize, Serialize};

use crate::{SakError, SakErrorCode, SakResult};

/// SQLite-backed metadata store.
pub struct MetadataDb {
    conn: Connection,
}

/// Stored metadata row for a local SAK ID (never contains secret seeds).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityRow {
    /// Internal UUID/128-bit hex identifier.
    pub id: String,
    /// User-chosen display name.
    pub name: String,
    /// Full 64-char SHA-256 fingerprint.
    pub fingerprint: String,
    /// Short 16-char fingerprint prefix.
    pub short_fingerprint: String,
    /// ISO-8601 creation timestamp.
    pub created_at: String,
    /// ISO-8601 last modified timestamp.
    pub updated_at: String,
    /// Optional user note.
    pub note: Option<String>,
    /// Whether secondary Argon2id passphrase wrapping is enabled on the DPAPI blob.
    pub has_passphrase_layer: bool,
    /// Soft-archived state.
    pub archived: bool,
    /// Timestamp of last completed Key Guardian backup.
    pub last_backup_at: Option<String>,
    /// Relative path to DPAPI key blob inside `<data_dir>/keys/`.
    pub key_blob_relpath: String,
    /// Public ML-KEM-1024 key bytes.
    pub kem_ek_bytes: Vec<u8>,
    /// Public ML-DSA-87 key bytes.
    pub dsa_vk_bytes: Vec<u8>,
}

/// Stored metadata row for an imported recipient contact.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContactRow {
    /// Unique contact ID.
    pub id: String,
    /// Display name (suffixed on duplicate display-name collision).
    pub name: String,
    /// Full 64-char fingerprint.
    pub fingerprint: String,
    /// Short 16-char fingerprint.
    pub short_fingerprint: String,
    /// `"unverified"` or `"verified"`.
    pub trust_state: String,
    /// Timestamp when user explicitly confirmed fingerprint match.
    pub verified_at: Option<String>,
    /// Timestamp when imported.
    pub imported_at: String,
    /// User-assigned tags.
    pub tags: Vec<String>,
    /// Optional user note.
    pub note: Option<String>,
    /// Original canonical `.sakpub` JSON envelope.
    pub public_bundle_json: String,
}

/// Stored metadata row for a local `.sakvault` encrypted vault container.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultRow {
    /// Unique vault identifier.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Absolute `.sakvault` file path on disk.
    pub file_path: String,
    /// Item count stored inside encrypted vault index.
    pub item_count: usize,
    /// Total plaintext byte sum across items.
    pub total_plaintext_bytes: u64,
    /// Vault `.sakvault` container byte size on disk.
    pub container_size_bytes: u64,
    /// ISO-8601 creation timestamp.
    pub created_at: String,
    /// Timestamp when last unlocked.
    pub last_unlocked_at: Option<String>,
    /// Timestamp when last integrity verified.
    pub last_verified_at: Option<String>,
}

/// Sanitized operation history row (§11, §24).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OperationRow {
    /// Row ID.
    pub id: String,
    /// Operation category (`encrypt` | `decrypt` | `sign` | `verify` | `vault` | `backup`).
    pub op_type: String,
    /// ISO-8601 timestamp.
    pub timestamp: String,
    /// Byte count processed.
    pub size_bytes: u64,
    /// Outcome (`success` | `failed` | `cancelled`).
    pub outcome: String,
    /// Sanitized description (no filenames/paths unless explicitly enabled).
    pub sanitized_summary: String,
}

impl From<rusqlite::Error> for SakError {
    fn from(err: rusqlite::Error) -> Self {
        Self::new(SakErrorCode::EStorage, "Local metadata database error.")
            .with_detail(err.to_string())
    }
}

impl MetadataDb {
    /// Opens (or creates) the SQLite metadata database at `db_path` in WAL mode and runs migrations.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EStorage`] if SQLite initialization or migration fails.
    pub fn open(db_path: &Path) -> SakResult<Self> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(db_path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let db = Self { conn };
        db.migrate()?;
        Ok(db)
    }

    fn migrate(&self) -> SakResult<()> {
        self.conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS identities (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                fingerprint TEXT NOT NULL UNIQUE,
                short_fingerprint TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                note TEXT,
                has_passphrase_layer INTEGER NOT NULL DEFAULT 0,
                archived INTEGER NOT NULL DEFAULT 0,
                last_backup_at TEXT,
                key_blob_relpath TEXT NOT NULL,
                kem_ek_bytes BLOB NOT NULL,
                dsa_vk_bytes BLOB NOT NULL
            );

            CREATE TABLE IF NOT EXISTS contacts (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                fingerprint TEXT NOT NULL UNIQUE,
                short_fingerprint TEXT NOT NULL,
                trust_state TEXT NOT NULL DEFAULT 'unverified',
                verified_at TEXT,
                imported_at TEXT NOT NULL,
                tags_json TEXT NOT NULL DEFAULT '[]',
                note TEXT,
                public_bundle_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS vaults (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                file_path TEXT NOT NULL UNIQUE,
                item_count INTEGER NOT NULL DEFAULT 0,
                total_plaintext_bytes INTEGER NOT NULL DEFAULT 0,
                container_size_bytes INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                last_unlocked_at TEXT,
                last_verified_at TEXT
            );

            CREATE TABLE IF NOT EXISTS operations (
                id TEXT PRIMARY KEY,
                op_type TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                outcome TEXT NOT NULL,
                sanitized_summary TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS backup_registry (
                id TEXT PRIMARY KEY,
                identity_id TEXT NOT NULL,
                backup_kind TEXT NOT NULL,
                created_at TEXT NOT NULL,
                recovery_recipient_fp TEXT,
                FOREIGN KEY(identity_id) REFERENCES identities(id) ON DELETE CASCADE
            );
            ",
        )?;
        Ok(())
    }

    /// Inserts a newly generated SAK ID metadata row.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EStorage`] on SQL failure.
    pub fn insert_identity(&self, row: &IdentityRow) -> SakResult<()> {
        self.conn.execute(
            "INSERT INTO identities (
                id, name, fingerprint, short_fingerprint, created_at, updated_at, note,
                has_passphrase_layer, archived, last_backup_at, key_blob_relpath,
                kem_ek_bytes, dsa_vk_bytes
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                row.id,
                row.name,
                row.fingerprint,
                row.short_fingerprint,
                row.created_at,
                row.updated_at,
                row.note,
                i64::from(row.has_passphrase_layer),
                i64::from(row.archived),
                row.last_backup_at,
                row.key_blob_relpath,
                row.kem_ek_bytes,
                row.dsa_vk_bytes,
            ],
        )?;
        Ok(())
    }

    /// Lists all local identities ordered by creation date.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EStorage`] on SQL failure.
    pub fn list_identities(&self, include_archived: bool) -> SakResult<Vec<IdentityRow>> {
        let sql = if include_archived {
            "SELECT id, name, fingerprint, short_fingerprint, created_at, updated_at, note,
                    has_passphrase_layer, archived, last_backup_at, key_blob_relpath,
                    kem_ek_bytes, dsa_vk_bytes
             FROM identities ORDER BY created_at ASC"
        } else {
            "SELECT id, name, fingerprint, short_fingerprint, created_at, updated_at, note,
                    has_passphrase_layer, archived, last_backup_at, key_blob_relpath,
                    kem_ek_bytes, dsa_vk_bytes
             FROM identities WHERE archived = 0 ORDER BY created_at ASC"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map([], map_identity_row)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    /// Fetches a single identity by ID.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EStorage`] on SQL failure.
    pub fn get_identity(&self, id: &str) -> SakResult<Option<IdentityRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, fingerprint, short_fingerprint, created_at, updated_at, note,
                    has_passphrase_layer, archived, last_backup_at, key_blob_relpath,
                    kem_ek_bytes, dsa_vk_bytes
             FROM identities WHERE id = ?1",
        )?;
        Ok(stmt.query_row(params![id], map_identity_row).optional()?)
    }

    /// Finds an identity by full SHA-256 fingerprint.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EStorage`] on SQL failure.
    pub fn get_identity_by_fingerprint(&self, fp: &str) -> SakResult<Option<IdentityRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, fingerprint, short_fingerprint, created_at, updated_at, note,
                    has_passphrase_layer, archived, last_backup_at, key_blob_relpath,
                    kem_ek_bytes, dsa_vk_bytes
             FROM identities WHERE fingerprint = ?1",
        )?;
        Ok(stmt.query_row(params![fp], map_identity_row).optional()?)
    }

    /// Updates display name and `updated_at` timestamp.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::ENotFound`] if no matching row exists.
    pub fn rename_identity(&self, id: &str, name: &str, updated_at: &str) -> SakResult<()> {
        let changed = self.conn.execute(
            "UPDATE identities SET name = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, name, updated_at],
        )?;
        if changed == 0 {
            return Err(SakError::new(
                SakErrorCode::ENotFound,
                "Identity not found.",
            ));
        }
        Ok(())
    }

    /// Toggles archived status on an identity.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::ENotFound`] if not found.
    pub fn set_identity_archived(
        &self,
        id: &str,
        archived: bool,
        updated_at: &str,
    ) -> SakResult<()> {
        let changed = self.conn.execute(
            "UPDATE identities SET archived = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, i64::from(archived), updated_at],
        )?;
        if changed == 0 {
            return Err(SakError::new(
                SakErrorCode::ENotFound,
                "Identity not found.",
            ));
        }
        Ok(())
    }

    /// Records the timestamp of the latest Key Guardian backup.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::ENotFound`] if not found.
    pub fn mark_identity_backed_up(
        &self,
        id: &str,
        backup_kind: &str,
        timestamp: &str,
        recovery_recipient_fp: Option<&str>,
    ) -> SakResult<()> {
        let changed = self.conn.execute(
            "UPDATE identities SET last_backup_at = ?2 WHERE id = ?1",
            params![id, timestamp],
        )?;
        if changed == 0 {
            return Err(SakError::new(
                SakErrorCode::ENotFound,
                "Identity not found.",
            ));
        }
        static BAK_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let seq = BAK_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let reg_id = format!("bak-{}-{}-{seq}", id, timestamp.replace([':', '.'], "-"));
        self.conn.execute(
            "INSERT INTO backup_registry (id, identity_id, backup_kind, created_at, recovery_recipient_fp)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![reg_id, id, backup_kind, timestamp, recovery_recipient_fp],
        )?;
        Ok(())
    }

    /// Deletes an identity row from SQLite.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::ENotFound`] if missing.
    pub fn delete_identity(&self, id: &str) -> SakResult<()> {
        let changed = self
            .conn
            .execute("DELETE FROM identities WHERE id = ?1", params![id])?;
        if changed == 0 {
            return Err(SakError::new(
                SakErrorCode::ENotFound,
                "Identity not found.",
            ));
        }
        Ok(())
    }

    /// Lists all imported recipient contacts ordered by name.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EStorage`] on SQL failure.
    pub fn list_contacts(&self) -> SakResult<Vec<ContactRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, fingerprint, short_fingerprint, trust_state, verified_at,
                    imported_at, tags_json, note, public_bundle_json
             FROM contacts ORDER BY name COLLATE NOCASE ASC",
        )?;
        let rows = stmt.query_map([], map_contact_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Fetches a contact by full SHA-256 fingerprint.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EStorage`] on SQL failure.
    pub fn get_contact_by_fingerprint(&self, fp: &str) -> SakResult<Option<ContactRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, fingerprint, short_fingerprint, trust_state, verified_at,
                    imported_at, tags_json, note, public_bundle_json
             FROM contacts WHERE fingerprint = ?1",
        )?;
        Ok(stmt.query_row(params![fp], map_contact_row).optional()?)
    }

    /// Fetches a contact by ID.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EStorage`] on SQL failure.
    pub fn get_contact(&self, id: &str) -> SakResult<Option<ContactRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, fingerprint, short_fingerprint, trust_state, verified_at,
                    imported_at, tags_json, note, public_bundle_json
             FROM contacts WHERE id = ?1",
        )?;
        Ok(stmt.query_row(params![id], map_contact_row).optional()?)
    }

    /// Inserts a newly imported contact (starts strictly `unverified`).
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EStorage`] on SQL failure.
    pub fn insert_contact(&self, row: &ContactRow) -> SakResult<()> {
        let tags_json = serde_json::to_string(&row.tags)
            .map_err(|_| SakError::new(SakErrorCode::EStorage, "Failed to encode tags."))?;
        self.conn.execute(
            "INSERT INTO contacts (
                id, name, fingerprint, short_fingerprint, trust_state, verified_at,
                imported_at, tags_json, note, public_bundle_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                row.id,
                row.name,
                row.fingerprint,
                row.short_fingerprint,
                row.trust_state,
                row.verified_at,
                row.imported_at,
                tags_json,
                row.note,
                row.public_bundle_json,
            ],
        )?;
        Ok(())
    }

    /// Explicitly marks an imported contact as `verified` after user fingerprint comparison (§7.9).
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::ENotFound`] if contact does not exist.
    pub fn mark_contact_verified(&self, id: &str, verified_at: &str) -> SakResult<()> {
        let changed = self.conn.execute(
            "UPDATE contacts SET trust_state = 'verified', verified_at = ?2 WHERE id = ?1",
            params![id, verified_at],
        )?;
        if changed == 0 {
            return Err(SakError::new(SakErrorCode::ENotFound, "Contact not found."));
        }
        Ok(())
    }

    /// Updates contact tags, note, and optional display name.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::ENotFound`] if missing.
    pub fn update_contact_meta(
        &self,
        id: &str,
        name: Option<&str>,
        tags: &[String],
        note: Option<&str>,
    ) -> SakResult<()> {
        let tags_json = serde_json::to_string(tags)
            .map_err(|_| SakError::new(SakErrorCode::EStorage, "Failed to encode tags."))?;
        let changed = if let Some(new_name) = name {
            self.conn.execute(
                "UPDATE contacts SET name = ?2, tags_json = ?3, note = ?4 WHERE id = ?1",
                params![id, new_name, tags_json, note],
            )?
        } else {
            self.conn.execute(
                "UPDATE contacts SET tags_json = ?2, note = ?3 WHERE id = ?1",
                params![id, tags_json, note],
            )?
        };
        if changed == 0 {
            return Err(SakError::new(SakErrorCode::ENotFound, "Contact not found."));
        }
        Ok(())
    }

    /// Removes a contact by ID.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::ENotFound`] if missing.
    pub fn delete_contact(&self, id: &str) -> SakResult<()> {
        let changed = self
            .conn
            .execute("DELETE FROM contacts WHERE id = ?1", params![id])?;
        if changed == 0 {
            return Err(SakError::new(SakErrorCode::ENotFound, "Contact not found."));
        }
        Ok(())
    }

    /// Inserts a sanitized operation history record.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EStorage`] on SQL failure.
    pub fn insert_operation(&self, row: &OperationRow) -> SakResult<()> {
        self.conn.execute(
            "INSERT INTO operations (id, op_type, timestamp, size_bytes, outcome, sanitized_summary)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                row.id,
                row.op_type,
                row.timestamp,
                i64::try_from(row.size_bytes).unwrap_or(i64::MAX),
                row.outcome,
                row.sanitized_summary,
            ],
        )?;
        Ok(())
    }

    /// Lists recent sanitized operation history rows (newest first).
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EStorage`] on SQL failure.
    pub fn list_operations(&self, limit: usize) -> SakResult<Vec<OperationRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, op_type, timestamp, size_bytes, outcome, sanitized_summary
             FROM operations ORDER BY timestamp DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![i64::try_from(limit).unwrap_or(50)], |r| {
            let sz: i64 = r.get(3)?;
            Ok(OperationRow {
                id: r.get(0)?,
                op_type: r.get(1)?,
                timestamp: r.get(2)?,
                size_bytes: u64::try_from(sz).unwrap_or(0),
                outcome: r.get(4)?,
                sanitized_summary: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    /// Clears all operation history rows.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EStorage`] on SQL failure.
    pub fn clear_operations(&self) -> SakResult<()> {
        self.conn.execute("DELETE FROM operations", [])?;
        Ok(())
    }

    /// Reads a JSON-encoded setting value by key.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EStorage`] on SQL failure.
    pub fn get_setting(&self, key: &str) -> SakResult<Option<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT value_json FROM settings WHERE key = ?1")?;
        Ok(stmt.query_row(params![key], |r| r.get(0)).optional()?)
    }

    /// Upserts a JSON-encoded setting value.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EStorage`] on SQL failure.
    pub fn set_setting(&self, key: &str, value_json: &str) -> SakResult<()> {
        self.conn.execute(
            "INSERT INTO settings (key, value_json) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
            params![key, value_json],
        )?;
        Ok(())
    }

    /// Inserts or updates a `.sakvault` metadata row.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EStorage`] on SQL failure.
    pub fn upsert_vault(&self, row: &VaultRow) -> SakResult<()> {
        self.conn.execute(
            "INSERT INTO vaults (
                id, name, file_path, item_count, total_plaintext_bytes,
                container_size_bytes, created_at, last_unlocked_at, last_verified_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
            ON CONFLICT(file_path) DO UPDATE SET
                name = excluded.name,
                item_count = excluded.item_count,
                total_plaintext_bytes = excluded.total_plaintext_bytes,
                container_size_bytes = excluded.container_size_bytes,
                last_unlocked_at = COALESCE(excluded.last_unlocked_at, vaults.last_unlocked_at),
                last_verified_at = COALESCE(excluded.last_verified_at, vaults.last_verified_at)",
            params![
                row.id,
                row.name,
                row.file_path,
                i64::try_from(row.item_count).unwrap_or(i64::MAX),
                i64::try_from(row.total_plaintext_bytes).unwrap_or(i64::MAX),
                i64::try_from(row.container_size_bytes).unwrap_or(i64::MAX),
                row.created_at,
                row.last_unlocked_at,
                row.last_verified_at,
            ],
        )?;
        Ok(())
    }

    /// Lists all tracked vaults ordered by creation timestamp descending.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EStorage`] on SQL failure.
    pub fn list_vaults(&self) -> SakResult<Vec<VaultRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, file_path, item_count, total_plaintext_bytes,
                    container_size_bytes, created_at, last_unlocked_at, last_verified_at
             FROM vaults ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], map_vault_row)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    /// Fetches a tracked vault row by ID.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EStorage`] on SQL failure.
    pub fn get_vault(&self, id: &str) -> SakResult<Option<VaultRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, file_path, item_count, total_plaintext_bytes,
                    container_size_bytes, created_at, last_unlocked_at, last_verified_at
             FROM vaults WHERE id = ?1",
        )?;
        Ok(stmt.query_row(params![id], map_vault_row).optional()?)
    }

    /// Updates vault item counts, byte sizes, and optional timestamps after a vault mutation.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::ENotFound`] if missing.
    pub fn update_vault_stats(
        &self,
        id: &str,
        item_count: usize,
        total_plaintext_bytes: u64,
        container_size_bytes: u64,
        last_unlocked_at: Option<&str>,
        last_verified_at: Option<&str>,
    ) -> SakResult<()> {
        let changed = self.conn.execute(
            "UPDATE vaults SET
                item_count = ?2,
                total_plaintext_bytes = ?3,
                container_size_bytes = ?4,
                last_unlocked_at = COALESCE(?5, last_unlocked_at),
                last_verified_at = COALESCE(?6, last_verified_at)
             WHERE id = ?1",
            params![
                id,
                i64::try_from(item_count).unwrap_or(i64::MAX),
                i64::try_from(total_plaintext_bytes).unwrap_or(i64::MAX),
                i64::try_from(container_size_bytes).unwrap_or(i64::MAX),
                last_unlocked_at,
                last_verified_at,
            ],
        )?;
        if changed == 0 {
            return Err(SakError::new(SakErrorCode::ENotFound, "Vault not found."));
        }
        Ok(())
    }

    /// Removes a tracked vault entry from SQLite.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::ENotFound`] if missing.
    pub fn delete_vault(&self, id: &str) -> SakResult<()> {
        let changed = self
            .conn
            .execute("DELETE FROM vaults WHERE id = ?1", params![id])?;
        if changed == 0 {
            return Err(SakError::new(SakErrorCode::ENotFound, "Vault not found."));
        }
        Ok(())
    }
}

fn map_vault_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<VaultRow> {
    let cnt: i64 = r.get(3)?;
    let pt: i64 = r.get(4)?;
    let sz: i64 = r.get(5)?;
    Ok(VaultRow {
        id: r.get(0)?,
        name: r.get(1)?,
        file_path: r.get(2)?,
        item_count: usize::try_from(cnt).unwrap_or(0),
        total_plaintext_bytes: u64::try_from(pt).unwrap_or(0),
        container_size_bytes: u64::try_from(sz).unwrap_or(0),
        created_at: r.get(6)?,
        last_unlocked_at: r.get(7)?,
        last_verified_at: r.get(8)?,
    })
}

fn map_identity_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<IdentityRow> {
    let has_pw: i64 = r.get(7)?;
    let arch: i64 = r.get(8)?;
    Ok(IdentityRow {
        id: r.get(0)?,
        name: r.get(1)?,
        fingerprint: r.get(2)?,
        short_fingerprint: r.get(3)?,
        created_at: r.get(4)?,
        updated_at: r.get(5)?,
        note: r.get(6)?,
        has_passphrase_layer: has_pw != 0,
        archived: arch != 0,
        last_backup_at: r.get(9)?,
        key_blob_relpath: r.get(10)?,
        kem_ek_bytes: r.get(11)?,
        dsa_vk_bytes: r.get(12)?,
    })
}

fn map_contact_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ContactRow> {
    let tags_json: String = r.get(7)?;
    let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
    Ok(ContactRow {
        id: r.get(0)?,
        name: r.get(1)?,
        fingerprint: r.get(2)?,
        short_fingerprint: r.get(3)?,
        trust_state: r.get(4)?,
        verified_at: r.get(5)?,
        imported_at: r.get(6)?,
        tags,
        note: r.get(8)?,
        public_bundle_json: r.get(9)?,
    })
}
