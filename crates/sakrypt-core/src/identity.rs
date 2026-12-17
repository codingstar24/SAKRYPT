//! High-level SAK ID & Recipient Contact Manager combining `pqc`, `dpapi`, `sakpub`, and `db`.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::db::{ContactRow, IdentityRow, MetadataDb};
use crate::dpapi::{open_identity_blob, seal_identity_blob};
use crate::pqc::{IdentitySecretSeeds, PublicBundle};
use crate::sakpub::SakPubEnvelope;
use crate::{SakError, SakErrorCode, SakResult};

/// UI-safe summary of a local SAK ID matching `@sakrypt/shared` `SakIdentitySummarySchema`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SakIdentitySummary {
    /// Unique internal identity ID.
    pub id: String,
    /// User-chosen display name.
    pub name: String,
    /// Full 64-char SHA-256 fingerprint.
    pub fingerprint: String,
    /// First 16 hex chars.
    pub short_fingerprint: String,
    /// Creation timestamp (epoch-seconds or ISO string).
    pub created_at: String,
    /// Last modification timestamp.
    pub updated_at: String,
    /// Optional note.
    pub note: Option<String>,
    /// True if protected by an additional Argon2id passphrase layer on top of DPAPI.
    pub has_passphrase_layer: bool,
    /// Soft-deleted / archived flag.
    pub archived: bool,
    /// Last backup timestamp.
    pub last_backup_at: Option<String>,
    /// True if identity has never been backed up or changed after its last backup.
    pub backup_stale: bool,
    /// Encryption algorithm identifier.
    pub kem_algorithm: String,
    /// Signing algorithm identifier.
    pub sig_algorithm: String,
}

impl From<&IdentityRow> for SakIdentitySummary {
    fn from(row: &IdentityRow) -> Self {
        let backup_stale = match &row.last_backup_at {
            None => true,
            Some(bak) => row.updated_at > *bak,
        };
        Self {
            id: row.id.clone(),
            name: row.name.clone(),
            fingerprint: row.fingerprint.clone(),
            short_fingerprint: row.short_fingerprint.clone(),
            created_at: row.created_at.clone(),
            updated_at: row.updated_at.clone(),
            note: row.note.clone(),
            has_passphrase_layer: row.has_passphrase_layer,
            archived: row.archived,
            last_backup_at: row.last_backup_at.clone(),
            backup_stale,
            kem_algorithm: "ML-KEM-1024".to_string(),
            sig_algorithm: "ML-DSA-87".to_string(),
        }
    }
}

/// UI-safe contact summary matching `@sakrypt/shared` `ContactRecordSchema`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContactRecord {
    /// Contact UUID/ID.
    pub id: String,
    /// Display name.
    pub name: String,
    /// 64-char SHA-256 fingerprint.
    pub fingerprint: String,
    /// 16-char short fingerprint.
    pub short_fingerprint: String,
    /// `"unverified"` or `"verified"`.
    pub trust_state: String,
    /// Verification timestamp.
    pub verified_at: Option<String>,
    /// Import timestamp.
    pub imported_at: String,
    /// User tags.
    pub tags: Vec<String>,
    /// Optional note.
    pub note: Option<String>,
    /// Canonical `.sakpub` JSON.
    pub public_bundle_json: String,
}

impl From<&ContactRow> for ContactRecord {
    fn from(row: &ContactRow) -> Self {
        Self {
            id: row.id.clone(),
            name: row.name.clone(),
            fingerprint: row.fingerprint.clone(),
            short_fingerprint: row.short_fingerprint.clone(),
            trust_state: row.trust_state.clone(),
            verified_at: row.verified_at.clone(),
            imported_at: row.imported_at.clone(),
            tags: row.tags.clone(),
            note: row.note.clone(),
            public_bundle_json: row.public_bundle_json.clone(),
        }
    }
}

/// Result returned when importing a `.sakpub` bundle (§10 M01 edge cases).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportContactOutcome {
    /// Imported or matched contact record.
    pub contact: ContactRecord,
    /// True when the fingerprint already existed in Contacts.
    pub duplicate_matched: bool,
    /// True when display name collided with a different contact and was auto-suffixed.
    pub name_suffixed: bool,
}

/// Coordinates SAK ID lifecycle, DPAPI key blobs, and imported public contacts inside `data_dir`.
pub struct IdentityManager {
    data_dir: PathBuf,
    db: MetadataDb,
}

/// Formats current UNIX epoch seconds as a deterministic sortable ISO-8601 UTC string (`YYYY-MM-DDTHH:MM:SSZ`).
#[must_use]
pub fn now_iso8601_utc() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    unix_secs_to_iso8601(secs)
}

fn unix_secs_to_iso8601(secs: u64) -> String {
    // Howard Hinnant civil-from-days algorithm (pure integer math, zero external time dep)
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    format!("{year:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

impl IdentityManager {
    /// Opens an [`IdentityManager`] rooted at `data_dir`.
    ///
    /// # Errors
    ///
    /// Returns [`SakError`] if directory creation or SQLite migration fails.
    pub fn open(data_dir: &Path) -> SakResult<Self> {
        std::fs::create_dir_all(data_dir.join("keys"))?;
        let db = MetadataDb::open(&data_dir.join("sakrypt.db"))?;
        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            db,
        })
    }

    /// Borrows the underlying SQLite [`MetadataDb`].
    #[must_use]
    pub const fn db(&self) -> &MetadataDb {
        &self.db
    }

    /// Returns the resolved data root directory.
    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Creates a new SAK ID with fresh ML-KEM-1024 + ML-DSA-87 keypairs, protects private seeds
    /// with Windows DPAPI (and optional Argon2id passphrase), and stores metadata in SQLite.
    ///
    /// # Errors
    ///
    /// Returns [`SakError`] if name is empty or storage/DPAPI fails.
    pub fn create_identity(
        &self,
        name: &str,
        note: Option<&str>,
        passphrase: Option<&str>,
    ) -> SakResult<SakIdentitySummary> {
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.len() > 80 {
            return Err(SakError::new(
                SakErrorCode::EInvalidInput,
                "Identity name must be between 1 and 80 characters.",
            ));
        }

        let (seeds, bundle) = IdentitySecretSeeds::generate_new()?;
        let fingerprint = bundle.fingerprint_hex()?;
        let short_fp = fingerprint[..16].to_string();
        let id = bundle.internal_id_hex.clone();
        let now = now_iso8601_utc();

        let pw_bytes = passphrase.filter(|s| !s.is_empty()).map(str::as_bytes);
        let protected_blob = seal_identity_blob(&seeds, pw_bytes)?;
        let rel_path = format!("keys/{id}.dpapi");
        let full_path = self.data_dir.join(&rel_path);
        std::fs::write(&full_path, &protected_blob)?;

        let row = IdentityRow {
            id,
            name: trimmed.to_string(),
            fingerprint,
            short_fingerprint: short_fp,
            created_at: now.clone(),
            updated_at: now,
            note: note
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            has_passphrase_layer: pw_bytes.is_some(),
            archived: false,
            last_backup_at: None,
            key_blob_relpath: rel_path,
            kem_ek_bytes: bundle.kem_ek_bytes,
            dsa_vk_bytes: bundle.dsa_vk_bytes,
        };
        self.db.insert_identity(&row)?;
        Ok(SakIdentitySummary::from(&row))
    }

    /// Restores an existing [`IdentitySecretSeeds`] into this profile's DPAPI keystore (used by Key Guardian restore).
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EDuplicate`] if an identity with this fingerprint already exists.
    pub fn restore_identity_seeds(
        &self,
        name: &str,
        note: Option<&str>,
        seeds: IdentitySecretSeeds,
        passphrase: Option<&str>,
    ) -> SakResult<SakIdentitySummary> {
        let bundle = seeds.public_bundle()?;
        let fingerprint = bundle.fingerprint_hex()?;
        if self.db.get_identity_by_fingerprint(&fingerprint)?.is_some() {
            return Err(SakError::new(
                SakErrorCode::EDuplicate,
                "An identity with this exact fingerprint already exists in this profile.",
            ));
        }

        let trimmed = name.trim();
        let display = if trimmed.is_empty() {
            "Restored Identity"
        } else {
            trimmed
        };
        let now = now_iso8601_utc();
        let pw_bytes = passphrase.filter(|s| !s.is_empty()).map(str::as_bytes);
        let protected_blob = seal_identity_blob(&seeds, pw_bytes)?;
        let rel_path = format!("keys/{}.dpapi", bundle.internal_id_hex);
        std::fs::write(self.data_dir.join(&rel_path), &protected_blob)?;

        let row = IdentityRow {
            id: bundle.internal_id_hex,
            name: display.to_string(),
            fingerprint,
            short_fingerprint: bundle.kem_ek_bytes[..8] // overwritten right below
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect(),
            created_at: now.clone(),
            updated_at: now.clone(),
            note: note
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            has_passphrase_layer: pw_bytes.is_some(),
            archived: false,
            last_backup_at: Some(now),
            key_blob_relpath: rel_path,
            kem_ek_bytes: bundle.kem_ek_bytes,
            dsa_vk_bytes: bundle.dsa_vk_bytes,
        };
        let mut row = row;
        row.short_fingerprint = row.fingerprint[..16].to_string();
        self.db.insert_identity(&row)?;
        Ok(SakIdentitySummary::from(&row))
    }

    /// Lists local SAK IDs.
    ///
    /// # Errors
    ///
    /// Returns [`SakError`] on SQL failure.
    pub fn list_identities(&self, include_archived: bool) -> SakResult<Vec<SakIdentitySummary>> {
        let rows = self.db.list_identities(include_archived)?;
        Ok(rows.iter().map(SakIdentitySummary::from).collect())
    }

    /// Unseals private seeds for `identity_id` via DPAPI (+ passphrase if configured).
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::ENotFound`] or [`SakErrorCode::EAuthFailed`].
    pub fn load_identity_seeds(
        &self,
        identity_id: &str,
        passphrase: Option<&str>,
    ) -> SakResult<IdentitySecretSeeds> {
        let row = self
            .db
            .get_identity(identity_id)?
            .ok_or_else(|| SakError::new(SakErrorCode::ENotFound, "SAK ID was not found."))?;
        let blob_path = self.data_dir.join(&row.key_blob_relpath);
        let blob = std::fs::read(&blob_path).map_err(|_| {
            SakError::new(
                SakErrorCode::ENotFound,
                "Encrypted private key file is missing from disk.",
            )
        })?;
        open_identity_blob(&blob, passphrase.map(str::as_bytes))
    }

    /// Renames a local SAK ID (marks backup stale since metadata updated).
    ///
    /// # Errors
    ///
    /// Returns [`SakError`] on validation error or missing ID.
    pub fn rename_identity(&self, id: &str, new_name: &str) -> SakResult<SakIdentitySummary> {
        let trimmed = new_name.trim();
        if trimmed.is_empty() || trimmed.len() > 80 {
            return Err(SakError::new(
                SakErrorCode::EInvalidInput,
                "Identity name must be between 1 and 80 characters.",
            ));
        }
        self.db.rename_identity(id, trimmed, &now_iso8601_utc())?;
        let row = self.db.get_identity(id)?.ok_or_else(|| {
            SakError::new(SakErrorCode::ENotFound, "Identity not found after rename.")
        })?;
        Ok(SakIdentitySummary::from(&row))
    }

    /// Soft-archives or restores a local SAK ID.
    ///
    /// # Errors
    ///
    /// Returns [`SakError`] if missing.
    pub fn set_identity_archived(&self, id: &str, archived: bool) -> SakResult<SakIdentitySummary> {
        self.db
            .set_identity_archived(id, archived, &now_iso8601_utc())?;
        let row = self
            .db
            .get_identity(id)?
            .ok_or_else(|| SakError::new(SakErrorCode::ENotFound, "Identity not found."))?;
        Ok(SakIdentitySummary::from(&row))
    }

    /// Permanently deletes a SAK ID and removes its DPAPI key blob after confirming exact typed name.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EInvalidInput`] if `confirm_name` does not match the identity name.
    pub fn delete_identity(&self, id: &str, confirm_name: &str) -> SakResult<()> {
        let row = self
            .db
            .get_identity(id)?
            .ok_or_else(|| SakError::new(SakErrorCode::ENotFound, "Identity not found."))?;
        if row.name != confirm_name.trim() {
            return Err(SakError::new(
                SakErrorCode::EInvalidInput,
                "Confirmation name does not match this SAK ID's exact name.",
            ));
        }
        let blob_path = self.data_dir.join(&row.key_blob_relpath);
        if blob_path.exists() {
            // Overwrite file bytes before unlinking as best-effort hygiene.
            if let Ok(len) = std::fs::metadata(&blob_path).map(|m| m.len() as usize) {
                let zeros = vec![0u8; len];
                let _ = std::fs::write(&blob_path, &zeros);
            }
            std::fs::remove_file(&blob_path)?;
        }
        self.db.delete_identity(id)
    }

    /// Exports a local SAK ID's public identity as a canonical `.sakpub` envelope.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::ENotFound`] if the ID does not exist.
    pub fn export_identity_sakpub(&self, id: &str) -> SakResult<SakPubEnvelope> {
        let row = self
            .db
            .get_identity(id)?
            .ok_or_else(|| SakError::new(SakErrorCode::ENotFound, "Identity not found."))?;
        let bundle = PublicBundle {
            format_version: 1,
            internal_id_hex: row.id,
            kem_ek_bytes: row.kem_ek_bytes,
            dsa_vk_bytes: row.dsa_vk_bytes,
        };
        let env = SakPubEnvelope {
            schema: "SAKRYPT-SAKPUB-V1".to_string(),
            name: row.name,
            created_at: row.created_at,
            note: row.note,
            fingerprint: row.fingerprint,
            bundle,
        };
        env.validate()?;
        Ok(env)
    }

    /// Imports an external `.sakpub` JSON or `SAKPUBZ1:` compact QR payload into Contacts.
    ///
    /// Enforces §7.9: every newly imported identity starts strictly `unverified`.
    /// Handles duplicate fingerprint matches and identical name collisions cleanly.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EInvalidInput`] on corrupt input.
    pub fn import_contact(&self, raw_bundle: &str) -> SakResult<ImportContactOutcome> {
        let env = SakPubEnvelope::from_import_text(raw_bundle)?;
        if let Some(existing) = self.db.get_contact_by_fingerprint(&env.fingerprint)? {
            return Ok(ImportContactOutcome {
                contact: ContactRecord::from(&existing),
                duplicate_matched: true,
                name_suffixed: false,
            });
        }

        let existing_contacts = self.db.list_contacts()?;
        let base_name = env.name.trim();
        let mut final_name = base_name.to_string();
        let mut name_suffixed = false;
        let mut suffix_num = 2usize;
        while existing_contacts
            .iter()
            .any(|c| c.name.eq_ignore_ascii_case(&final_name))
        {
            name_suffixed = true;
            final_name = format!("{base_name} ({suffix_num})");
            suffix_num += 1;
        }

        let contact_id = format!("cnt-{}", env.fingerprint[..16].to_lowercase());
        let canonical_json = env.to_sakpub_json()?;
        let row = ContactRow {
            id: contact_id,
            name: final_name,
            fingerprint: env.fingerprint.clone(),
            short_fingerprint: env.fingerprint[..16].to_string(),
            trust_state: "unverified".to_string(),
            verified_at: None,
            imported_at: now_iso8601_utc(),
            tags: Vec::new(),
            note: env.note,
            public_bundle_json: canonical_json,
        };
        self.db.insert_contact(&row)?;
        Ok(ImportContactOutcome {
            contact: ContactRecord::from(&row),
            duplicate_matched: false,
            name_suffixed,
        })
    }

    /// Lists all imported recipient contacts.
    ///
    /// # Errors
    ///
    /// Returns [`SakError`] on SQL error.
    pub fn list_contacts(&self) -> SakResult<Vec<ContactRecord>> {
        let rows = self.db.list_contacts()?;
        Ok(rows.iter().map(ContactRecord::from).collect())
    }

    /// Marks an imported contact as `verified` after the user confirms out-of-band fingerprint match.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::ENotFound`] if contact ID is missing.
    pub fn verify_contact(&self, contact_id: &str) -> SakResult<ContactRecord> {
        let now = now_iso8601_utc();
        self.db.mark_contact_verified(contact_id, &now)?;
        let row = self
            .db
            .get_contact(contact_id)?
            .ok_or_else(|| SakError::new(SakErrorCode::ENotFound, "Contact not found."))?;
        Ok(ContactRecord::from(&row))
    }

    /// Updates tags, note, and optional name on a contact.
    ///
    /// # Errors
    ///
    /// Returns [`SakError`] if missing.
    pub fn update_contact_meta(
        &self,
        contact_id: &str,
        name: Option<&str>,
        tags: &[String],
        note: Option<&str>,
    ) -> SakResult<ContactRecord> {
        self.db.update_contact_meta(contact_id, name, tags, note)?;
        let row = self
            .db
            .get_contact(contact_id)?
            .ok_or_else(|| SakError::new(SakErrorCode::ENotFound, "Contact not found."))?;
        Ok(ContactRecord::from(&row))
    }

    /// Removes a contact from the local directory.
    ///
    /// # Errors
    ///
    /// Returns [`SakError`] if missing.
    pub fn delete_contact(&self, contact_id: &str) -> SakResult<()> {
        self.db.delete_contact(contact_id)
    }

    /// Parses a stored contact's `PublicBundle` for encryption/verification operations.
    ///
    /// # Errors
    ///
    /// Returns [`SakError`] if missing or invalid.
    pub fn load_contact_public_bundle(
        &self,
        contact_id: &str,
    ) -> SakResult<(String, PublicBundle)> {
        let row = self
            .db
            .get_contact(contact_id)?
            .ok_or_else(|| SakError::new(SakErrorCode::ENotFound, "Contact not found."))?;
        let env = SakPubEnvelope::from_sakpub_json(&row.public_bundle_json)?;
        Ok((row.name, env.bundle))
    }
}
