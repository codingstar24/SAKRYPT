//! Authenticated streaming encryption using libsodium's `crypto_secretstream_xchacha20poly1305` construction.

use std::io::{Read, Write};

use dryoc::classic::crypto_secretstream_xchacha20poly1305::{
    Header, Key, State, crypto_secretstream_xchacha20poly1305_init_pull,
    crypto_secretstream_xchacha20poly1305_init_push, crypto_secretstream_xchacha20poly1305_pull,
    crypto_secretstream_xchacha20poly1305_push,
};
use dryoc::constants::{
    CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES,
    CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_HEADERBYTES,
    CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_KEYBYTES,
    CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL,
    CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE,
};

use crate::{SakError, SakErrorCode, SakResult};

/// Per-chunk authentication overhead (`17` bytes: 1 tag byte + 16 Poly1305 MAC bytes).
pub const STREAM_ABYTES: usize = CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES;

/// Stream header length (`24` bytes).
pub const STREAM_HEADER_LEN: usize = CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_HEADERBYTES;

/// Stream key length (`32` bytes).
pub const STREAM_KEY_LEN: usize = CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_KEYBYTES;

/// Validated chunk sizes supported by SAKRYPT (§8.6): 1, 2, 4, 8, or 16 MiB.
pub const DEFAULT_CHUNK_SIZE: usize = 4 * 1024 * 1024;

/// Validates a user-configured chunk size in MiB (`1 | 2 | 4 | 8 | 16`).
///
/// # Errors
///
/// Returns [`SakErrorCode::EInvalidInput`] for any unsupported size.
pub fn validate_chunk_size_mib(mib: u32) -> SakResult<usize> {
    match mib {
        1 | 2 | 4 | 8 | 16 => Ok((mib as usize) * 1024 * 1024),
        _ => Err(SakError::new(
            SakErrorCode::EInvalidInput,
            "Chunk size must be 1, 2, 4, 8, or 16 MiB.",
        )),
    }
}

/// Authenticated secretstream encryptor wrapping libsodium's push state.
pub struct SecretStreamPush {
    state: State,
    finalized: bool,
}

impl SecretStreamPush {
    /// Initializes a push stream with `key`, returning `(encryptor, 24-byte header)`.
    #[must_use]
    pub fn init(key: &Key) -> (Self, Header) {
        let mut state = State::new();
        let mut header: Header = [0u8; STREAM_HEADER_LEN];
        crypto_secretstream_xchacha20poly1305_init_push(&mut state, &mut header, key);
        (
            Self {
                state,
                finalized: false,
            },
            header,
        )
    }

    /// Encrypts `plaintext` directly into `ciphertext_out` (must be `plaintext.len() + STREAM_ABYTES`).
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EInvalidInput`] if called after a final chunk or buffer size mismatches,
    /// or [`SakErrorCode::ECrypto`] on encryption failure.
    pub fn push_into(
        &mut self,
        plaintext: &[u8],
        ciphertext_out: &mut [u8],
        aad: Option<&[u8]>,
        is_final: bool,
    ) -> SakResult<usize> {
        if self.finalized {
            return Err(SakError::new(
                SakErrorCode::EInvalidInput,
                "Cannot push additional chunks after final stream tag.",
            ));
        }
        let expected = plaintext
            .len()
            .checked_add(STREAM_ABYTES)
            .ok_or_else(|| SakError::new(SakErrorCode::EInvalidInput, "Chunk length overflow."))?;
        let out_slice = ciphertext_out.get_mut(..expected).ok_or_else(|| {
            SakError::new(
                SakErrorCode::EInvalidInput,
                "Output buffer too small for encrypted chunk.",
            )
        })?;
        let tag = if is_final {
            CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL
        } else {
            CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE
        };
        crypto_secretstream_xchacha20poly1305_push(&mut self.state, out_slice, plaintext, aad, tag)
            .map_err(|_| SakError::new(SakErrorCode::ECrypto, "Stream chunk encryption failed."))?;
        if is_final {
            self.finalized = true;
        }
        Ok(expected)
    }
}

/// Authenticated secretstream decryptor enforcing strict final-tag termination.
pub struct SecretStreamPull {
    state: State,
    final_seen: bool,
}

impl SecretStreamPull {
    /// Initializes a pull stream from a 24-byte `header` and 32-byte `key`.
    #[must_use]
    pub fn init(header: &Header, key: &Key) -> Self {
        let mut state = State::new();
        crypto_secretstream_xchacha20poly1305_init_pull(&mut state, header, key);
        Self {
            state,
            final_seen: false,
        }
    }

    /// Returns `true` once a valid authenticated chunk carrying `TAG_FINAL` has been processed.
    #[must_use]
    pub const fn is_finalized(&self) -> bool {
        self.final_seen
    }

    /// Decrypts and authenticates one ciphertext chunk into `plaintext_out`.
    ///
    /// Rejects chunks arriving after `TAG_FINAL` and detects truncation, reordering, or tampering.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EAuthFailed`] if authentication fails or trailing data appears after `TAG_FINAL`.
    pub fn pull_into(
        &mut self,
        ciphertext: &[u8],
        plaintext_out: &mut [u8],
        aad: Option<&[u8]>,
    ) -> SakResult<(usize, bool)> {
        if self.final_seen {
            return Err(SakError::new(
                SakErrorCode::EAuthFailed,
                "Unexpected trailing chunk after authenticated end-of-stream tag.",
            ));
        }
        if ciphertext.len() < STREAM_ABYTES {
            return Err(SakError::new(
                SakErrorCode::EAuthFailed,
                "Truncated encrypted chunk.",
            ));
        }
        let pt_len = ciphertext.len() - STREAM_ABYTES;
        let out_slice = plaintext_out.get_mut(..pt_len).ok_or_else(|| {
            SakError::new(
                SakErrorCode::EInvalidInput,
                "Plaintext scratch buffer too small for chunk.",
            )
        })?;
        let mut tag = 0u8;
        crypto_secretstream_xchacha20poly1305_pull(
            &mut self.state,
            out_slice,
            &mut tag,
            ciphertext,
            aad,
        )
        .map_err(|_| {
            SakError::new(
                SakErrorCode::EAuthFailed,
                "Chunk authentication failed (wrong key or tampered ciphertext).",
            )
        })?;

        let is_final = tag == CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL;
        if !is_final && tag != CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE {
            return Err(SakError::new(
                SakErrorCode::EAuthFailed,
                "Unsupported secretstream chunk tag.",
            ));
        }
        if is_final {
            self.final_seen = true;
        }
        Ok((pt_len, is_final))
    }
}

/// Reads all bytes up to `buf.len()`, stopping only on EOF.
///
/// # Errors
///
/// Propagates underlying I/O errors (ignoring `Interrupted`).
pub fn read_chunk_exact<R: Read>(reader: &mut R, buf: &mut [u8]) -> SakResult<usize> {
    let mut read_total = 0usize;
    while read_total < buf.len() {
        match reader.read(&mut buf[read_total..]) {
            Ok(0) => break,
            Ok(n) => read_total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(read_total)
}

/// Encrypts a stream in bounded chunks (`chunk_size`) using a framed chunk sequence:
/// `[24B header] || repeat([4B u32 LE chunk_ct_len][chunk_ct])`.
///
/// Returns `(total_plaintext_bytes, total_ciphertext_bytes_written)`.
///
/// # Errors
///
/// Returns [`SakError`] on invalid chunk size or I/O/cipher error.
pub fn encrypt_framed_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    key: &Key,
    chunk_size: usize,
    aad_prefix: &[u8],
) -> SakResult<(u64, u64)> {
    if chunk_size == 0 || chunk_size > 16 * 1024 * 1024 {
        return Err(SakError::new(
            SakErrorCode::EInvalidInput,
            "Invalid streaming chunk size.",
        ));
    }

    let (mut push, header) = SecretStreamPush::init(key);
    writer.write_all(&header)?;
    let mut written: u64 = STREAM_HEADER_LEN as u64;

    let mut pt_curr = vec![0u8; chunk_size];
    let mut pt_next = vec![0u8; chunk_size];
    let mut ct_buf = vec![0u8; chunk_size + STREAM_ABYTES];

    let mut curr_len = read_chunk_exact(reader, &mut pt_curr)?;
    let mut total_pt = curr_len as u64;

    if curr_len == 0 {
        // Empty 0-byte payload still receives an authenticated TAG_FINAL frame.
        let ct_len = push.push_into(&[], &mut ct_buf, Some(aad_prefix), true)?;
        writer.write_all(&(ct_len as u32).to_le_bytes())?;
        writer.write_all(&ct_buf[..ct_len])?;
        written += 4 + (ct_len as u64);
        return Ok((0, written));
    }

    loop {
        let next_len = read_chunk_exact(reader, &mut pt_next)?;
        let is_final = next_len == 0;
        let ct_len = push.push_into(
            &pt_curr[..curr_len],
            &mut ct_buf,
            Some(aad_prefix),
            is_final,
        )?;
        writer.write_all(&(ct_len as u32).to_le_bytes())?;
        writer.write_all(&ct_buf[..ct_len])?;
        written += 4 + (ct_len as u64);

        if is_final {
            break;
        }
        std::mem::swap(&mut pt_curr, &mut pt_next);
        curr_len = next_len;
        total_pt += next_len as u64;
    }

    Ok((total_pt, written))
}

/// Decrypts a framed secretstream (`encrypt_framed_stream`), verifying `TAG_FINAL` and exact stream end.
///
/// # Errors
///
/// Returns [`SakErrorCode::EAuthFailed`] on truncation, reordering, trailing garbage, or tag mismatch.
pub fn decrypt_framed_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    key: &Key,
    max_chunk_size: usize,
    aad_prefix: &[u8],
) -> SakResult<u64> {
    let mut header = [0u8; STREAM_HEADER_LEN];
    if read_chunk_exact(reader, &mut header)? != STREAM_HEADER_LEN {
        return Err(SakError::new(
            SakErrorCode::EAuthFailed,
            "Truncated secretstream header.",
        ));
    }

    let max_ct_len = max_chunk_size
        .checked_add(STREAM_ABYTES)
        .ok_or_else(|| SakError::new(SakErrorCode::EInvalidInput, "Max chunk size overflow."))?;

    let mut pull = SecretStreamPull::init(&header, key);
    let mut ct_buf = vec![0u8; max_ct_len];
    let mut pt_buf = vec![0u8; max_chunk_size];
    let mut total_pt = 0u64;

    loop {
        let mut len_bytes = [0u8; 4];
        let n_len = read_chunk_exact(reader, &mut len_bytes)?;
        if n_len == 0 {
            break;
        }
        if n_len != 4 {
            return Err(SakError::new(
                SakErrorCode::EAuthFailed,
                "Truncated chunk length prefix.",
            ));
        }

        let ct_len = u32::from_le_bytes(len_bytes) as usize;
        if ct_len < STREAM_ABYTES || ct_len > max_ct_len {
            return Err(SakError::new(
                SakErrorCode::EAuthFailed,
                "Encrypted chunk length is outside valid bounds.",
            ));
        }

        if read_chunk_exact(reader, &mut ct_buf[..ct_len])? != ct_len {
            return Err(SakError::new(
                SakErrorCode::EAuthFailed,
                "Unexpected EOF inside encrypted chunk.",
            ));
        }

        let (pt_len, is_final) =
            pull.pull_into(&ct_buf[..ct_len], &mut pt_buf, Some(aad_prefix))?;
        if pt_len > 0 {
            writer.write_all(&pt_buf[..pt_len])?;
            total_pt += pt_len as u64;
        }
        if is_final {
            // Confirm no trailing bytes exist past TAG_FINAL.
            let mut extra = [0u8; 1];
            if read_chunk_exact(reader, &mut extra)? != 0 {
                return Err(SakError::new(
                    SakErrorCode::EAuthFailed,
                    "Unexpected trailing bytes after authenticated stream end.",
                ));
            }
            return Ok(total_pt);
        }
    }

    if !pull.is_finalized() {
        return Err(SakError::new(
            SakErrorCode::EAuthFailed,
            "Stream truncated before final authenticated chunk.",
        ));
    }

    Ok(total_pt)
}
