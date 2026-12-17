# SAKRYPT `.sak` v1 & `.saksig` Test Vectors (`PQ1`)

Deterministic container interoperability fixtures verified by `crates/sakrypt-core/tests/container_vectors.rs`:

- `sample_payload.txt` — Reference plaintext file
- `vector_alice.sakpub` & `vector_alice_seeds.json` — Synthetic test-vector identity (`ML-KEM-1024` + `ML-DSA-87`) for offline decryption checks
- `recipient_1.sak` — Single-recipient (`ML-KEM-1024`) `.sak` container
- `password_argon2_fast.sak` — Password-encrypted container (`sakrypt-v1-test-vector-passphrase`)
- `signed_embedded.sak` — Container with embedded `ML-DSA-87` signature in Section 07
- `privacy_padded_64kb.sak` — Privacy Mode opaque recipient slot + 64 KiB padding bucket
- `multi_5_recipients.sak` — 6-recipient (`Vector Alice` + 5 recipients) container
- `sample_payload.txt.saksig` — Detached `ML-DSA-87` `.saksig` signature over `sample_payload.txt`
