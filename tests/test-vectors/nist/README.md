# NIST ACVP FIPS 203 & FIPS 204 Known-Answer Test Vectors

These files are official NIST Automated Cryptographic Validation Protocol (ACVP) internal-projection test vectors sourced from `usnistgov/ACVP-Server` at commit `65370b861b96efd30dfe0daae607bde26a78a5c8`:

- `ml-kem-keygen-fips203.json` (`ML-KEM-keyGen-FIPS203/internalProjection.json`)
- `ml-kem-encap-decap-fips203.json` (`ML-KEM-encapDecap-FIPS203/internalProjection.json`)
- `ml-dsa-keygen-fips204.json` (`ML-DSA-keyGen-FIPS204/internalProjection.json`)
- `ml-dsa-siggen-fips204.json` (`ML-DSA-sigGen-FIPS204/internalProjection.json`)
- `ml-dsa-sigver-fips204.json` (`ML-DSA-sigVer-FIPS204/internalProjection.json`)

`crates/sakrypt-core/tests/kat_vectors.rs` validates all groups (`ML-KEM-512/768/1024`, `ML-DSA-44/65/87`) offline during `cargo test`.
