# SAKRYPT `.sak` v1 Parser Fuzz Harness (§25)

Continuous libFuzzer target testing `sakrypt_core::container::parse_container_reader` against arbitrary untrusted bytes, truncated inputs, integer-overflow section bounds, and malformed recipient tables.

## Running (Linux/WSL or nightly Windows with `cargo-fuzz`)

```bash
cargo +nightly fuzz run parse_sak --manifest-path tests/fuzz/Cargo.toml corpus/parse_sak -- -max_total_time=60
```

In standard workspace CI without `cargo-fuzz`, `crates/sakrypt-core/tests/large_file_and_crash.rs` executes 5,000 deterministic adversarial mutations seeded from committed `.sak` test vectors.
