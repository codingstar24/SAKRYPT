//! Isolated Lattice Laboratory benchmark module (ADR-004).
//!
//! Executes ephemeral in-memory benchmarks across ML-KEM-512/768/1024 and ML-DSA-44/65/87
//! on throwaway keys. Shares zero code with production keystore or container modules.

use std::time::Instant;

use ml_dsa::{
    MlDsa44, MlDsa65, MlDsa87, Signature, SigningKey, signature::Signer, signature::Verifier,
};
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{DecapsulationKey, KeyExport as _, MlKem512, MlKem768, MlKem1024};
use serde::{Deserialize, Serialize};

use crate::{SakError, SakErrorCode, SakResult};

/// Benchmark telemetry returned to the Lattice Laboratory UI (§10 M10).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LabBenchmarkResult {
    /// Parameter set name (e.g., `ML-KEM-1024`, `ML-DSA-87`).
    pub algorithm: String,
    /// Algorithm family (`ML-KEM` or `ML-DSA`).
    pub family: String,
    /// Iteration count executed.
    pub iterations: u32,
    /// Mean key generation latency in microseconds.
    pub keygen_us: f64,
    /// First operation label (`Encapsulate` or `Sign`).
    pub op1_label: String,
    /// Mean first operation latency in microseconds.
    pub op1_us: f64,
    /// Second operation label (`Decapsulate` or `Verify`).
    pub op2_label: String,
    /// Mean second operation latency in microseconds.
    pub op2_us: f64,
    /// Encapsulation / verifying key size in bytes.
    pub public_key_bytes: usize,
    /// Decapsulation / signing seed representation size in bytes.
    pub secret_key_bytes: usize,
    /// Ciphertext or signature size in bytes.
    pub artifact_bytes: usize,
    /// Approximate stack/heap footprint in KiB for the working set.
    pub estimated_peak_mem_kb: f64,
    /// CPU target string.
    pub cpu_brand: String,
    /// Benchmark completion epoch seconds.
    pub timestamp: String,
}

macro_rules! bench_kem_param {
    ($name:expr, $param:ty, $iterations:expr, $seed:expr) => {{
        let iterations = $iterations;
        let seed = $seed;

        let t0 = Instant::now();
        let mut dk = DecapsulationKey::<$param>::from_seed(seed.into());
        for _ in 1..iterations {
            dk = DecapsulationKey::<$param>::from_seed(seed.into());
        }
        let keygen_us = t0.elapsed().as_secs_f64() * 1_000_000.0 / f64::from(iterations);

        let ek = dk.encapsulation_key().clone();
        let t1 = Instant::now();
        let (mut ct, mut _ss) = ek.encapsulate();
        for _ in 1..iterations {
            let pair = ek.encapsulate();
            ct = pair.0;
            _ss = pair.1;
        }
        let op1_us = t1.elapsed().as_secs_f64() * 1_000_000.0 / f64::from(iterations);

        let t2 = Instant::now();
        for _ in 0..iterations {
            let _dec = dk.decapsulate(&ct);
        }
        let op2_us = t2.elapsed().as_secs_f64() * 1_000_000.0 / f64::from(iterations);

        let pk_len = ek.to_bytes().len();
        let ct_len = ct.as_slice().len();

        LabBenchmarkResult {
            algorithm: $name.to_string(),
            family: "ML-KEM".to_string(),
            iterations,
            keygen_us,
            op1_label: "Encapsulate".to_string(),
            op1_us,
            op2_label: "Decapsulate".to_string(),
            op2_us,
            public_key_bytes: pk_len,
            secret_key_bytes: 64,
            artifact_bytes: ct_len,
            estimated_peak_mem_kb: ((pk_len + ct_len + 4096) as f64) / 1024.0,
            cpu_brand: std::env::consts::ARCH.to_string(),
            timestamp: format!(
                "{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs())
            ),
        }
    }};
}

fn bench_dsa<P: ml_dsa::MlDsaParams>(
    name: &str,
    iterations: u32,
    seed: [u8; 32],
) -> SakResult<LabBenchmarkResult> {
    let msg = b"SAKRYPT-LATTICE-LAB-BENCHMARK-PAYLOAD";
    let t0 = Instant::now();
    let mut sk = SigningKey::<P>::from_seed(&seed.into());
    for _ in 1..iterations {
        sk = SigningKey::<P>::from_seed(&seed.into());
    }
    let keygen_us = t0.elapsed().as_secs_f64() * 1_000_000.0 / f64::from(iterations);

    let vk = sk.as_ref().clone();
    let t1 = Instant::now();
    let mut sig: Signature<P> = sk
        .try_sign(msg)
        .map_err(|_| SakError::new(SakErrorCode::ECrypto, "Lab benchmark signing failed."))?;
    for _ in 1..iterations {
        sig = sk
            .try_sign(msg)
            .map_err(|_| SakError::new(SakErrorCode::ECrypto, "Lab benchmark signing failed."))?;
    }
    let op1_us = t1.elapsed().as_secs_f64() * 1_000_000.0 / f64::from(iterations);

    let t2 = Instant::now();
    for _ in 0..iterations {
        let _ok = vk.verify(msg, &sig);
    }
    let op2_us = t2.elapsed().as_secs_f64() * 1_000_000.0 / f64::from(iterations);

    let pk_len = vk.to_bytes().len();
    let sig_len = sig.encode().len();

    Ok(LabBenchmarkResult {
        algorithm: name.to_string(),
        family: "ML-DSA".to_string(),
        iterations,
        keygen_us,
        op1_label: "Sign".to_string(),
        op1_us,
        op2_label: "Verify".to_string(),
        op2_us,
        public_key_bytes: pk_len,
        secret_key_bytes: 32,
        artifact_bytes: sig_len,
        estimated_peak_mem_kb: ((pk_len + sig_len + 16384) as f64) / 1024.0,
        cpu_brand: std::env::consts::ARCH.to_string(),
        timestamp: format!(
            "{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        ),
    })
}

/// Runs local CPU benchmarks for all 6 NIST PQC parameter sets (`ML-KEM-512/768/1024`, `ML-DSA-44/65/87`).
///
/// # Errors
///
/// Returns [`SakErrorCode::EInvalidInput`] if `iterations == 0 || iterations > 500`.
pub fn run_lab_benchmarks(iterations: u32) -> SakResult<Vec<LabBenchmarkResult>> {
    if iterations == 0 || iterations > 500 {
        return Err(SakError::new(
            SakErrorCode::EInvalidInput,
            "Benchmark iterations must be between 1 and 500.",
        ));
    }
    let kem_seed = [0x42u8; 64];
    let dsa_seed = [0x24u8; 32];

    Ok(vec![
        bench_kem_param!("ML-KEM-512", MlKem512, iterations, kem_seed),
        bench_kem_param!("ML-KEM-768", MlKem768, iterations, kem_seed),
        bench_kem_param!("ML-KEM-1024", MlKem1024, iterations, kem_seed),
        bench_dsa::<MlDsa44>("ML-DSA-44", iterations, dsa_seed)?,
        bench_dsa::<MlDsa65>("ML-DSA-65", iterations, dsa_seed)?,
        bench_dsa::<MlDsa87>("ML-DSA-87", iterations, dsa_seed)?,
    ])
}
