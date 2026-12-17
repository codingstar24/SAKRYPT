//! Criterion micro-benchmarks for `sakrypt-core` (§5 P5, §8.6).

#![allow(missing_docs, clippy::unwrap_used)]

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use ml_dsa::{
    MlDsa87, SigningKey as DsaSigningKey, signature::Signer as _, signature::Verifier as _,
};
use ml_kem::kem::{Decapsulate as _, Encapsulate as _};
use ml_kem::{DecapsulationKey, MlKem1024};

use sakrypt_core::stream::{STREAM_ABYTES, SecretStreamPull, SecretStreamPush};

fn bench_secretstream(c: &mut Criterion) {
    let mut group = c.benchmark_group("xchacha20_poly1305_secretstream");
    let key = [0x42u8; 32];

    for chunk_mib in [1usize, 4, 8] {
        let size = chunk_mib * 1024 * 1024;
        let pt = vec![0xA5u8; size];
        let mut ct = vec![0u8; size + STREAM_ABYTES];
        let mut recovered = vec![0u8; size];

        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(
            BenchmarkId::new("encrypt", format!("{chunk_mib}MiB")),
            &size,
            |b, _| {
                b.iter(|| {
                    let (mut push, _hdr) = SecretStreamPush::init(&key);
                    push.push_into(black_box(&pt), &mut ct, None, true).unwrap();
                    black_box(&ct);
                });
            },
        );

        let (mut push, hdr) = SecretStreamPush::init(&key);
        push.push_into(&pt, &mut ct, None, true).unwrap();

        group.bench_with_input(
            BenchmarkId::new("decrypt", format!("{chunk_mib}MiB")),
            &size,
            |b, _| {
                b.iter(|| {
                    let mut pull = SecretStreamPull::init(&hdr, &key);
                    pull.pull_into(black_box(&ct), &mut recovered, None)
                        .unwrap();
                    black_box(&recovered);
                });
            },
        );
    }
    group.finish();
}

fn bench_pqc_primitives(c: &mut Criterion) {
    let mut group = c.benchmark_group("pq1_primitives");
    let kem_seed = [0x11u8; 64];
    let dsa_seed = [0x22u8; 32];
    let msg = b"SAKRYPT PQ1 canonical benchmark header digest";

    let dk = DecapsulationKey::<MlKem1024>::from_seed(kem_seed.into());
    let ek = dk.encapsulation_key().clone();
    let (ct, _) = ek.encapsulate();

    group.bench_function("ml_kem_1024_keygen", |b| {
        b.iter(|| {
            black_box(DecapsulationKey::<MlKem1024>::from_seed(
                black_box(kem_seed).into(),
            ))
        });
    });
    group.bench_function("ml_kem_1024_encapsulate", |b| {
        b.iter(|| black_box(ek.encapsulate()));
    });
    group.bench_function("ml_kem_1024_decapsulate", |b| {
        b.iter(|| black_box(dk.decapsulate(black_box(&ct))));
    });

    let sk = DsaSigningKey::<MlDsa87>::from_seed(&dsa_seed.into());
    let vk = sk.as_ref().clone();
    let sig = sk.try_sign(msg).unwrap();

    group.bench_function("ml_dsa_87_keygen", |b| {
        b.iter(|| {
            black_box(DsaSigningKey::<MlDsa87>::from_seed(
                black_box(&dsa_seed).into(),
            ))
        });
    });
    group.bench_function("ml_dsa_87_sign", |b| {
        b.iter(|| black_box(sk.try_sign(black_box(msg)).unwrap()));
    });
    group.bench_function("ml_dsa_87_verify", |b| {
        b.iter(|| vk.verify(black_box(msg), black_box(&sig)).unwrap());
    });

    group.finish();
}

criterion_group!(benches, bench_secretstream, bench_pqc_primitives);
criterion_main!(benches);
