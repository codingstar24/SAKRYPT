export interface LabBenchmarkRow {
  algorithm: string;
  family: string;
  iterations: number;
  keygenUs: number;
  op1Label: string;
  op1Us: number;
  op2Label: string;
  op2Us: number;
  publicKeyBytes: number;
  secretKeyBytes: number;
  artifactBytes: number;
  estimatedPeakMemKb: number;
  cpuBrand: string;
  timestamp: string;
}

export type Vec2 = [number, number];
export type Vec3 = [number, number, number];

export interface Basis2DMetrics {
  b1: Vec2;
  b2: Vec2;
  det: number;
  norm1: number;
  norm2: number;
  hadamardRatio: number;
}

export interface GaussReductionResult {
  initial: Basis2DMetrics;
  reduced: Basis2DMetrics;
  steps: Array<{ b1: Vec2; b2: Vec2; mu: number }>;
}

export interface Cvp2DComparison {
  target: Vec2;
  babaiBadPoint: Vec2;
  babaiBadDist: number;
  babaiGoodPoint: Vec2;
  babaiGoodDist: number;
  exactClosestPoint: Vec2;
  exactClosestDist: number;
}

export interface ProjectedPoint3D {
  sx: number;
  sy: number;
  depth: number;
  isOrigin: boolean;
}

export interface LweSimulationResult {
  q: number;
  n: number;
  secret: number[];
  noiseBound: number;
  marginThreshold: number;
  sampleRows: Array<{
    aRow: number[];
    bVal: number;
    noiseTerm: number;
    recoveredOk: boolean;
  }>;
  sweepCurve: Array<{
    noiseAmp: number;
    decodeSuccessPct: number;
  }>;
}

export interface ToyLllResult {
  dimension: number;
  steps: number;
  initialNorms: number[];
  reducedNorms: number[];
  initialOrthogonalityDefect: number;
  reducedOrthogonalityDefect: number;
}

export interface PqcParameterSpec {
  name: string;
  family: "ML-KEM" | "ML-DSA";
  fips: string;
  nistLevel: "Cat 1 (AES-128)" | "Cat 3 (AES-192)" | "Cat 5 (AES-256)";
  ringN: number;
  moduleRank: string;
  modulusQ: number;
  publicKeyBytes: number;
  secretKeyBytes: number;
  artifactBytes: number;
  artifactLabel: string;
  notes: string;
}

export const PQC_PARAMETER_SUITE: readonly PqcParameterSpec[] = [
  {
    name: "ML-KEM-512",
    family: "ML-KEM",
    fips: "FIPS 203",
    nistLevel: "Cat 1 (AES-128)",
    ringN: 256,
    moduleRank: "k = 2",
    modulusQ: 3329,
    publicKeyBytes: 800,
    secretKeyBytes: 1632,
    artifactBytes: 768,
    artifactLabel: "Ciphertext",
    notes: "Smallest lattice KEM profile (512 lattice dimension).",
  },
  {
    name: "ML-KEM-768",
    family: "ML-KEM",
    fips: "FIPS 203",
    nistLevel: "Cat 3 (AES-192)",
    ringN: 256,
    moduleRank: "k = 3",
    modulusQ: 3329,
    publicKeyBytes: 1184,
    secretKeyBytes: 2400,
    artifactBytes: 1088,
    artifactLabel: "Ciphertext",
    notes: "Balanced Category 3 default in many TLS deployments.",
  },
  {
    name: "ML-KEM-1024",
    family: "ML-KEM",
    fips: "FIPS 203",
    nistLevel: "Cat 5 (AES-256)",
    ringN: 256,
    moduleRank: "k = 4",
    modulusQ: 3329,
    publicKeyBytes: 1568,
    secretKeyBytes: 3168,
    artifactBytes: 1568,
    artifactLabel: "Ciphertext",
    notes: "Active in SAKRYPT PQ1 — 1,024-dimensional Module-LWE.",
  },
  {
    name: "ML-DSA-44",
    family: "ML-DSA",
    fips: "FIPS 204",
    nistLevel: "Cat 1 (AES-128)",
    ringN: 256,
    moduleRank: "(k, l) = (4, 4)",
    modulusQ: 8380417,
    publicKeyBytes: 1312,
    secretKeyBytes: 2560,
    artifactBytes: 2420,
    artifactLabel: "Signature",
    notes: "Fastest Module-LWE / Module-SIS signature parameter set.",
  },
  {
    name: "ML-DSA-65",
    family: "ML-DSA",
    fips: "FIPS 204",
    nistLevel: "Cat 3 (AES-192)",
    ringN: 256,
    moduleRank: "(k, l) = (6, 5)",
    modulusQ: 8380417,
    publicKeyBytes: 1952,
    secretKeyBytes: 4032,
    artifactBytes: 3309,
    artifactLabel: "Signature",
    notes: "Medium-margin Category 3 lattice signatures.",
  },
  {
    name: "ML-DSA-87",
    family: "ML-DSA",
    fips: "FIPS 204",
    nistLevel: "Cat 5 (AES-256)",
    ringN: 256,
    moduleRank: "(k, l) = (8, 7)",
    modulusQ: 8380417,
    publicKeyBytes: 2592,
    secretKeyBytes: 4896,
    artifactBytes: 4627,
    artifactLabel: "Signature",
    notes: "Active in SAKRYPT PQ1 — highest security margin.",
  },
];

function dot2(a: Vec2, b: Vec2): number {
  return a[0] * b[0] + a[1] * b[1];
}

function norm2(v: Vec2): number {
  return Math.hypot(v[0], v[1]);
}

export function measureBasis2D(b1: Vec2, b2: Vec2): Basis2DMetrics {
  const det = Math.abs(b1[0] * b2[1] - b1[1] * b2[0]);
  const n1 = Math.max(1e-9, norm2(b1));
  const n2 = Math.max(1e-9, norm2(b2));
  const hadamardRatio = Math.sqrt(det / (n1 * n2));
  return { b1, b2, det, norm1: n1, norm2: n2, hadamardRatio };
}

/**
 * Runs exact Lagrange-Gauss 2D lattice basis reduction without mutating inputs.
 */
export function gaussReduce2D(v1: Vec2, v2: Vec2): GaussReductionResult {
  const initial = measureBasis2D(v1, v2);
  let a: Vec2 = [...v1];
  let b: Vec2 = [...v2];
  const steps: Array<{ b1: Vec2; b2: Vec2; mu: number }> = [];

  for (let iter = 0; iter < 64; iter += 1) {
    if (dot2(b, b) < dot2(a, a)) {
      const tmp = a;
      a = b;
      b = tmp;
    }
    const denom = dot2(a, a);
    if (denom <= 1e-9) break;
    const mu = Math.round(dot2(a, b) / denom);
    if (mu === 0) break;
    b = [b[0] - mu * a[0], b[1] - mu * a[1]];
    steps.push({ b1: [...a], b2: [...b], mu });
  }
  return {
    initial,
    reduced: measureBasis2D(a, b),
    steps,
  };
}

function babaiRound2D(b1: Vec2, b2: Vec2, target: Vec2): Vec2 {
  const det = b1[0] * b2[1] - b1[1] * b2[0];
  if (Math.abs(det) < 1e-9) return [0, 0];
  // Solve [b1 b2] * [u1; u2] = target
  const u1 = (target[0] * b2[1] - target[1] * b2[0]) / det;
  const u2 = (-target[0] * b1[1] + target[1] * b1[0]) / det;
  const c1 = Math.round(u1);
  const c2 = Math.round(u2);
  return [c1 * b1[0] + c2 * b2[0], c1 * b1[1] + c2 * b2[1]];
}

/**
 * Compares Babai rounding on a skewed vs reduced basis against exhaustive nearest lattice neighbor.
 */
export function solveCvp2D(
  bad1: Vec2,
  bad2: Vec2,
  good1: Vec2,
  good2: Vec2,
  target: Vec2,
): Cvp2DComparison {
  const babaiBadPoint = babaiRound2D(bad1, bad2, target);
  const babaiGoodPoint = babaiRound2D(good1, good2, target);

  let exactClosestPoint: Vec2 = [0, 0];
  let exactClosestDist = Number.POSITIVE_INFINITY;
  for (let i = -8; i <= 8; i += 1) {
    for (let j = -8; j <= 8; j += 1) {
      const p: Vec2 = [i * good1[0] + j * good2[0], i * good1[1] + j * good2[1]];
      const d = Math.hypot(p[0] - target[0], p[1] - target[1]);
      if (d < exactClosestDist) {
        exactClosestDist = d;
        exactClosestPoint = p;
      }
    }
  }

  return {
    target,
    babaiBadPoint,
    babaiBadDist: Math.hypot(babaiBadPoint[0] - target[0], babaiBadPoint[1] - target[1]),
    babaiGoodPoint,
    babaiGoodDist: Math.hypot(babaiGoodPoint[0] - target[0], babaiGoodPoint[1] - target[1]),
    exactClosestPoint,
    exactClosestDist,
  };
}

/**
 * Projects an integer grid [-halfRange..halfRange]^3 spanned by (b1, b2, b3) with 3D yaw/pitch.
 */
export function project3DLatticePoints(
  b1: Vec3,
  b2: Vec3,
  b3: Vec3,
  halfRange: number,
  yawRad: number,
  pitchRad: number,
  scale: number,
): ProjectedPoint3D[] {
  const cosY = Math.cos(yawRad);
  const sinY = Math.sin(yawRad);
  const cosP = Math.cos(pitchRad);
  const sinP = Math.sin(pitchRad);

  const pts: ProjectedPoint3D[] = [];
  for (let i = -halfRange; i <= halfRange; i += 1) {
    for (let j = -halfRange; j <= halfRange; j += 1) {
      for (let k = -halfRange; k <= halfRange; k += 1) {
        const x = i * b1[0] + j * b2[0] + k * b3[0];
        const y = i * b1[1] + j * b2[1] + k * b3[1];
        const z = i * b1[2] + j * b2[2] + k * b3[2];

        const x1 = x * cosY + z * sinY;
        const z1 = -x * sinY + z * cosY;
        const y2 = y * cosP - z1 * sinP;
        const z2 = y * sinP + z1 * cosP;

        const persp = scale / (1 + z2 * 0.04);
        pts.push({
          sx: x1 * persp,
          sy: y2 * persp,
          depth: z2,
          isOrigin: i === 0 && j === 0 && k === 0,
        });
      }
    }
  }
  pts.sort((p, q) => q.depth - p.depth);
  return pts;
}

function detPrng(seed: number): () => number {
  let s = (seed >>> 0) || 1;
  return () => {
    s = (Math.imul(1664525, s) + 1013904223) >>> 0;
    return s / 4294967296;
  };
}

/**
 * Deterministic toy LWE simulator over Z_q showing error growth vs q/4 decryption threshold.
 */
export function runToyLweSimulation(
  q: number,
  n: number,
  noiseAmp: number,
  seed: number,
): LweSimulationResult {
  const rand = detPrng(seed);
  const secret: number[] = Array.from({ length: n }, () => Math.floor(rand() * q));
  const halfQ = Math.floor(q / 2);
  const marginThreshold = Math.floor(q / 4);

  const sampleRows: LweSimulationResult["sampleRows"] = [];
  for (let r = 0; r < 8; r += 1) {
    const aRow = Array.from({ length: n }, () => Math.floor(rand() * q));
    const noiseTerm = Math.round((rand() * 2 - 1) * noiseAmp);
    let inner = 0;
    for (let i = 0; i < n; i += 1) {
      inner += (aRow[i] ?? 0) * (secret[i] ?? 0);
    }
    const bit = r % 2;
    const bVal = (((inner + noiseTerm + bit * halfQ) % q) + q) % q;
    const decryptedRaw = (((bVal - inner) % q) + q) % q;
    const centered = decryptedRaw > halfQ ? decryptedRaw - q : decryptedRaw;
    const recoveredBit = Math.abs(Math.abs(centered) - halfQ) < Math.abs(centered) ? 1 : 0;
    sampleRows.push({
      aRow,
      bVal,
      noiseTerm,
      recoveredOk: recoveredBit === bit,
    });
  }

  const maxAmp = Math.max(20, Math.ceil(q * 0.4));
  const sweepCurve: LweSimulationResult["sweepCurve"] = [];
  const step = Math.max(1, Math.floor(maxAmp / 12));
  for (let amp = 0; amp <= maxAmp; amp += step) {
    let ok = 0;
    const trials = 120;
    for (let t = 0; t < trials; t += 1) {
      const err = Math.round((rand() * 2 - 1) * amp);
      if (Math.abs(err) < marginThreshold) ok += 1;
    }
    sweepCurve.push({
      noiseAmp: amp,
      decodeSuccessPct: (ok / trials) * 100,
    });
  }

  return {
    q,
    n,
    secret,
    noiseBound: noiseAmp,
    marginThreshold,
    sampleRows,
    sweepCurve,
  };
}

function vecNorm(v: number[]): number {
  let acc = 0;
  for (const x of v) acc += x * x;
  return Math.sqrt(acc);
}

function vecDot(a: number[], b: number[]): number {
  let acc = 0;
  for (let i = 0; i < a.length; i += 1) {
    acc += (a[i] ?? 0) * (b[i] ?? 0);
  }
  return acc;
}

/**
 * Small-dimension educational LLL reducer (d = 2..6) illustrating orthogonality defect drop.
 */
export function runToyLllExperiment(dimension: number, seed: number): ToyLllResult {
  const d = Math.max(2, Math.min(6, dimension));
  const rand = detPrng(seed + d * 97);
  // Start with skewed unimodular-like integer basis
  const basis: number[][] = Array.from({ length: d }, (_, r) =>
    Array.from({ length: d }, (__, c) => {
      if (r === c) return 6 + Math.floor(rand() * 7);
      return c < r ? Math.floor(rand() * 40) - 20 : 0;
    }),
  );
  // Add shear mixing across rows
  for (let r = 1; r < d; r += 1) {
    const prev = basis[r - 1] ?? [];
    const cur = basis[r] ?? [];
    const factor = (r % 2 === 0 ? 2 : -3);
    for (let c = 0; c < d; c += 1) {
      cur[c] = (cur[c] ?? 0) + factor * (prev[c] ?? 0);
    }
  }

  const initialNorms = basis.map(vecNorm);
  const prodNorm = (ns: number[]) => ns.reduce((a, b) => a * b, 1);

  // Gram-Schmidt helper
  const gsOrth = (b: number[][]) => {
    const bStar: number[][] = [];
    const mu: number[][] = Array.from({ length: d }, () => Array<number>(d).fill(0));
    for (let i = 0; i < d; i += 1) {
      const v = [...(b[i] ?? [])];
      for (let j = 0; j < i; j += 1) {
        const starJ = bStar[j] ?? [];
        const denom = vecDot(starJ, starJ) || 1;
        const coeff = vecDot(b[i] ?? [], starJ) / denom;
        const muRow = mu[i];
        if (muRow) muRow[j] = coeff;
        for (let c = 0; c < d; c += 1) {
          v[c] = (v[c] ?? 0) - coeff * (starJ[c] ?? 0);
        }
      }
      bStar.push(v);
    }
    return { bStar, mu };
  };

  let { bStar, mu } = gsOrth(basis);
  const detEstimate = prodNorm(bStar.map(vecNorm)) || 1;
  let k = 1;
  let steps = 0;
  const delta = 0.75;

  while (k < d && steps < 400) {
    steps += 1;
    for (let j = k - 1; j >= 0; j -= 1) {
      const muj = mu[k]?.[j] ?? 0;
      const qInt = Math.round(muj);
      if (qInt !== 0) {
        const bk = basis[k] ?? [];
        const bj = basis[j] ?? [];
        for (let c = 0; c < d; c += 1) {
          bk[c] = (bk[c] ?? 0) - qInt * (bj[c] ?? 0);
        }
        ({ bStar, mu } = gsOrth(basis));
      }
    }
    const lhs = vecDot(bStar[k] ?? [], bStar[k] ?? []);
    const muk1 = mu[k]?.[k - 1] ?? 0;
    const rhs = (delta - muk1 * muk1) * vecDot(bStar[k - 1] ?? [], bStar[k - 1] ?? []);
    if (lhs >= rhs) {
      k += 1;
    } else {
      const tmp = basis[k];
      const prev = basis[k - 1];
      if (tmp && prev) {
        basis[k] = prev;
        basis[k - 1] = tmp;
      }
      ({ bStar, mu } = gsOrth(basis));
      k = Math.max(1, k - 1);
    }
  }

  const reducedNorms = basis.map(vecNorm);
  return {
    dimension: d,
    steps,
    initialNorms,
    reducedNorms,
    initialOrthogonalityDefect: prodNorm(initialNorms) / detEstimate,
    reducedOrthogonalityDefect: prodNorm(reducedNorms) / detEstimate,
  };
}

export function benchmarksToCsv(rows: readonly LabBenchmarkRow[]): string {
  const header = [
    "algorithm",
    "family",
    "iterations",
    "keygen_us",
    "op1_label",
    "op1_us",
    "op2_label",
    "op2_us",
    "public_key_bytes",
    "secret_key_bytes",
    "artifact_bytes",
    "estimated_peak_mem_kb",
    "cpu_brand",
    "timestamp",
  ].join(",");
  const lines = rows.map((r) =>
    [
      r.algorithm,
      r.family,
      String(r.iterations),
      r.keygenUs.toFixed(2),
      r.op1Label,
      r.op1Us.toFixed(2),
      r.op2Label,
      r.op2Us.toFixed(2),
      String(r.publicKeyBytes),
      String(r.secretKeyBytes),
      String(r.artifactBytes),
      r.estimatedPeakMemKb.toFixed(2),
      `"${r.cpuBrand.replace(/"/g, '""')}"`,
      r.timestamp,
    ].join(","),
  );
  return [header, ...lines].join("\n");
}
