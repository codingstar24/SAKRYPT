import { describe, expect, it } from "vitest";
import {
  benchmarksToCsv,
  gaussReduce2D,
  PQC_PARAMETER_SUITE,
  project3DLatticePoints,
  runToyLllExperiment,
  runToyLweSimulation,
  solveCvp2D,
} from "@lattice-lab/latticeMath";

describe("Lattice Laboratory math utilities", () => {
  it("Lagrange-Gauss reduction preserves |det| and boosts orthogonality", () => {
    const b1: [number, number] = [44, 14];
    const b2: [number, number] = [44 * 5 + 18, 14 * 5 + 36];
    const res = gaussReduce2D(b1, b2);

    expect(Math.abs(res.initial.det - res.reduced.det)).toBeLessThan(1e-6);
    expect(res.reduced.hadamardRatio).toBeGreaterThan(res.initial.hadamardRatio);

    const cvp = solveCvp2D(b1, b2, res.reduced.b1, res.reduced.b2, [70, -52]);
    expect(cvp.babaiGoodDist).toBeLessThanOrEqual(cvp.babaiBadDist + 1e-6);
    expect(cvp.exactClosestDist).toBeLessThanOrEqual(cvp.babaiGoodDist + 1e-6);
  });

  it("projects a 3D grid cleanly and produces bounded Toy LWE / LLL results", () => {
    const pts = project3DLatticePoints([1, 0, 0], [0, 1, 0], [0, 0, 1], 5, 0.4, 0.3, 12);
    expect(pts.length).toBe(11 * 11 * 11);

    const lweClean = runToyLweSimulation(97, 6, 4, 1);
    expect(lweClean.sampleRows.every((r) => r.recoveredOk)).toBe(true);

    const lll = runToyLllExperiment(4, 7);
    expect(lll.reducedOrthogonalityDefect).toBeLessThanOrEqual(
      lll.initialOrthogonalityDefect + 1e-6,
    );
  });

  it("formats NIST FIPS 203/204 suite and CSV benchmark exports cleanly", () => {
    expect(PQC_PARAMETER_SUITE.length).toBe(6);
    const csv = benchmarksToCsv([
      {
        algorithm: "ML-KEM-1024",
        family: "ML-KEM",
        iterations: 5,
        keygenUs: 17.2,
        op1Label: "Encapsulate",
        op1Us: 6.1,
        op2Label: "Decapsulate",
        op2Us: 10.5,
        publicKeyBytes: 1568,
        secretKeyBytes: 3168,
        artifactBytes: 1568,
        estimatedPeakMemKb: 24,
        cpuBrand: "x86_64",
        timestamp: "1700000000",
      },
    ]);
    expect(csv).toContain("algorithm,family");
    expect(csv).toContain("ML-KEM-1024,ML-KEM,5,17.20");
  });
});
