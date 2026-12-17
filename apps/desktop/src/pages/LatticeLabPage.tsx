import { useEffect, useMemo, useRef, useState } from "react";
import { Atom, BarChart3, BookOpen, Cpu, Download, RefreshCw } from "lucide-react";
import { parseSakError, type LabBenchmarkResult } from "@sakrypt/shared";
import {
  benchmarksToCsv,
  gaussReduce2D,
  PQC_PARAMETER_SUITE,
  project3DLatticePoints,
  runToyLllExperiment,
  runToyLweSimulation,
  solveCvp2D,
  type Vec2,
} from "@lattice-lab/latticeMath";
import { Badge, Banner, Button, Card, SegmentedControl } from "@/components";
import { PageHeader } from "@/components/PageHeader";
import { pickSaveFilePath, runLabBenchmarks } from "@/services/tauri";
import { useToastStore } from "@/stores/toastStore";
import wf from "./WorkflowPage.module.css";
import styles from "./LatticeLabPage.module.css";

type LabTab = "geometry" | "lwe" | "lll" | "bench" | "notes";
type GeometryMode = "2d" | "3d";

export default function LatticeLabPage() {
  const pushToast = useToastStore((s) => s.push);
  const [tab, setTab] = useState<LabTab>("geometry");

  // 2D & 3D Lattice Geometry state
  const [geomMode, setGeomMode] = useState<GeometryMode>("2d");
  const [skewFactor, setSkewFactor] = useState(3);
  const [showReduced, setShowReduced] = useState(true);
  const [targetPt, setTargetPt] = useState<Vec2>([72, -54]);
  const [yaw, setYaw] = useState(0.6);
  const [pitch, setPitch] = useState(0.45);
  const [zoom3d, setZoom3d] = useState(14);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const draggingRef = useRef<{ x: number; y: number } | null>(null);

  const badBasis1: Vec2 = useMemo(() => [44, 14], []);
  const badBasis2: Vec2 = useMemo(
    () => [44 * skewFactor + 18, 14 * skewFactor + 36],
    [skewFactor],
  );
  const gauss = useMemo(() => gaussReduce2D(badBasis1, badBasis2), [badBasis1, badBasis2]);
  const cvp = useMemo(
    () =>
      solveCvp2D(
        badBasis1,
        badBasis2,
        gauss.reduced.b1,
        gauss.reduced.b2,
        targetPt,
      ),
    [badBasis1, badBasis2, gauss.reduced.b1, gauss.reduced.b2, targetPt],
  );

  // Canvas 2D rendering loop for both 2D Basis/CVP and interactive 1,331-node 3D cloud
  useEffect(() => {
    if (tab !== "geometry") return undefined;
    const canvas = canvasRef.current;
    if (!canvas) return undefined;
    const ctx = canvas.getContext("2d");
    if (!ctx) return undefined;

    let rafId = 0;
    let currentYaw = yaw;

    const renderFrame = () => {
      const dpr = window.devicePixelRatio || 1;
      const cssW = canvas.clientWidth || 720;
      const cssH = canvas.clientHeight || 360;
      if (canvas.width !== Math.round(cssW * dpr) || canvas.height !== Math.round(cssH * dpr)) {
        canvas.width = Math.round(cssW * dpr);
        canvas.height = Math.round(cssH * dpr);
      }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      const bgColor =
        getComputedStyle(document.documentElement).getPropertyValue("--bg-inset").trim() || "#0E1219";
      const accent =
        getComputedStyle(document.documentElement).getPropertyValue("--accent").trim() || "#2DD4BF";
      const warn =
        getComputedStyle(document.documentElement).getPropertyValue("--warning").trim() || "#F59E0B";
      ctx.fillStyle = bgColor;
      ctx.fillRect(0, 0, cssW, cssH);

      const cx = cssW / 2;
      const cy = cssH / 2;

      if (geomMode === "2d") {
        const b1 = showReduced ? gauss.reduced.b1 : badBasis1;
        const b2 = showReduced ? gauss.reduced.b2 : badBasis2;

        // Draw fundamental domain parallelepiped
        ctx.fillStyle = "rgba(45, 212, 191, 0.12)";
        ctx.strokeStyle = "rgba(45, 212, 191, 0.45)";
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.lineTo(cx + b1[0], cy - b1[1]);
        ctx.lineTo(cx + b1[0] + b2[0], cy - (b1[1] + b2[1]));
        ctx.lineTo(cx + b2[0], cy - b2[1]);
        ctx.closePath();
        ctx.fill();
        ctx.stroke();

        // Lattice points using reduced basis to guarantee full viewport coverage
        ctx.fillStyle = "rgba(148, 163, 184, 0.55)";
        for (let i = -10; i <= 10; i += 1) {
          for (let j = -10; j <= 10; j += 1) {
            const px = cx + i * gauss.reduced.b1[0] + j * gauss.reduced.b2[0];
            const py = cy - (i * gauss.reduced.b1[1] + j * gauss.reduced.b2[1]);
            if (px < -10 || px > cssW + 10 || py < -10 || py > cssH + 10) continue;
            ctx.beginPath();
            ctx.arc(px, py, i === 0 && j === 0 ? 4 : 2.3, 0, Math.PI * 2);
            ctx.fill();
          }
        }

        // Draw skewed bad basis lightly for comparison
        ctx.strokeStyle = warn;
        ctx.lineWidth = 1.5;
        ctx.setLineDash([4, 4]);
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.lineTo(cx + badBasis1[0], cy - badBasis1[1]);
        ctx.moveTo(cx, cy);
        ctx.lineTo(cx + badBasis2[0], cy - badBasis2[1]);
        ctx.stroke();
        ctx.setLineDash([]);

        // Draw active basis vectors solidly
        ctx.strokeStyle = accent;
        ctx.lineWidth = 2.5;
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.lineTo(cx + b1[0], cy - b1[1]);
        ctx.moveTo(cx, cy);
        ctx.lineTo(cx + b2[0], cy - b2[1]);
        ctx.stroke();

        // Target point & Babai CVP comparison lines
        const tx = cx + targetPt[0];
        const ty = cy - targetPt[1];
        ctx.strokeStyle = "rgba(239, 68, 68, 0.7)";
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.moveTo(tx, ty);
        ctx.lineTo(cx + cvp.babaiBadPoint[0], cy - cvp.babaiBadPoint[1]);
        ctx.stroke();

        ctx.strokeStyle = "rgba(34, 197, 94, 0.9)";
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.moveTo(tx, ty);
        ctx.lineTo(cx + cvp.babaiGoodPoint[0], cy - cvp.babaiGoodPoint[1]);
        ctx.stroke();

        ctx.fillStyle = "#F43F5E";
        ctx.beginPath();
        ctx.arc(tx, ty, 5, 0, Math.PI * 2);
        ctx.fill();
      } else {
        const pts = project3DLatticePoints(
          [2.0, 0.2, 0.1],
          [0.3, 1.9, -0.4],
          [-0.2, 0.4, 2.0],
          5,
          currentYaw,
          pitch,
          zoom3d,
        );
        for (const p of pts) {
          const alpha = Math.max(0.14, Math.min(0.95, 0.55 - p.depth * 0.03));
          const radius = p.isOrigin ? 5 : Math.max(1.2, 2.8 - p.depth * 0.08);
          ctx.fillStyle = p.isOrigin ? warn : `rgba(45, 212, 191, ${alpha.toFixed(2)})`;
          ctx.beginPath();
          ctx.arc(cx + p.sx, cy + p.sy, radius, 0, Math.PI * 2);
          ctx.fill();
        }
      }
    };

    const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (geomMode === "3d" && !reducedMotion) {
      const tick = () => {
        if (!draggingRef.current) {
          currentYaw += 0.004;
        }
        renderFrame();
        rafId = requestAnimationFrame(tick);
      };
      rafId = requestAnimationFrame(tick);
      return () => cancelAnimationFrame(rafId);
    }

    renderFrame();
    return undefined;
  }, [
    badBasis1,
    badBasis2,
    cvp,
    gauss,
    geomMode,
    pitch,
    showReduced,
    tab,
    targetPt,
    yaw,
    zoom3d,
  ]);

  // LWE Simulation state
  const [lweQ, setLweQ] = useState<97 | 3329>(97);
  const [lweNoise, setLweNoise] = useState(14);
  const [lweSeed, setLweSeed] = useState(1179);
  const lweResult = useMemo(
    () => runToyLweSimulation(lweQ, 6, lweNoise, lweSeed),
    [lweQ, lweNoise, lweSeed],
  );

  // Toy LLL state
  const [lllDim, setLllDim] = useState(4);
  const [lllSeed, setLllSeed] = useState(7);
  const lllResult = useMemo(() => runToyLllExperiment(lllDim, lllSeed), [lllDim, lllSeed]);

  // Real Hardware Benchmark state
  const [benchmarks, setBenchmarks] = useState<LabBenchmarkResult[]>([]);
  const [runningBench, setRunningBench] = useState(false);

  const handleRunBenchmarks = async () => {
    setRunningBench(true);
    try {
      const res = await runLabBenchmarks(5);
      setBenchmarks(res);
      pushToast({
        tone: "success",
        title: "Local CPU benchmark finished",
        description: `Measured ${String(res.length)} FIPS 203/204 profiles cleanly.`,
      });
    } catch (err) {
      const sakErr = parseSakError(err);
      pushToast({ tone: "error", title: "Benchmark error", description: sakErr.message });
    } finally {
      setRunningBench(false);
    }
  };

  const handleExportBench = async (fmt: "json" | "csv") => {
    if (benchmarks.length === 0) return;
    const text = fmt === "json" ? JSON.stringify(benchmarks, null, 2) : benchmarksToCsv(benchmarks);
    const dest = await pickSaveFilePath(`Export Benchmark ${fmt.toUpperCase()}`, `sakrypt-lab-benchmarks.${fmt}`, [
      { name: fmt.toUpperCase(), extensions: [fmt] },
    ]);
    if (dest) {
      const blob = new Blob([text], { type: "text/plain" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `sakrypt-lab-benchmarks.${fmt}`;
      a.click();
      URL.revokeObjectURL(url);
      pushToast({ tone: "info", title: "Benchmark export prepared", description: dest });
    }
  };

  return (
    <div>
      <PageHeader
        title="Lattice Laboratory"
        description="Isolated post-quantum educational workbench — shares zero production key or container state."
        badge={<Badge tone="accent">Code-Split Lab</Badge>}
      />

      <div className={styles.stack}>
        <Banner tone="info" title="Module-LWE (n = 256, k = 4) Mathematical Scale Notice">
          2D/3D visualizations and toy n=6–8 ring experiments build geometric intuition for shortest-vector and rounding difficulty. Production `ML-KEM-1024` and `ML-DSA-87` operate across 1,024–2,048 dimensions over polynomial ring R_q = Z_q[X]/(X^256 + 1), where classical and known quantum lattice attacks face exponential complexity.
        </Banner>

        <SegmentedControl<LabTab>
          ariaLabel="Lattice Laboratory section"
          value={tab}
          onChange={setTab}
          options={[
            { value: "geometry", label: "2D / 3D Basis & CVP", icon: <Atom size={14} /> },
            { value: "lwe", label: "LWE Noise Lab", icon: <Cpu size={14} /> },
            { value: "lll", label: "Toy LLL Simulator", icon: <RefreshCw size={14} /> },
            { value: "bench", label: "CPU Benchmarks & Suite", icon: <BarChart3 size={14} /> },
            { value: "notes", label: "Research Notes", icon: <BookOpen size={14} /> },
          ]}
        />

        {tab === "geometry" && (
          <Card
            title="Interactive Lattice Geometry & Closest Vector Problem (CVP)"
            subtitle={
              geomMode === "2d"
                ? "Click anywhere on the 2D canvas to test Babai rounding on a skewed vs Gauss-reduced basis"
                : "Drag canvas to orbit 1,331 projected 3D integer lattice points at 60 fps"
            }
            action={
              <SegmentedControl<GeometryMode>
                ariaLabel="Canvas dimension mode"
                value={geomMode}
                onChange={setGeomMode}
                options={[
                  { value: "2d", label: "2D Basis + CVP" },
                  { value: "3d", label: "3D Cloud (1,331 pts)" },
                ]}
              />
            }
          >
            <div className={styles.stack}>
              <div className={styles.canvasShell}>
                <canvas
                  ref={canvasRef}
                  className={styles.canvas}
                  onClick={(e) => {
                    if (geomMode !== "2d") return;
                    const rect = e.currentTarget.getBoundingClientRect();
                    const tx = e.clientX - rect.left - rect.width / 2;
                    const ty = -(e.clientY - rect.top - rect.height / 2);
                    setTargetPt([Math.round(tx), Math.round(ty)]);
                  }}
                  onPointerDown={(e) => {
                    if (geomMode === "3d") {
                      draggingRef.current = { x: e.clientX, y: e.clientY };
                    }
                  }}
                  onPointerMove={(e) => {
                    if (geomMode !== "3d" || !draggingRef.current) return;
                    const dx = e.clientX - draggingRef.current.x;
                    const dy = e.clientY - draggingRef.current.y;
                    draggingRef.current = { x: e.clientX, y: e.clientY };
                    setYaw((prev) => prev + dx * 0.01);
                    setPitch((prev) => Math.max(-1.4, Math.min(1.4, prev + dy * 0.01)));
                  }}
                  onPointerUp={() => {
                    draggingRef.current = null;
                  }}
                  onPointerLeave={() => {
                    draggingRef.current = null;
                  }}
                />
              </div>

              {geomMode === "2d" ? (
                <div className="grid-2">
                  <div className={styles.stack}>
                    <label className={styles.sliderLabel}>
                      <span>Initial Basis Skew Factor: {String(skewFactor)}×</span>
                      <input
                        type="range"
                        min={1}
                        max={8}
                        value={skewFactor}
                        onChange={(e) => setSkewFactor(Number(e.target.value))}
                      />
                    </label>
                    <label className={wf.toggleLabel}>
                      <input
                        type="checkbox"
                        checked={showReduced}
                        onChange={(e) => setShowReduced(e.target.checked)}
                      />
                      <span>Show Lagrange-Gauss Reduced (&ldquo;Good&rdquo;) Basis vectors</span>
                    </label>
                  </div>
                  <div className="mono text-caption" style={{ lineHeight: 1.7 }}>
                    |det(B)| invariant: {gauss.initial.det.toFixed(1)} · Hadamard orthogonality:{" "}
                    <strong>{(gauss.initial.hadamardRatio * 100).toFixed(1)}%</strong> (skewed) →{" "}
                    <strong>{(gauss.reduced.hadamardRatio * 100).toFixed(1)}%</strong> (reduced)
                    <br />
                    Babai error (skewed): {cvp.babaiBadDist.toFixed(1)} px · Babai error (reduced):{" "}
                    {cvp.babaiGoodDist.toFixed(1)} px · Exact nearest: {cvp.exactClosestDist.toFixed(1)} px
                  </div>
                </div>
              ) : (
                <div className={styles.row}>
                  <label className={styles.sliderLabel} style={{ flex: 1 }}>
                    <span>3D Perspective Zoom: {String(zoom3d)}</span>
                    <input
                      type="range"
                      min={6}
                      max={28}
                      value={zoom3d}
                      onChange={(e) => setZoom3d(Number(e.target.value))}
                    />
                  </label>
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => {
                      setYaw(0.6);
                      setPitch(0.45);
                      setZoom3d(14);
                    }}
                  >
                    Reset Camera
                  </Button>
                </div>
              )}
            </div>
          </Card>
        )}

        {tab === "lwe" && (
          <Card title="Toy LWE Noise & Decryption Margin Explorer" subtitle="b = <a, s> + e (mod q): errors exceeding floor(q/4) wrap across decoding boundary">
            <div className={styles.stack}>
              <div className={styles.row}>
                <SegmentedControl<"97" | "3329">
                  ariaLabel="Modulus q"
                  value={String(lweQ) as "97" | "3329"}
                  onChange={(v) => setLweQ(v === "3329" ? 3329 : 97)}
                  options={[
                    { value: "97", label: "Toy q = 97 (Threshold 24)" },
                    { value: "3329", label: "Kyber q = 3329 (Threshold 832)" },
                  ]}
                />
                <Button size="sm" variant="secondary" onClick={() => setLweSeed((s) => s + 1)}>
                  New Random Matrix
                </Button>
              </div>

              <label className={styles.sliderLabel}>
                <span>
                  Bounded Error Amplitude |e| ≤ {String(lweNoise)} (Decryption threshold ⌊q/4⌋ ={" "}
                  {String(lweResult.marginThreshold)})
                </span>
                <input
                  type="range"
                  min={0}
                  max={lweQ === 97 ? 42 : 1200}
                  value={lweNoise}
                  onChange={(e) => setLweNoise(Number(e.target.value))}
                />
              </label>

              <div className="grid-2">
                <div className={styles.tableWrap}>
                  <table className={styles.table}>
                    <thead>
                      <tr>
                        <th>Sample Vector a (mod {String(lweQ)})</th>
                        <th>Error e</th>
                        <th>b</th>
                        <th>Decode</th>
                      </tr>
                    </thead>
                    <tbody>
                      {lweResult.sampleRows.map((row, idx) => (
                        <tr key={idx}>
                          <td className="mono">[{row.aRow.join(", ")}]</td>
                          <td className="mono tnum">{String(row.noiseTerm)}</td>
                          <td className="mono tnum">{String(row.bVal)}</td>
                          <td>
                            <Badge tone={row.recoveredOk ? "success" : "danger"}>
                              {row.recoveredOk ? "Recovered" : "Wrapped"}
                            </Badge>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                <div>
                  <div className="text-caption" style={{ marginBottom: "8px" }}>
                    Bit Recovery Success (%) vs Noise Amplitude |e|
                  </div>
                  <svg viewBox="0 0 320 150" style={{ width: "100%", height: "160px", background: "var(--bg-inset)", borderRadius: "var(--radius-sm)" }}>
                    {lweResult.sweepCurve.map((pt, idx) => {
                      const barW = 20;
                      const x = 14 + idx * 23;
                      const h = (pt.decodeSuccessPct / 100) * 110;
                      return (
                        <g key={pt.noiseAmp}>
                          <rect
                            x={x}
                            y={128 - h}
                            width={barW - 4}
                            height={h}
                            rx={2}
                            fill={pt.decodeSuccessPct >= 99 ? "var(--success)" : "var(--warning)"}
                          />
                          <text x={x + 8} y={142} fontSize="8" textAnchor="middle" fill="currentColor">
                            {String(pt.noiseAmp)}
                          </text>
                        </g>
                      );
                    })}
                  </svg>
                </div>
              </div>
            </div>
          </Card>
        )}

        {tab === "lll" && (
          <Card title="Toy Small-Dimension LLL Basis Reduction Simulator" subtitle="Educational Lovász swap counter on d = 2..6 integer bases">
            <div className={styles.stack}>
              <Banner tone="warning" title="Educational toy scale only (d = 2..6)">
                Real attacks on 1,024-dimensional Module-LWE require exponential BKZ-beta block sizes and lattice sieving requiring infeasible memory and time. This toy simulator demonstrates Gram-Schmidt orthogonalization behavior purely on small integer lattices.
              </Banner>

              <div className={styles.row}>
                <SegmentedControl<"2" | "3" | "4" | "5" | "6">
                  ariaLabel="Toy LLL dimension"
                  value={String(lllDim) as "2" | "3" | "4" | "5" | "6"}
                  onChange={(v) => setLllDim(Number(v))}
                  options={[
                    { value: "2", label: "d = 2" },
                    { value: "3", label: "d = 3" },
                    { value: "4", label: "d = 4" },
                    { value: "5", label: "d = 5" },
                    { value: "6", label: "d = 6" },
                  ]}
                />
                <Button size="sm" variant="secondary" onClick={() => setLllSeed((s) => s + 1)}>
                  Randomize Basis
                </Button>
              </div>

              <div className="mono text-caption">
                Lovász iterations: <strong>{String(lllResult.steps)}</strong> · Orthogonality defect:{" "}
                <strong>{lllResult.initialOrthogonalityDefect.toFixed(1)}×</strong> →{" "}
                <strong>{lllResult.reducedOrthogonalityDefect.toFixed(2)}×</strong>
              </div>

              <div className={styles.tableWrap}>
                <table className={styles.table}>
                  <thead>
                    <tr>
                      <th>Basis Vector</th>
                      <th>Initial Norm</th>
                      <th>Reduced Norm (δ = 0.75)</th>
                    </tr>
                  </thead>
                  <tbody>
                    {lllResult.initialNorms.map((normVal, idx) => (
                      <tr key={idx}>
                        <td className="mono">b_{String(idx + 1)}</td>
                        <td className="mono tnum">{normVal.toFixed(2)}</td>
                        <td className="mono tnum">
                          {(lllResult.reducedNorms[idx] ?? 0).toFixed(2)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </Card>
        )}

        {tab === "bench" && (
          <div className={styles.stack}>
            <Card title="NIST FIPS 203 & 204 Parameter Matrix" subtitle="Active PQ1 defaults highlighted">
              <div className={styles.tableWrap}>
                <table className={styles.table}>
                  <thead>
                    <tr>
                      <th>Algorithm</th>
                      <th>Standard</th>
                      <th>Security</th>
                      <th>Module / Ring</th>
                      <th>Public Key</th>
                      <th>Artifact Size</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {PQC_PARAMETER_SUITE.map((spec) => (
                      <tr key={spec.name}>
                        <td style={{ fontWeight: 600 }}>{spec.name}</td>
                        <td>{spec.fips}</td>
                        <td>{spec.nistLevel}</td>
                        <td className="mono">
                          n={String(spec.ringN)}, {spec.moduleRank}, q={String(spec.modulusQ)}
                        </td>
                        <td className="mono tnum">{String(spec.publicKeyBytes)} B</td>
                        <td className="mono tnum">
                          {String(spec.artifactBytes)} B ({spec.artifactLabel})
                        </td>
                        <td>
                          {spec.name === "ML-KEM-1024" || spec.name === "ML-DSA-87" ? (
                            <Badge tone="accent">Active in PQ1</Badge>
                          ) : (
                            <Badge tone="neutral">Lab Comparison</Badge>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>

            <Card
              title="Real Local CPU Timing Benchmarks (Ephemeral Keys)"
              subtitle="Executes genuine ML-KEM & ML-DSA operations directly on your hardware"
              action={
                <div className={styles.row}>
                  {benchmarks.length > 0 && (
                    <>
                      <Button size="sm" variant="secondary" icon={<Download size={14} />} onClick={() => void handleExportBench("json")}>
                        JSON
                      </Button>
                      <Button size="sm" variant="secondary" icon={<Download size={14} />} onClick={() => void handleExportBench("csv")}>
                        CSV
                      </Button>
                    </>
                  )}
                  <Button variant="primary" size="sm" loading={runningBench} onClick={() => void handleRunBenchmarks()}>
                    Run Local Benchmarks
                  </Button>
                </div>
              }
            >
              {benchmarks.length === 0 ? (
                <p className="text-caption">
                  Click &ldquo;Run Local Benchmarks&rdquo; to execute isolated ML-KEM-512/768/1024 and ML-DSA-44/65/87 timings on ephemeral keys in `sakrypt-core`.
                </p>
              ) : (
                <div className={styles.stack}>
                  <svg viewBox="0 0 640 190" style={{ width: "100%", height: "200px", background: "var(--bg-inset)", borderRadius: "var(--radius-sm)" }}>
                    {(() => {
                      const maxUs = Math.max(
                        1,
                        ...benchmarks.flatMap((b) => [b.keygenUs, b.op1Us, b.op2Us]),
                      );
                      return benchmarks.map((b, i) => {
                        const gx = 28 + i * 102;
                        const hKey = (b.keygenUs / maxUs) * 120;
                        const hOp1 = (b.op1Us / maxUs) * 120;
                        const hOp2 = (b.op2Us / maxUs) * 120;
                        return (
                          <g key={b.algorithm}>
                            <rect x={gx} y={145 - hKey} width={18} height={hKey} fill="var(--accent)" rx={2} />
                            <rect x={gx + 22} y={145 - hOp1} width={18} height={hOp1} fill="var(--warning)" rx={2} />
                            <rect x={gx + 44} y={145 - hOp2} width={18} height={hOp2} fill="var(--success)" rx={2} />
                            <text x={gx + 31} y={166} fontSize="10" textAnchor="middle" fill="currentColor">
                              {b.algorithm}
                            </text>
                          </g>
                        );
                      });
                    })()}
                  </svg>
                  <div className={styles.tableWrap}>
                    <table className={styles.table}>
                      <thead>
                        <tr>
                          <th>Algorithm</th>
                          <th>KeyGen (µs)</th>
                          <th>Op 1 (µs)</th>
                          <th>Op 2 (µs)</th>
                          <th>Peak Work Set</th>
                        </tr>
                      </thead>
                      <tbody>
                        {benchmarks.map((b) => (
                          <tr key={b.algorithm}>
                            <td style={{ fontWeight: 600 }}>{b.algorithm}</td>
                            <td className="mono tnum">{b.keygenUs.toFixed(1)} µs</td>
                            <td className="mono tnum">
                              {b.op1Us.toFixed(1)} µs ({b.op1Label})
                            </td>
                            <td className="mono tnum">
                              {b.op2Us.toFixed(1)} µs ({b.op2Label})
                            </td>
                            <td className="mono tnum">{b.estimatedPeakMemKb.toFixed(1)} KiB</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </Card>
          </div>
        )}

        {tab === "notes" && (
          <Card title="Mathematical Architecture Notes" subtitle="Why SAKRYPT pairs FIPS 203/204 with symmetric AEAD">
            <div className={styles.stack} style={{ fontSize: "0.875rem", lineHeight: 1.65 }}>
              <p>
                <strong>1. Shortest &amp; Closest Vector Hardness (SVP/CVP):</strong> Finding short basis vectors or rounding to the nearest lattice vector is simple when given an almost-orthogonal (&ldquo;good&rdquo;) basis, yet becomes exponentially hard in high dimensions when an attacker only sees a heavily skewed (&ldquo;bad&rdquo;) basis.
              </p>
              <p>
                <strong>2. Learning With Errors (LWE) &amp; Module-LWE:</strong> Adding tiny bounded discrete noise vectors prevents linear Gaussian elimination from recovering secret coefficients `s`. In Module-LWE, coefficients live inside polynomial ring `Z_q[X]/(X^256 + 1)`, shrinking key sizes while avoiding extra algebraic structure flaws suspected in single ideal rings.
              </p>
              <p>
                <strong>3. Key Encapsulation + Hybrid File Streaming:</strong> `ML-KEM-1024` establishes shared entropy wrapped cleanly via `HKDF-SHA-256` and `AES-256-KW` around a 256-bit File Content Encryption Key (`CEK`), while bulk payloads stream at &gt;2 GiB/s in RAM via `XChaCha20-Poly1305` (`libsodium` secretstream semantics).
              </p>
              <p>
                <strong>4. Independent Keys (`KEM` vs `DSA`):</strong> `ML-KEM-1024` keys never sign and `ML-DSA-87` keys never wrap keys — keeping decryption and authorship completely domain-separated.
              </p>
            </div>
          </Card>
        )}
      </div>
    </div>
  );
}
