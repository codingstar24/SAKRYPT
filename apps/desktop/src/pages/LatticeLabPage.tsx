import { useEffect, useRef } from "react";
import { Atom } from "lucide-react";
import { Badge, Banner, Card } from "@/components";
import { PageHeader } from "@/components/PageHeader";

export default function LatticeLabPage() {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return undefined;
    const ctx = canvas.getContext("2d");
    if (!ctx) return undefined;

    let rafId = 0;
    let angle = 0;

    const render = () => {
      const w = canvas.width;
      const h = canvas.height;
      ctx.clearRect(0, 0, w, h);

      ctx.fillStyle = getComputedStyle(document.documentElement)
        .getPropertyValue("--bg-inset")
        .trim() || "#0E1219";
      ctx.fillRect(0, 0, w, h);

      const cx = w / 2;
      const cy = h / 2;
      const cosA = Math.cos(angle);
      const sinA = Math.sin(angle);

      // Clean 2D lattice basis demonstration (b1 = [42, 10], b2 = [14, 38])
      const b1x = 42 * cosA - 10 * sinA;
      const b1y = 42 * sinA + 10 * cosA;
      const b2x = 14 * cosA - 38 * sinA;
      const b2y = 14 * sinA + 38 * cosA;

      ctx.fillStyle = "rgba(45, 212, 191, 0.55)";
      for (let i = -5; i <= 5; i++) {
        for (let j = -4; j <= 4; j++) {
          const px = cx + i * b1x + j * b2x;
          const py = cy + i * b1y + j * b2y;
          ctx.beginPath();
          ctx.arc(px, py, 2.5, 0, Math.PI * 2);
          ctx.fill();
        }
      }

      angle += 0.004;
      rafId = requestAnimationFrame(render);
    };

    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduced) {
      render();
      cancelAnimationFrame(rafId);
      return undefined;
    }

    rafId = requestAnimationFrame(render);
    return () => cancelAnimationFrame(rafId);
  }, []);

  return (
    <div>
      <PageHeader
        title="Lattice Laboratory"
        description="Code-split educational environment for LWE, Module-LWE, and local PQ benchmarking."
        badge={<Badge tone="warning">Educational Only</Badge>}
      />

      <div className="sak-stagger" style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
        <Banner tone="info" title="Module-LWE Accuracy Note">
          ML-KEM-1024 uses polynomial degree 256 × module rank 4 (Module-LWE security), NOT a 1024-dimensional unstructured integer lattice. Experimental lattice simulations in this Lab never touch production engine key paths.
        </Banner>

        <Card
          title="2D Basis Lattice Preview"
          subtitle="Lazy-loaded Canvas 2D renderer — full LWE/Module-LWE suite ships in Phase 7"
          action={<Atom size={18} style={{ color: "var(--accent)" }} />}
        >
          <canvas
            ref={canvasRef}
            width={760}
            height={280}
            style={{
              width: "100%",
              height: "280px",
              borderRadius: "var(--radius-control)",
              border: "1px solid var(--border-subtle)",
              display: "block",
            }}
          />
        </Card>
      </div>
    </div>
  );
}
