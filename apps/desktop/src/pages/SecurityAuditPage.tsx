import { ShieldAlert, ShieldCheck } from "lucide-react";
import { Badge, Banner, Button, Card } from "@/components";
import { PageHeader } from "@/components/PageHeader";
import { useAppStore } from "@/stores/appStore";

export function SecurityAuditPage() {
  const openDocs = useAppStore((s) => s.openDocs);

  return (
    <div>
      <PageHeader
        title="Security Audit"
        description="Local-only cryptographic posture, offline boundary verification, and honest limits."
        badge={<Badge tone="success">Offline Enforced</Badge>}
        actions={
          <Button variant="secondary" onClick={() => openDocs("limitations")}>
            Read Full Limits
          </Button>
        }
      />

      <div className="sak-stagger" style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
        <Banner tone="info" title="No universal master key or developer backdoor">
          Only keys wrapped under your SAK ID, verified recipients, or explicit passphrases can decrypt packages and vaults.
        </Banner>

        <div className="grid-2">
          <Card title="Boundary & Environment Checks" subtitle="Verified locally">
            <ul style={{ display: "flex", flexDirection: "column", gap: "10px", fontSize: "var(--text-dense)" }}>
              <li style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span>Webview cryptography disabled</span>
                <Badge tone="success">Enforced</Badge>
              </li>
              <li style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span>Strict offline Content Security Policy</span>
                <Badge tone="success">Enforced</Badge>
              </li>
              <li style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span>Production profile</span>
                <Badge tone="accent">PQ1</Badge>
              </li>
            </ul>
          </Card>

          <Card
            title="What SAKRYPT Cannot Protect Against"
            subtitle="Honest out-of-scope threats (§7)"
            action={<ShieldAlert size={18} style={{ color: "var(--warning)" }} aria-hidden="true" />}
          >
            <ul style={{ display: "flex", flexDirection: "column", gap: "8px", fontSize: "var(--text-dense)", color: "var(--text-secondary)" }}>
              <li>• Malware, spyware, or keyloggers installed on your Windows OS</li>
              <li>• Someone reading files after you decrypt them to disk</li>
              <li>• Compromise of an unlocked OS session or memory dump while a vault is open</li>
              <li>• Weak user-chosen passphrases subject to offline guessing</li>
              <li>• Undiscovered software bugs (not yet independently audited)</li>
            </ul>
          </Card>
        </div>

        <Card title="Cryptographic Audit Status" action={<ShieldCheck size={18} style={{ color: "var(--accent)" }} />}>
          <p className="text-secondary" style={{ fontSize: "var(--text-dense)" }}>
            SAKRYPT v1.0.0 is experimental software built from standardized primitives (ML-KEM-1024, ML-DSA-87, XChaCha20-Poly1305 secretstream, HKDF-SHA-256, AES-256-KW, Argon2id) and has not yet undergone an independent third-party audit.
          </p>
        </Card>
      </div>
    </div>
  );
}
