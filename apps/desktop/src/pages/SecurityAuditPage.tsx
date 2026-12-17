import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { RefreshCw, ShieldAlert, ShieldCheck } from "lucide-react";
import type { SecurityAuditSummary } from "@sakrypt/shared";
import { Badge, Banner, Button, Card } from "@/components";
import { PageHeader } from "@/components/PageHeader";
import { fetchSecurityAuditSummary } from "@/services/tauri";
import { useAppStore } from "@/stores/appStore";

export function SecurityAuditPage() {
  const navigate = useNavigate();
  const openDocs = useAppStore((s) => s.openDocs);
  const [audit, setAudit] = useState<SecurityAuditSummary | null>(null);

  const loadAudit = async () => {
    const res = await fetchSecurityAuditSummary();
    setAudit(res);
  };

  useEffect(() => {
    void fetchSecurityAuditSummary().then(setAudit);
  }, []);

  return (
    <div>
      <PageHeader
        title="Security Audit"
        description="Live posture checks across DPAPI sealing, backup freshness, contact verification, and honest limits."
        badge={<Badge tone="success">Offline Enforced</Badge>}
        actions={
          <>
            <Button variant="secondary" icon={<RefreshCw size={15} />} onClick={() => void loadAudit()}>
              Re-check
            </Button>
            <Button variant="secondary" onClick={() => openDocs("limitations")}>
              Read Full Limits
            </Button>
          </>
        }
      />

      <div className="sak-stagger" style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
        <Banner tone="info" title="No universal master key or developer backdoor">
          Only keys wrapped under your SAK ID, verified recipients, or explicit passphrases can decrypt packages and vaults.
        </Banner>

        {audit && (
          <Card title="Live Local Posture Checks" subtitle="Inspected directly from DPAPI store, SQLite, and runtime state">
            <ul style={{ display: "flex", flexDirection: "column", gap: "12px", fontSize: "var(--text-dense)" }}>
              <li style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "12px" }}>
                <span>Windows DPAPI key sealing</span>
                <Badge tone={audit.dpapiActive ? "success" : "warning"}>
                  {audit.dpapiActive ? "Active" : "Preview / Non-Windows"}
                </Badge>
              </li>
              <li style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "12px" }}>
                <span>Key Guardian backup freshness ({String(audit.activeIdentities)} active SAK IDs)</span>
                <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                  <Badge tone={audit.staleBackupIdentities === 0 ? "success" : "warning"}>
                    {audit.staleBackupIdentities === 0
                      ? "All Backed Up"
                      : `${String(audit.staleBackupIdentities)} Stale / Missing`}
                  </Badge>
                  {audit.staleBackupIdentities > 0 && (
                    <Button size="sm" variant="secondary" onClick={() => navigate("/key-guardian")}>
                      Back Up
                    </Button>
                  )}
                </div>
              </li>
              <li style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "12px" }}>
                <span>Out-of-band contact fingerprint verification</span>
                <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                  <Badge tone={audit.unverifiedContacts === 0 ? "success" : "warning"}>
                    {String(audit.verifiedContacts)} verified · {String(audit.unverifiedContacts)} unverified
                  </Badge>
                  {audit.unverifiedContacts > 0 && (
                    <Button size="sm" variant="secondary" onClick={() => navigate("/recipients")}>
                      Verify
                    </Button>
                  )}
                </div>
              </li>
              <li style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "12px" }}>
                <span>Secondary Argon2id passphrases over DPAPI</span>
                <Badge tone={audit.passphraseUnprotectedIdentities === 0 ? "success" : "neutral"}>
                  {audit.passphraseUnprotectedIdentities === 0
                    ? "All Protected"
                    : `${String(audit.passphraseUnprotectedIdentities)} DPAPI-only`}
                </Badge>
              </li>
              <li style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "12px" }}>
                <span>Vault lock & verification state ({String(audit.totalVaults)} tracked)</span>
                <Badge tone={audit.unlockedVaults === 0 && audit.unverifiedVaults === 0 ? "success" : "warning"}>
                  {String(audit.unlockedVaults)} unlocked · {String(audit.unverifiedVaults)} unverified
                </Badge>
              </li>
              <li style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "12px" }}>
                <span>Auto-lock timeout & host working set</span>
                <span className="mono tnum text-caption">
                  {String(audit.autoLockMinutes)}m ·{" "}
                  {(audit.workingSetMib ?? audit.workingSetMiB ?? 0).toFixed(1)} MiB host WS
                </span>
              </li>
            </ul>
          </Card>
        )}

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
