import { useNavigate } from "react-router-dom";
import {
  BookOpen,
  Fingerprint,
  KeyRound,
  Lock,
  ShieldCheck,
  Unlock,
  Vault,
} from "lucide-react";
import { Badge, Banner, Button, Card, EmptyState, Skeleton, Tooltip } from "@/components";
import { PageHeader } from "@/components/PageHeader";
import { useAppStore } from "@/stores/appStore";
import { useIdentityStore } from "@/stores/identityStore";

export function OverviewPage() {
  const navigate = useNavigate();
  const runtimeInfo = useAppStore((s) => s.runtimeInfo);
  const openDocs = useAppStore((s) => s.openDocs);
  const identities = useIdentityStore((s) => s.identities);
  const contacts = useIdentityStore((s) => s.contacts);
  const activeIdentityId = useIdentityStore((s) => s.activeIdentityId);

  const activeIdentity =
    identities.find((i) => i.id === activeIdentityId && !i.archived) ??
    identities.find((i) => !i.archived) ??
    null;
  const verifiedContacts = contacts.filter((c) => c.trustState === "verified").length;
  const staleBackups = identities.filter((i) => !i.archived && i.backupStale).length;

  return (
    <div>
      <PageHeader
        title="Overview"
        description="Your files. Your keys. Your control. Offline post-quantum workspace."
        badge={<Badge tone="accent">Profile PQ1</Badge>}
        actions={
          <>
            <Button variant="secondary" icon={<BookOpen size={15} />} onClick={() => openDocs("philosophy")}>
              Offline Guide
            </Button>
            <Button variant="primary" icon={<Lock size={15} />} onClick={() => navigate("/encrypt")}>
              Encrypt Files
            </Button>
          </>
        }
      />

      <div className="sak-stagger" style={{ display: "flex", flexDirection: "column", gap: "20px" }}>
        <Banner
          tone="warning"
          title="Experimental cryptography notice"
          action={
            <Button size="sm" variant="secondary" onClick={() => navigate("/security-audit")}>
              View Limits
            </Button>
          }
        >
          {runtimeInfo?.auditedNotice ??
            "Experimental software — not yet independently audited. Never claim absolute security."}
        </Banner>

        {staleBackups > 0 && (
          <Banner
            tone="warning"
            title={`${String(staleBackups)} SAK ID backup(s) missing or stale`}
            action={
              <Button size="sm" variant="primary" onClick={() => navigate("/key-guardian")}>
                Open Key Guardian
              </Button>
            }
          >
            DPAPI binds private keys to your Windows user account. Export an encrypted backup kit before storing critical archives.
          </Banner>
        )}

        <div className="grid-4">
          <Card title="Identities" subtitle={activeIdentity ? `Active: ${activeIdentity.name}` : "Local SAK IDs"}>
            <div className="tnum" style={{ fontSize: "1.75rem", fontWeight: 600 }}>
              {String(identities.filter((i) => !i.archived).length)}
            </div>
            <p className="text-caption" style={{ marginTop: "6px" }}>
              {activeIdentity ? (
                <span className="mono">{activeIdentity.shortFingerprint}</span>
              ) : (
                "ML-KEM-1024 + ML-DSA-87 keypairs"
              )}
            </p>
          </Card>
          <Card title="Recipients" subtitle="Imported contacts">
            <div className="tnum" style={{ fontSize: "1.75rem", fontWeight: 600 }}>
              {String(contacts.length)}
            </div>
            <p className="text-caption" style={{ marginTop: "6px" }}>
              {String(verifiedContacts)} verified · {String(contacts.length - verifiedContacts)} unverified
            </p>
          </Card>
          <Card title="Vaults" subtitle="Encrypted containers">
            <div className="tnum" style={{ fontSize: "1.75rem", fontWeight: 600 }}>
              0 / 0
            </div>
            <p className="text-caption" style={{ marginTop: "6px" }}>
              Unlocked / Total .sakvault
            </p>
          </Card>
          <Card
            title="Runtime Profile"
            subtitle="Offline boundary"
            action={
              <Tooltip
                text="Profile PQ1 pairs ML-KEM-1024, ML-DSA-87, XChaCha20-Poly1305 secretstream, HKDF-SHA-256, AES-256-KW, and Argon2id."
                docTopic="pq1-profile"
              />
            }
          >
            {runtimeInfo ? (
              <div>
                <div className="mono" style={{ fontWeight: 600, color: "var(--accent)" }}>
                  {runtimeInfo.profileId} · v{runtimeInfo.appVersion}
                </div>
                <p className="text-caption" style={{ marginTop: "6px" }}>
                  {runtimeInfo.platform} · {runtimeInfo.portableMode ? "Portable USB" : "Standard"}
                </p>
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
                <Skeleton width="65%" height="18px" />
                <Skeleton width="90%" height="12px" />
              </div>
            )}
          </Card>
        </div>

        <div className="grid-2">
          <Card
            title="Quick Actions"
            subtitle="Keyboard shortcuts stay active across every screen"
          >
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "10px" }}>
              <Button variant="secondary" icon={<Lock size={15} />} onClick={() => navigate("/encrypt")}>
                Encrypt (Ctrl+E)
              </Button>
              <Button variant="secondary" icon={<Unlock size={15} />} onClick={() => navigate("/decrypt")}>
                Decrypt (Ctrl+D)
              </Button>
              <Button variant="secondary" icon={<Vault size={15} />} onClick={() => navigate("/vaults")}>
                Vaults
              </Button>
              <Button variant="secondary" icon={<KeyRound size={15} />} onClick={() => navigate("/key-guardian")}>
                Key Guardian
              </Button>
            </div>
          </Card>

          <Card title="Recent Operations" subtitle="Sanitized local history (filenames excluded)">
            <EmptyState
              icon={<ShieldCheck size={24} strokeWidth={1.6} />}
              title="No local operations recorded yet"
              description="Once you create a SAK ID and encrypt or verify files, sanitized timestamps and sizes appear here."
              action={
                <Button size="sm" variant="secondary" icon={<Fingerprint size={14} />} onClick={() => navigate("/sak-id")}>
                  Go to SAK ID
                </Button>
              }
            />
          </Card>
        </div>
      </div>
    </div>
  );
}
