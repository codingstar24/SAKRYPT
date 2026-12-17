import { useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  Archive,
  ArchiveRestore,
  Check,
  Copy,
  Download,
  Edit3,
  Fingerprint,
  KeyRound,
  Plus,
  QrCode,
  Shield,
  Trash2,
} from "lucide-react";
import { parseSakError, type SakIdentitySummary } from "@sakrypt/shared";
import {
  Badge,
  Banner,
  Button,
  Card,
  EmptyState,
  FingerprintDisplay,
  Input,
  Modal,
  PasswordStrengthMeter,
  QrExportModal,
  Skeleton,
  Tooltip,
} from "@/components";
import { PageHeader } from "@/components/PageHeader";
import {
  exportIdentityBundles,
  exportIdentityToFile,
  pickSaveFilePath,
  writeClipboard,
} from "@/services/tauri";
import { useIdentityStore } from "@/stores/identityStore";
import { useToastStore } from "@/stores/toastStore";
import { cx } from "@/utils/cx";
import styles from "./SakIdPage.module.css";

function initials(name: string): string {
  return name
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((w) => w[0]?.toUpperCase() ?? "")
    .join("") || "ID";
}

export function SakIdPage() {
  const navigate = useNavigate();
  const identities = useIdentityStore((s) => s.identities);
  const activeIdentityId = useIdentityStore((s) => s.activeIdentityId);
  const includeArchived = useIdentityStore((s) => s.includeArchived);
  const loading = useIdentityStore((s) => s.loading);
  const error = useIdentityStore((s) => s.error);
  const setActiveIdentityId = useIdentityStore((s) => s.setActiveIdentityId);
  const setIncludeArchived = useIdentityStore((s) => s.setIncludeArchived);
  const createIdentity = useIdentityStore((s) => s.createIdentity);
  const renameIdentity = useIdentityStore((s) => s.renameIdentity);
  const toggleArchiveIdentity = useIdentityStore((s) => s.toggleArchiveIdentity);
  const deleteIdentity = useIdentityStore((s) => s.deleteIdentity);
  const refreshAll = useIdentityStore((s) => s.refreshAll);
  const pushToast = useToastStore((s) => s.push);

  // Create wizard state
  const [createOpen, setCreateOpen] = useState(false);
  const [createName, setCreateName] = useState("");
  const [createNote, setCreateNote] = useState("");
  const [createPass, setCreatePass] = useState("");
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);
  const [createdReveal, setCreatedReveal] = useState<SakIdentitySummary | null>(null);

  // Rename state
  const [renameTarget, setRenameTarget] = useState<SakIdentitySummary | null>(null);
  const [renameValue, setRenameValue] = useState("");
  const [renaming, setRenaming] = useState(false);

  // Delete state (typed confirmation)
  const [deleteTarget, setDeleteTarget] = useState<SakIdentitySummary | null>(null);
  const [deleteConfirmText, setDeleteConfirmText] = useState("");
  const [deleting, setDeleting] = useState(false);

  // QR modal state
  const [qrBundle, setQrBundle] = useState<{
    name: string;
    shortFingerprint: string;
    qrPayload: string;
  } | null>(null);

  const handleCreate = async () => {
    if (!createName.trim()) {
      setCreateError("Display name is required.");
      return;
    }
    setCreateError(null);
    setCreating(true);
    try {
      const created = await createIdentity(
        createName.trim(),
        createNote.trim() || null,
        createPass.length > 0 ? createPass : null,
      );
      setCreatedReveal(created);
      pushToast({
        tone: "success",
        title: `Created SAK ID "${created.name}"`,
        description: "ML-KEM-1024 and ML-DSA-87 keys sealed with Windows DPAPI.",
      });
    } catch (err) {
      setCreateError(parseSakError(err).message);
    } finally {
      setCreating(false);
    }
  };

  const resetCreateWizard = () => {
    setCreateOpen(false);
    setCreateName("");
    setCreateNote("");
    setCreatePass("");
    setCreateError(null);
    setCreatedReveal(null);
  };

  const handleExportFile = async (item: SakIdentitySummary) => {
    try {
      const safe = item.name.toLowerCase().replace(/[^a-z0-9]+/g, "-");
      const outPath = await pickSaveFilePath(
        "Export Public Identity (.sakpub)",
        `${safe || "identity"}.sakpub`,
        [{ name: "SAKRYPT Public Identity", extensions: ["sakpub"] }],
      );
      if (!outPath) return;
      await exportIdentityToFile(item.id, outPath);
      pushToast({
        tone: "success",
        title: "Exported .sakpub file",
        description: "Share this file safely with contacts (contains public keys only).",
      });
    } catch (err) {
      pushToast({
        tone: "error",
        title: "Export failed",
        description: parseSakError(err).message,
      });
    }
  };

  const handleCopyBundle = async (item: SakIdentitySummary) => {
    try {
      const res = await exportIdentityBundles(item.id);
      await writeClipboard(res.sakpubJson);
      pushToast({
        tone: "success",
        title: "Public identity copied",
        description: `Copied .sakpub JSON for ${item.name} to clipboard.`,
      });
    } catch (err) {
      pushToast({
        tone: "error",
        title: "Clipboard export failed",
        description: parseSakError(err).message,
      });
    }
  };

  const handleShowQr = async (item: SakIdentitySummary) => {
    try {
      const res = await exportIdentityBundles(item.id);
      setQrBundle({
        name: res.name,
        shortFingerprint: item.shortFingerprint,
        qrPayload: res.qrPayload,
      });
    } catch (err) {
      pushToast({
        tone: "error",
        title: "QR export failed",
        description: parseSakError(err).message,
      });
    }
  };

  return (
    <div>
      <PageHeader
        title="SAK ID"
        description="Your local post-quantum cryptographic identities. Each SAK ID holds separate ML-KEM-1024 encryption and ML-DSA-87 signing keypairs."
        badge={<Badge tone="accent">DPAPI Protected</Badge>}
        actions={
          <>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => void setIncludeArchived(!includeArchived)}
            >
              {includeArchived ? "Hide Archived" : "Show Archived"}
            </Button>
            <Button
              variant="primary"
              icon={<Plus size={15} />}
              onClick={() => setCreateOpen(true)}
            >
              New SAK ID
            </Button>
          </>
        }
      />

      {error && (
        <div style={{ marginBottom: "16px" }}>
          <Banner
            tone="danger"
            title="Could not load SAK IDs"
            action={
              <Button size="sm" variant="secondary" onClick={() => void refreshAll()}>
                Retry
              </Button>
            }
          >
            {error}
          </Banner>
        </div>
      )}

      {loading && identities.length === 0 ? (
        <div className={styles.grid}>
          <Skeleton height="160px" />
          <Skeleton height="160px" />
        </div>
      ) : identities.length === 0 ? (
        <EmptyState
          icon={<Fingerprint size={26} strokeWidth={1.6} />}
          title="Create your first SAK ID"
          description="A SAK ID lets others send you post-quantum encrypted files and lets you sign packages offline. Private keys stay sealed in Windows DPAPI and never leave this machine unencrypted."
          action={
            <Button variant="primary" icon={<Plus size={15} />} onClick={() => setCreateOpen(true)}>
              Create First SAK ID
            </Button>
          }
        />
      ) : (
        <div className={cx(styles.grid, "sak-stagger")}>
          {identities.map((item) => {
            const isActive = item.id === activeIdentityId;
            return (
              <Card key={item.id}>
                <div className={styles.cardHeaderRow}>
                  <div className={styles.titleGroup}>
                    <span className={styles.avatar} aria-hidden="true">
                      {initials(item.name)}
                    </span>
                    <div>
                      <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                        <h3>{item.name}</h3>
                        {isActive && <Badge tone="accent">Active Identity</Badge>}
                        {item.archived && <Badge tone="neutral">Archived</Badge>}
                        {item.hasPassphraseLayer && (
                          <Badge tone="success">Argon2id Hardened</Badge>
                        )}
                        {item.backupStale && (
                          <Badge tone="warning">Backup Recommended</Badge>
                        )}
                      </div>
                      <p className="text-caption">
                        Created {item.createdAt} · {item.kemAlgorithm} + {item.sigAlgorithm}
                        {item.note ? ` · ${item.note}` : ""}
                      </p>
                    </div>
                  </div>

                  {!item.archived && !isActive && (
                    <Button
                      size="sm"
                      variant="secondary"
                      icon={<Check size={14} />}
                      onClick={() => {
                        setActiveIdentityId(item.id);
                        pushToast({ tone: "info", title: `Switched active SAK ID to ${item.name}` });
                      }}
                    >
                      Set Active
                    </Button>
                  )}
                </div>

                <FingerprintDisplay fingerprint={item.fingerprint} />

                <div className={styles.actionsRow}>
                  <Button
                    size="sm"
                    variant="secondary"
                    icon={<Download size={14} />}
                    onClick={() => void handleExportFile(item)}
                  >
                    Export .sakpub
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    icon={<QrCode size={14} />}
                    onClick={() => void handleShowQr(item)}
                  >
                    QR Code
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    icon={<Copy size={14} />}
                    onClick={() => void handleCopyBundle(item)}
                  >
                    Copy Text Bundle
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    icon={<Edit3 size={14} />}
                    onClick={() => {
                      setRenameTarget(item);
                      setRenameValue(item.name);
                    }}
                  >
                    Rename
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    icon={item.archived ? <ArchiveRestore size={14} /> : <Archive size={14} />}
                    onClick={() => {
                      void toggleArchiveIdentity(item.id, !item.archived).then(() =>
                        pushToast({
                          tone: "info",
                          title: item.archived ? "Identity restored" : "Identity archived",
                        }),
                      );
                    }}
                  >
                    {item.archived ? "Unarchive" : "Archive"}
                  </Button>
                  <Button
                    size="sm"
                    variant="danger"
                    icon={<Trash2 size={14} />}
                    onClick={() => {
                      setDeleteTarget(item);
                      setDeleteConfirmText("");
                    }}
                  >
                    Delete
                  </Button>
                </div>
              </Card>
            );
          })}
        </div>
      )}

      {/* Create SAK ID Wizard Modal */}
      <Modal
        open={createOpen}
        onClose={resetCreateWizard}
        size="lg"
        title={createdReveal ? "SAK ID Ready — Verify Fingerprint" : "Create New SAK ID"}
        description={
          createdReveal
            ? "Your keypairs are sealed under Windows DPAPI. Back up your identity before relying on it for critical archives."
            : "Generates two independent post-quantum keypairs on this machine with zero network access."
        }
        footer={
          createdReveal ? (
            <>
              <Button
                variant="secondary"
                icon={<KeyRound size={14} />}
                onClick={() => {
                  resetCreateWizard();
                  navigate("/key-guardian");
                }}
              >
                Create Backup in Key Guardian
              </Button>
              <Button variant="primary" onClick={resetCreateWizard}>
                Done
              </Button>
            </>
          ) : (
            <>
              <Button variant="ghost" onClick={resetCreateWizard}>
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={creating}
                icon={<Shield size={15} />}
                onClick={() => void handleCreate()}
              >
                Generate Keypairs
              </Button>
            </>
          )
        }
      >
        {createdReveal ? (
          <div className={styles.formStack}>
            <Banner tone="warning" title="Backup reminder">
              Windows DPAPI binds private keys to your current Windows user account. Create a Key Guardian backup kit so you can recover this identity on another computer.
            </Banner>
            <div>
              <div style={{ fontWeight: 600, marginBottom: "8px" }}>{createdReveal.name}</div>
              <FingerprintDisplay fingerprint={createdReveal.fingerprint} revealAnimated />
            </div>
          </div>
        ) : (
          <div className={styles.formStack}>
            <div className={styles.explainerBox}>
              <div>
                <div className={styles.explainerTitle}>1. Encryption Keypair (ML-KEM-1024)</div>
                Receives shared secrets for encrypted `.sak` files sent to you.
              </div>
              <div>
                <div className={styles.explainerTitle}>2. Signing Keypair (ML-DSA-87)</div>
                Authenticates files and packages so recipients verify they came from you.
              </div>
            </div>

            <Input
              label="Identity Name"
              placeholder="e.g., Personal, Work Workstation, Private Archive"
              value={createName}
              error={createError}
              onChange={(e) => {
                setCreateName(e.target.value);
                if (createError) setCreateError(null);
              }}
            />

            <Input
              label="Optional Note"
              placeholder="Purpose or machine label"
              value={createNote}
              onChange={(e) => setCreateNote(e.target.value)}
            />

            <div>
              <Input
                type="password"
                label="Optional Secondary Passphrase (Argon2id + DPAPI)"
                placeholder="Leave blank for standard Windows DPAPI protection"
                value={createPass}
                rightSlot={
                  <Tooltip
                    text="Adds an extra Argon2id memory-hard encryption layer inside your DPAPI keystore blob for high-security identities."
                    docTopic="argon2id"
                  />
                }
                onChange={(e) => setCreatePass(e.target.value)}
              />
              {createPass.length > 0 && (
                <div style={{ marginTop: "10px" }}>
                  <PasswordStrengthMeter password={createPass} />
                </div>
              )}
            </div>
          </div>
        )}
      </Modal>

      {/* Rename Modal */}
      <Modal
        open={Boolean(renameTarget)}
        onClose={() => setRenameTarget(null)}
        title="Rename SAK ID"
        footer={
          <>
            <Button variant="ghost" onClick={() => setRenameTarget(null)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              loading={renaming}
              onClick={() => {
                if (!renameTarget || !renameValue.trim()) return;
                setRenaming(true);
                void renameIdentity(renameTarget.id, renameValue.trim())
                  .then(() => {
                    pushToast({ tone: "success", title: "Identity renamed" });
                    setRenameTarget(null);
                  })
                  .catch((err: unknown) => {
                    pushToast({
                      tone: "error",
                      title: "Rename failed",
                      description: parseSakError(err).message,
                    });
                  })
                  .finally(() => setRenaming(false));
              }}
            >
              Save Name
            </Button>
          </>
        }
      >
        <Input
          label="New Display Name"
          value={renameValue}
          onChange={(e) => setRenameValue(e.target.value)}
        />
      </Modal>

      {/* Delete Confirmation Modal (typed exact name required, §8.10 & §17) */}
      <Modal
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        title="Permanently Delete SAK ID"
        description="This destroys the local DPAPI private key file. Any .sak packages addressed only to this identity will become permanently unrecoverable without an external Key Guardian backup."
        footer={
          <>
            <Button variant="ghost" onClick={() => setDeleteTarget(null)}>
              Cancel
            </Button>
            <Button
              variant="danger"
              loading={deleting}
              disabled={!deleteTarget || deleteConfirmText.trim() !== deleteTarget.name}
              onClick={() => {
                if (!deleteTarget) return;
                setDeleting(true);
                void deleteIdentity(deleteTarget.id, deleteConfirmText.trim())
                  .then(() => {
                    pushToast({ tone: "warning", title: "SAK ID permanently deleted" });
                    setDeleteTarget(null);
                  })
                  .catch((err: unknown) => {
                    pushToast({
                      tone: "error",
                      title: "Delete failed",
                      description: parseSakError(err).message,
                    });
                  })
                  .finally(() => setDeleting(false));
              }}
            >
              Delete Forever
            </Button>
          </>
        }
      >
        <div className={styles.formStack}>
          <Banner tone="danger" title="Irreversible local key destruction">
            Type <strong className="mono">{deleteTarget?.name}</strong> exactly to confirm deletion.
          </Banner>
          <Input
            label="Confirm Identity Name"
            placeholder={deleteTarget?.name ?? ""}
            value={deleteConfirmText}
            onChange={(e) => setDeleteConfirmText(e.target.value)}
          />
        </div>
      </Modal>

      {qrBundle && (
        <QrExportModal
          open
          onClose={() => setQrBundle(null)}
          identityName={qrBundle.name}
          shortFingerprint={qrBundle.shortFingerprint}
          qrPayload={qrBundle.qrPayload}
        />
      )}
    </div>
  );
}
