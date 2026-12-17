import { useCallback, useEffect, useState } from "react";
import {
  FilePlus2,
  FolderOpen,
  Lock,
  Plus,
  ShieldCheck,
  Trash2,
  Unlock,
} from "lucide-react";
import {
  parseSakError,
  type ArgonPreset,
  type VaultItemEntry,
  type VaultSummary,
} from "@sakrypt/shared";
import {
  Badge,
  Banner,
  Button,
  Card,
  EmptyState,
  Input,
  Modal,
  PasswordStrengthMeter,
  SegmentedControl,
  VirtualList,
} from "@/components";
import { PageHeader } from "@/components/PageHeader";
import {
  addVaultFiles,
  createVault,
  deleteVault,
  extractVaultItem,
  listVaultItems,
  listVaults,
  lockAllVaultsCommand,
  lockVault,
  openExistingVault,
  pickOpenFilePath,
  pickOpenMultiPaths,
  pickSaveFilePath,
  removeVaultItem,
  subscribeVaultsLocked,
  unlockVault,
  verifyVaultIntegrity,
} from "@/services/tauri";
import { useAppStore } from "@/stores/appStore";
import { useToastStore } from "@/stores/toastStore";
import { cx } from "@/utils/cx";
import { formatBytes, formatUtcShort } from "@/utils/format";
import wf from "./WorkflowPage.module.css";
import styles from "./VaultsPage.module.css";

function AnimatedPadlock({ unlocked }: { unlocked: boolean }) {
  return (
    <span className={styles.padlockWrap} aria-hidden="true">
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none">
        <path
          d="M7 11V7a5 5 0 0 1 10 0v4"
          stroke={unlocked ? "var(--success)" : "var(--text-secondary)"}
          strokeWidth="2"
          strokeLinecap="round"
          className={cx(styles.shackle, unlocked && styles.shackleUnlocked)}
        />
        <rect
          x="5"
          y="11"
          width="14"
          height="10"
          rx="2.5"
          stroke={unlocked ? "var(--success)" : "var(--text-secondary)"}
          strokeWidth="2"
          fill={unlocked ? "var(--accent-soft)" : "none"}
        />
      </svg>
    </span>
  );
}

export function VaultsPage() {
  const settings = useAppStore((s) => s.settings);
  const vaultsLockedAt = useAppStore((s) => s.vaultsLockedAt);
  const pushToast = useToastStore((s) => s.push);

  const autoLockMinutes = settings?.autoLockMinutes ?? 15;

  const [vaults, setVaults] = useState<VaultSummary[]>([]);
  const [selectedVaultId, setSelectedVaultId] = useState<string>("");
  const [items, setItems] = useState<VaultItemEntry[]>([]);
  const [unlockPassword, setUnlockPassword] = useState("");
  const [unlocking, setUnlocking] = useState(false);
  const [verifying, setVerifying] = useState(false);

  const [createOpen, setCreateOpen] = useState(false);
  const [newName, setNewName] = useState("");
  const [newPath, setNewPath] = useState("");
  const [newPassphrase, setNewPassphrase] = useState("");
  const [newPreset, setNewPreset] = useState<ArgonPreset>(settings?.argonPreset ?? "standard");
  const [creating, setCreating] = useState(false);

  const [secondsLeft, setSecondsLeft] = useState(autoLockMinutes * 60);

  const refreshVaultsList = useCallback(async () => {
    const list = await listVaults();
    setVaults(list);
    setSelectedVaultId((prev) => prev || list[0]?.id || "");
  }, []);

  useEffect(() => {
    void listVaults().then((list) => {
      setVaults(list);
      setSelectedVaultId((prev) => prev || list[0]?.id || "");
    });
  }, []);

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    void subscribeVaultsLocked(() => {
      setItems([]);
      void refreshVaultsList();
    }).then((fn) => {
      unlisten = fn;
    });
    return () => {
      if (unlisten) unlisten();
    };
  }, [refreshVaultsList]);

  const selectedVault = vaults.find((v) => v.id === selectedVaultId) ?? vaults[0] ?? null;
  const anyUnlocked = vaults.some((v) => !v.locked);

  // Sync inactivity auto-lock timer when unlocked vaults exist
  useEffect(() => {
    if (!anyUnlocked) return undefined;
    const resetTimer = () => setSecondsLeft(autoLockMinutes * 60);
    window.addEventListener("mousemove", resetTimer);
    window.addEventListener("keydown", resetTimer);

    const interval = window.setInterval(() => {
      setSecondsLeft((prev) => {
        if (prev <= 1) {
          void lockAllVaultsCommand();
          setItems([]);
          void refreshVaultsList();
          pushToast({
            tone: "info",
            title: "Vaults auto-locked due to inactivity",
            description: "In-memory vault keys zeroized.",
          });
          return autoLockMinutes * 60;
        }
        return prev - 1;
      });
    }, 1000);

    return () => {
      window.removeEventListener("mousemove", resetTimer);
      window.removeEventListener("keydown", resetTimer);
      window.clearInterval(interval);
    };
  }, [anyUnlocked, autoLockMinutes, pushToast, refreshVaultsList, vaultsLockedAt]);

  const handleSelectVault = async (v: VaultSummary) => {
    setSelectedVaultId(v.id);
    setUnlockPassword("");
    if (!v.locked) {
      const list = await listVaultItems(v.id);
      setItems(list);
    } else {
      setItems([]);
    }
  };

  const handleCreateVault = async () => {
    if (!newName.trim() || !newPath.trim() || newPassphrase.length < 8) {
      pushToast({ tone: "warning", title: "Enter name, .sakvault path, and >= 8 char passphrase" });
      return;
    }
    setCreating(true);
    try {
      const v = await createVault(
        newName.trim(),
        newPath.trim(),
        newPassphrase,
        newPreset,
      );
      setCreateOpen(false);
      setNewName("");
      setNewPath("");
      setNewPassphrase("");
      setSelectedVaultId(v.id);
      setItems([]);
      await refreshVaultsList();
      pushToast({ tone: "success", title: `Vault "${v.name}" created`, description: v.filePath });
    } catch (err) {
      const sakErr = parseSakError(err);
      pushToast({ tone: "error", title: `Create failed (${sakErr.code})`, description: sakErr.message });
    } finally {
      setCreating(false);
    }
  };

  const handleOpenExisting = async () => {
    const file = await pickOpenFilePath("Open Existing .sakvault Container", [
      { name: "SAKRYPT Vault (.sakvault)", extensions: ["sakvault"] },
    ]);
    if (!file) return;
    try {
      const v = await openExistingVault(file);
      setSelectedVaultId(v.id);
      await refreshVaultsList();
      pushToast({ tone: "success", title: `Opened vault "${v.name}"` });
    } catch (err) {
      const sakErr = parseSakError(err);
      pushToast({ tone: "error", title: `Invalid vault (${sakErr.code})`, description: sakErr.message });
    }
  };

  const handleUnlock = async () => {
    if (!selectedVault || !unlockPassword) return;
    setUnlocking(true);
    try {
      const unlockedItems = await unlockVault(selectedVault.id, unlockPassword);
      setUnlockPassword("");
      setSecondsLeft(autoLockMinutes * 60);
      setItems(unlockedItems);
      await refreshVaultsList();
      pushToast({ tone: "success", title: `Unlocked "${selectedVault.name}"` });
    } catch (err) {
      const sakErr = parseSakError(err);
      pushToast({ tone: "error", title: `Unlock failed (${sakErr.code})`, description: sakErr.message });
    } finally {
      setUnlocking(false);
    }
  };

  const handleLock = async () => {
    if (!selectedVault) return;
    await lockVault(selectedVault.id);
    setItems([]);
    await refreshVaultsList();
    pushToast({ tone: "info", title: `Locked "${selectedVault.name}"`, description: "CEK zeroized." });
  };

  const handleAddFiles = async () => {
    if (!selectedVault) return;
    const files = await pickOpenMultiPaths("Select Files to Add into Vault", false);
    if (files.length === 0) return;
    try {
      const updated = await addVaultFiles(selectedVault.id, files);
      setItems(updated);
      await refreshVaultsList();
      pushToast({ tone: "success", title: `Added ${String(files.length)} file(s) atomically` });
    } catch (err) {
      const sakErr = parseSakError(err);
      pushToast({ tone: "error", title: `Add failed (${sakErr.code})`, description: sakErr.message });
    }
  };

  const handleExtractItem = async (item: VaultItemEntry) => {
    if (!selectedVault) return;
    const dest = await pickSaveFilePath(`Extract ${item.relativePath}`, item.relativePath, []);
    if (!dest) return;
    try {
      await extractVaultItem(selectedVault.id, item.id, dest);
      pushToast({ tone: "success", title: `Extracted "${item.relativePath}"`, description: dest });
    } catch (err) {
      const sakErr = parseSakError(err);
      pushToast({ tone: "error", title: `Extract failed (${sakErr.code})`, description: sakErr.message });
    }
  };

  const handleRemoveItem = async (item: VaultItemEntry) => {
    if (!selectedVault) return;
    try {
      const next = await removeVaultItem(selectedVault.id, item.id);
      setItems(next);
      await refreshVaultsList();
      pushToast({ tone: "info", title: `Removed "${item.relativePath}"` });
    } catch (err) {
      const sakErr = parseSakError(err);
      pushToast({ tone: "error", title: "Remove failed", description: sakErr.message });
    }
  };

  const handleVerifyIntegrity = async () => {
    if (!selectedVault) return;
    setVerifying(true);
    try {
      const rep = await verifyVaultIntegrity(selectedVault.id);
      await refreshVaultsList();
      pushToast({
        tone: "success",
        title: `Verified ${String(rep.verifiedItems)} item(s)`,
        description: `${formatBytes(rep.verifiedBytes)} authenticated with Poly1305 & SHA-256.`,
      });
    } catch (err) {
      const sakErr = parseSakError(err);
      pushToast({ tone: "error", title: `Integrity error (${sakErr.code})`, description: sakErr.message });
    } finally {
      setVerifying(false);
    }
  };

  const mm = String(Math.floor(secondsLeft / 60)).padStart(2, "0");
  const ss = String(secondsLeft % 60).padStart(2, "0");

  return (
    <div>
      <PageHeader
        title="Secure Vaults"
        description="Single-file .sakvault containers with crash-safe atomic rewrites, zero leaked filenames, and inactivity auto-lock."
        badge={
          anyUnlocked ? (
            <Badge tone={secondsLeft <= 60 ? "warning" : "success"}>
              <span className={cx("tnum", secondsLeft <= 60 && styles.timerPulse)}>
                Auto-lock in {mm}:{ss}
              </span>
            </Badge>
          ) : (
            <Badge tone="neutral">All Locked</Badge>
          )
        }
        actions={
          <>
            <Button variant="secondary" icon={<FolderOpen size={15} />} onClick={() => void handleOpenExisting()}>
              Open .sakvault
            </Button>
            <Button variant="primary" icon={<Plus size={15} />} onClick={() => setCreateOpen(true)}>
              New Vault
            </Button>
          </>
        }
      />

      {vaults.length === 0 ? (
        <Card>
          <EmptyState
            icon={<Lock size={26} strokeWidth={1.6} />}
            title="No encrypted vaults yet"
            description="Create a portable single-file .sakvault protected by Argon2id and XChaCha20-Poly1305, or open an existing vault file."
            action={
              <Button variant="primary" icon={<Plus size={15} />} onClick={() => setCreateOpen(true)}>
                Create First Vault
              </Button>
            }
          />
        </Card>
      ) : (
        <div className="grid-2" style={{ alignItems: "start" }}>
          <Card title="Local Vaults" subtitle="Select a vault to unlock or inspect">
            <div className={wf.stack}>
              {vaults.map((v) => {
                const active = selectedVault?.id === v.id;
                return (
                  <div
                    key={v.id}
                    className={cx(wf.itemRow, active && wf.itemRowSelected)}
                    style={{ cursor: "pointer", borderRadius: "var(--radius-sm)" }}
                    onClick={() => void handleSelectVault(v)}
                  >
                    <div className={wf.row} style={{ minWidth: 0 }}>
                      <AnimatedPadlock unlocked={!v.locked} />
                      <div style={{ minWidth: 0 }}>
                        <div style={{ fontWeight: 600 }}>{v.name}</div>
                        <div className="text-caption tnum">
                          {String(v.itemCount)} item(s) · {formatBytes(v.containerSizeBytes)} on disk
                        </div>
                      </div>
                    </div>
                    <Badge tone={v.locked ? "neutral" : "success"}>
                      {v.locked ? "Locked" : "Unlocked"}
                    </Badge>
                  </div>
                );
              })}
            </div>
          </Card>

          {selectedVault && (
            <Card
              title={selectedVault.name}
              subtitle={selectedVault.filePath}
              action={
                !selectedVault.locked ? (
                  <Button size="sm" variant="secondary" icon={<Lock size={14} />} onClick={() => void handleLock()}>
                    Lock (Ctrl+L)
                  </Button>
                ) : (
                  <Button
                    size="sm"
                    variant="ghost"
                    icon={<Trash2 size={14} />}
                    onClick={() =>
                      void deleteVault(selectedVault.id, false).then(() => {
                        setSelectedVaultId("");
                        void refreshVaultsList();
                        pushToast({ tone: "info", title: "Removed vault from list (file kept on disk)" });
                      })
                    }
                  >
                    Remove
                  </Button>
                )
              }
            >
              {selectedVault.locked ? (
                <div className={wf.stack}>
                  <Banner tone="info" title="Vault is locked">
                    All file names, hashes, and payloads inside `{selectedVault.name}` remain encrypted until unlocked.
                  </Banner>
                  <Input
                    label="Vault Passphrase"
                    type="password"
                    value={unlockPassword}
                    onChange={(e) => setUnlockPassword(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") void handleUnlock();
                    }}
                  />
                  <Button
                    variant="primary"
                    loading={unlocking}
                    icon={<Unlock size={15} />}
                    disabled={unlockPassword.length === 0}
                    onClick={() => void handleUnlock()}
                  >
                    Unlock Vault
                  </Button>
                </div>
              ) : (
                <div className={cx(wf.stack, styles.contentsWrap)}>
                  <div className={wf.row}>
                    <Button variant="primary" size="sm" icon={<FilePlus2 size={14} />} onClick={() => void handleAddFiles()}>
                      Add Files
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      loading={verifying}
                      icon={<ShieldCheck size={14} />}
                      onClick={() => void handleVerifyIntegrity()}
                    >
                      Verify Integrity
                    </Button>
                  </div>

                  {selectedVault.lastVerifiedAt && (
                    <div className="text-caption">
                      Last verified cleanly: {formatUtcShort(selectedVault.lastVerifiedAt)}
                    </div>
                  )}

                  {items.length === 0 ? (
                    <EmptyState
                      icon={<FilePlus2 size={22} />}
                      title="Vault is empty"
                      description="Add files to encrypt them directly inside this single .sakvault container."
                    />
                  ) : (
                    <VirtualList
                      items={items}
                      rowHeight={56}
                      height={Math.min(300, Math.max(112, items.length * 56))}
                      ariaLabel="Encrypted vault items"
                      getKey={(it) => it.id}
                      renderRow={(it) => (
                        <div className={wf.itemRow}>
                          <div style={{ minWidth: 0 }}>
                            <div style={{ fontWeight: 500 }}>{it.relativePath}</div>
                            <div className="text-caption tnum">
                              {formatBytes(it.sizeBytes)} · {formatUtcShort(it.addedAt)}
                            </div>
                          </div>
                          <div className={wf.row}>
                            <Button size="sm" variant="secondary" onClick={() => void handleExtractItem(it)}>
                              Extract
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              icon={<Trash2 size={13} />}
                              onClick={() => void handleRemoveItem(it)}
                            >
                              Delete
                            </Button>
                          </div>
                        </div>
                      )}
                    />
                  )}
                </div>
              )}
            </Card>
          )}
        </div>
      )}

      <Modal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="Create New Secure Vault"
        description="Portable encrypted .sakvault container"
      >
        <div className={wf.stack}>
          <Input
            label="Vault Display Name"
            placeholder="e.g., Tax & Legal Archive"
            value={newName}
            onChange={(e) => setNewName(e.target.value)}
          />
          <div className={wf.row}>
            <div style={{ flex: 1, minWidth: "200px" }}>
              <Input
                label=".sakvault Location"
                value={newPath}
                onChange={(e) => setNewPath(e.target.value)}
                placeholder="D:\Vaults\archive.sakvault"
              />
            </div>
            <div style={{ marginTop: "22px" }}>
              <Button
                variant="secondary"
                onClick={() =>
                  void pickSaveFilePath(
                    "Save New .sakvault File",
                    `${(newName.trim() || "vault").replace(/\s+/g, "_")}.sakvault`,
                    [{ name: "SAKRYPT Vault (.sakvault)", extensions: ["sakvault"] }],
                  ).then((p) => {
                    if (p) setNewPath(p.endsWith(".sakvault") ? p : `${p}.sakvault`);
                  })
                }
              >
                Browse…
              </Button>
            </div>
          </div>
          <Input
            label="Master Vault Passphrase (min 8 characters)"
            type="password"
            value={newPassphrase}
            onChange={(e) => setNewPassphrase(e.target.value)}
          />
          {newPassphrase.length > 0 && <PasswordStrengthMeter password={newPassphrase} />}
          <div>
            <label className={wf.fieldLabel}>Argon2id Hardening Preset</label>
            <SegmentedControl<ArgonPreset>
              ariaLabel="Vault Argon2id preset"
              value={newPreset}
              onChange={setNewPreset}
              options={[
                { value: "fast", label: "Fast (~69ms)" },
                { value: "standard", label: "Standard (~641ms)" },
                { value: "paranoid", label: "Paranoid (~1.2s)" },
              ]}
            />
          </div>
          <div className={wf.between}>
            <Button variant="ghost" onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              loading={creating}
              disabled={!newName.trim() || !newPath.trim() || newPassphrase.length < 8}
              onClick={() => void handleCreateVault()}
            >
              Create Vault
            </Button>
          </div>
        </div>
      </Modal>
    </div>
  );
}
