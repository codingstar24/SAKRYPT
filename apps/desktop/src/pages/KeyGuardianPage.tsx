import { useMemo, useState } from "react";
import { Download, FolderOpen, KeyRound, Printer, RotateCcw, ShieldCheck } from "lucide-react";
import {
  parseSakError,
  type ArgonPreset,
  type KeyBackupExportOutcome,
  type SakKeyPreview,
} from "@sakrypt/shared";
import {
  Badge,
  Banner,
  Button,
  Card,
  CopyButton,
  Input,
  Modal,
  PasswordStrengthMeter,
  SegmentedControl,
} from "@/components";
import { PageHeader } from "@/components/PageHeader";
import {
  exportSakkeyBackup,
  pickOpenFilePath,
  pickSaveFilePath,
  previewSakkeyBackup,
  restoreSakkeyBackup,
} from "@/services/tauri";
import { useAppStore } from "@/stores/appStore";
import { useIdentityStore } from "@/stores/identityStore";
import { useToastStore } from "@/stores/toastStore";
import { cx } from "@/utils/cx";
import { formatUtcShort } from "@/utils/format";
import wf from "./WorkflowPage.module.css";

type KgTab = "backup" | "restore";

export function KeyGuardianPage() {
  const identities = useIdentityStore((s) => s.identities);
  const contacts = useIdentityStore((s) => s.contacts);
  const activeIdentityId = useIdentityStore((s) => s.activeIdentityId);
  const refreshAll = useIdentityStore((s) => s.refreshAll);
  const setActiveIdentityId = useIdentityStore((s) => s.setActiveIdentityId);
  const settings = useAppStore((s) => s.settings);
  const pushToast = useToastStore((s) => s.push);

  const activeIds = useMemo(() => identities.filter((i) => !i.archived), [identities]);
  const defaultId = activeIds.find((i) => i.id === activeIdentityId)?.id ?? activeIds[0]?.id ?? "";

  const [tab, setTab] = useState<KgTab>("backup");

  // Backup form state
  const [selectedId, setSelectedId] = useState(defaultId);
  const [idPassphrase, setIdPassphrase] = useState("");
  const [backupPassphrase, setBackupPassphrase] = useState("");
  const [confirmPassphrase, setConfirmPassphrase] = useState("");
  const [preset, setPreset] = useState<ArgonPreset>(settings?.argonPreset ?? "standard");
  const [recoveryContactId, setRecoveryContactId] = useState("");
  const [exporting, setExporting] = useState(false);
  const [exportOutcome, setExportOutcome] = useState<KeyBackupExportOutcome | null>(null);
  const [kitModalOpen, setKitModalOpen] = useState(false);

  // Restore form state
  const [restorePath, setRestorePath] = useState("");
  const [preview, setPreview] = useState<SakKeyPreview | null>(null);
  const [restoreMode, setRestoreMode] = useState<"passphrase" | "recipient">("passphrase");
  const [restoreBackupPw, setRestoreBackupPw] = useState("");
  const [restoreRecoveryId, setRestoreRecoveryId] = useState("");
  const [restoreRecoveryPw, setRestoreRecoveryPw] = useState("");
  const [restoreLocalPw, setRestoreLocalPw] = useState("");
  const [restoreOverrideName, setRestoreOverrideName] = useState("");
  const [restoring, setRestoring] = useState(false);

  const resolvedId = selectedId || defaultId;
  const chosenIdentity = activeIds.find((i) => i.id === resolvedId) ?? null;
  const chosenRecoveryContact = contacts.find((c) => c.id === recoveryContactId) ?? null;

  const handleExport = async () => {
    if (!chosenIdentity || backupPassphrase.length < 12 || backupPassphrase !== confirmPassphrase) {
      pushToast({ tone: "warning", title: "Enter a matching backup passphrase (>= 12 characters)" });
      return;
    }
    const outPath = await pickSaveFilePath(
      "Save Encrypted .sakkey Backup",
      `${chosenIdentity.name.replace(/\s+/g, "_")}.sakkey`,
      [{ name: "SAKRYPT Identity Backup (.sakkey)", extensions: ["sakkey"] }],
    );
    if (!outPath) return;

    setExporting(true);
    try {
      const res = await exportSakkeyBackup({
        identityId: chosenIdentity.id,
        identityPassphrase: idPassphrase.trim() || null,
        backupPassphrase,
        argonPreset: preset,
        recoveryContactId: recoveryContactId || null,
        outputPath: outPath,
      });
      setExportOutcome(res);
      setBackupPassphrase("");
      setConfirmPassphrase("");
      setIdPassphrase("");
      await refreshAll();
      pushToast({ tone: "success", title: "Encrypted .sakkey backup created", description: res.outputPath });
    } catch (err) {
      const sakErr = parseSakError(err);
      pushToast({ tone: "error", title: `Backup failed (${sakErr.code})`, description: sakErr.message });
    } finally {
      setExporting(false);
    }
  };

  const handleBrowseRestore = async () => {
    const file = await pickOpenFilePath("Open Key Guardian .sakkey Backup", [
      { name: "SAKRYPT Identity Backup (.sakkey)", extensions: ["sakkey"] },
    ]);
    if (!file) return;
    setRestorePath(file);
    try {
      const prev = await previewSakkeyBackup(file);
      setPreview(prev);
      if (prev.matchingLocalRecoveryId) {
        setRestoreRecoveryId(prev.matchingLocalRecoveryId);
      }
    } catch (err) {
      const sakErr = parseSakError(err);
      setPreview(null);
      pushToast({ tone: "error", title: `Invalid backup (${sakErr.code})`, description: sakErr.message });
    }
  };

  const handleRestoreNow = async () => {
    if (!restorePath.trim()) return;
    setRestoring(true);
    try {
      const restored = await restoreSakkeyBackup({
        backupPath: restorePath.trim(),
        backupPassphrase: restoreMode === "passphrase" ? restoreBackupPw : null,
        recoveryIdentityId: restoreMode === "recipient" ? restoreRecoveryId || null : null,
        recoveryIdentityPassphrase: restoreMode === "recipient" ? restoreRecoveryPw.trim() || null : null,
        localPassphrase: restoreLocalPw.trim() || null,
        overrideName: restoreOverrideName.trim() || null,
      });
      setActiveIdentityId(restored.id);
      await refreshAll();
      setRestoreBackupPw("");
      setRestoreRecoveryPw("");
      setRestoreLocalPw("");
      pushToast({
        tone: "success",
        title: `Restored SAK ID "${restored.name}"`,
        description: restored.shortFingerprint,
      });
    } catch (err) {
      const sakErr = parseSakError(err);
      pushToast({ tone: "error", title: `Restore failed (${sakErr.code})`, description: sakErr.message });
    } finally {
      setRestoring(false);
    }
  };

  return (
    <div>
      <PageHeader
        title="Key Guardian"
        description="Back up DPAPI-bound SAK IDs into offline encrypted .sakkey archives and printable recovery sheets."
        badge={<Badge tone="accent">Argon2id + ML-KEM-1024 Escrow</Badge>}
      />

      <div className={wf.stack}>
        <SegmentedControl<KgTab>
          ariaLabel="Key Guardian mode"
          value={tab}
          onChange={setTab}
          options={[
            { value: "backup", label: "Back Up Identity (.sakkey)", icon: <KeyRound size={14} /> },
            { value: "restore", label: "Restore From Backup", icon: <RotateCcw size={14} /> },
          ]}
        />

        {tab === "backup" && (
          <div className="grid-2" style={{ alignItems: "start" }}>
            <Card title="Local Identity Backup Health" subtitle="DPAPI keys require offline backup before OS reinstall">
              <div className={wf.stack}>
                {activeIds.map((id) => (
                  <div
                    key={id.id}
                    className={cx(wf.itemRow, resolvedId === id.id && wf.itemRowSelected)}
                    style={{ cursor: "pointer", borderRadius: "var(--radius-sm)" }}
                    onClick={() => setSelectedId(id.id)}
                  >
                    <div style={{ minWidth: 0 }}>
                      <div style={{ fontWeight: 600 }}>{id.name}</div>
                      <div className="mono text-caption">{id.shortFingerprint}</div>
                      <div className="text-caption">
                        {id.lastBackupAt
                          ? `Last backed up: ${formatUtcShort(id.lastBackupAt)}`
                          : "Never backed up"}
                      </div>
                    </div>
                    <Badge tone={id.backupStale ? "warning" : "success"}>
                      {id.backupStale ? "Backup Stale" : "Backed Up"}
                    </Badge>
                  </div>
                ))}
              </div>
            </Card>

            <Card title="Export Encrypted .sakkey + Recovery Sheet" subtitle="Keep passphrase & printed sheet separate from the .sakkey file">
              <div className={wf.stack}>
                {chosenIdentity?.hasPassphraseLayer && (
                  <Input
                    label="Current SAK ID Passphrase (unlock DPAPI layer)"
                    type="password"
                    value={idPassphrase}
                    onChange={(e) => setIdPassphrase(e.target.value)}
                  />
                )}

                <Input
                  label="Backup Encryption Passphrase (min 12 chars)"
                  type="password"
                  value={backupPassphrase}
                  onChange={(e) => setBackupPassphrase(e.target.value)}
                />
                <Input
                  label="Confirm Backup Passphrase"
                  type="password"
                  value={confirmPassphrase}
                  onChange={(e) => setConfirmPassphrase(e.target.value)}
                  error={
                    confirmPassphrase && confirmPassphrase !== backupPassphrase
                      ? "Backup passphrases do not match."
                      : undefined
                  }
                />
                {backupPassphrase.length > 0 && <PasswordStrengthMeter password={backupPassphrase} />}

                <div>
                  <label className={wf.fieldLabel} htmlFor="kg-recovery-contact">
                    Optional Trusted Recovery Recipient (ML-KEM-1024 Escrow)
                  </label>
                  <select
                    id="kg-recovery-contact"
                    className={wf.selectInput}
                    value={recoveryContactId}
                    onChange={(e) => setRecoveryContactId(e.target.value)}
                  >
                    <option value="">None — passphrase only</option>
                    {contacts.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.name} ({c.shortFingerprint}) [{c.trustState}]
                      </option>
                    ))}
                  </select>
                </div>

                {chosenRecoveryContact?.trustState === "unverified" && (
                  <Banner tone="warning" title="Selected recovery contact is Unverified">
                    Verify this trusted person&apos;s fingerprint out-of-band before granting backup recovery access.
                  </Banner>
                )}

                <div>
                  <label className={wf.fieldLabel}>Argon2id Preset</label>
                  <SegmentedControl<ArgonPreset>
                    ariaLabel="Key Guardian Argon2id preset"
                    value={preset}
                    onChange={setPreset}
                    options={[
                      { value: "fast", label: "Fast (~69ms)" },
                      { value: "standard", label: "Standard (~641ms)" },
                      { value: "paranoid", label: "Paranoid (~1.2s)" },
                    ]}
                  />
                </div>

                <Button
                  variant="primary"
                  loading={exporting}
                  icon={<Download size={15} />}
                  disabled={
                    !chosenIdentity ||
                    backupPassphrase.length < 12 ||
                    backupPassphrase !== confirmPassphrase
                  }
                  onClick={() => void handleExport()}
                >
                  Export .sakkey & Recovery Kit
                </Button>

                {exportOutcome && (
                  <Banner
                    tone="success"
                    title="Backup exported & freshness verified"
                    action={
                      <Button size="sm" variant="secondary" icon={<Printer size={14} />} onClick={() => setKitModalOpen(true)}>
                        View Recovery Kit
                      </Button>
                    }
                  >
                    <div className="mono text-caption" style={{ wordBreak: "break-all" }}>
                      SHA-256: {exportOutcome.fileSha256Hex}
                    </div>
                  </Banner>
                )}
              </div>
            </Card>
          </div>
        )}

        {tab === "restore" && (
          <Card title="Restore Identity Onto This Windows Machine" subtitle="Unwraps .sakkey and re-seals keys locally under this Windows account DPAPI">
            <div className={wf.stack}>
              <div className={wf.row}>
                <div style={{ flex: 1, minWidth: "240px" }}>
                  <Input
                    label="Backup .sakkey File"
                    value={restorePath}
                    onChange={(e) => setRestorePath(e.target.value)}
                  />
                </div>
                <div style={{ marginTop: "22px" }}>
                  <Button variant="secondary" icon={<FolderOpen size={15} />} onClick={() => void handleBrowseRestore()}>
                    Browse .sakkey…
                  </Button>
                </div>
              </div>

              {preview && (
                <>
                  <Banner tone="info" title={`Backup Identity: ${preview.identityName}`}>
                    <div className="mono text-caption">
                      Fingerprint: {preview.identityFingerprint}
                      <br />
                      Backed up: {formatUtcShort(preview.backedUpAt)}
                      {preview.hasRecoveryRecipient
                        ? ` · Recovery Escrow: ${preview.recoveryRecipientName ?? ""}`
                        : ""}
                    </div>
                  </Banner>

                  {preview.hasRecoveryRecipient && (
                    <SegmentedControl<"passphrase" | "recipient">
                      ariaLabel="Restore method"
                      value={restoreMode}
                      onChange={setRestoreMode}
                      options={[
                        { value: "passphrase", label: "Use Backup Passphrase" },
                        { value: "recipient", label: "Use Trusted Recovery Key" },
                      ]}
                    />
                  )}

                  {restoreMode === "passphrase" ? (
                    <Input
                      label="Backup Passphrase"
                      type="password"
                      value={restoreBackupPw}
                      onChange={(e) => setRestoreBackupPw(e.target.value)}
                    />
                  ) : (
                    <div className={wf.stack}>
                      <select
                        className={wf.selectInput}
                        value={restoreRecoveryId}
                        onChange={(e) => setRestoreRecoveryId(e.target.value)}
                      >
                        <option value="">Select recovery SAK ID…</option>
                        {activeIds.map((id) => (
                          <option key={id.id} value={id.id}>
                            {id.name} ({id.shortFingerprint})
                            {preview.matchingLocalRecoveryId === id.id ? " ★ Match" : ""}
                          </option>
                        ))}
                      </select>
                      <Input
                        label="Recovery SAK ID Passphrase (if protected)"
                        type="password"
                        value={restoreRecoveryPw}
                        onChange={(e) => setRestoreRecoveryPw(e.target.value)}
                      />
                    </div>
                  )}

                  <Input
                    label="New Local Secondary Passphrase (Optional over DPAPI)"
                    type="password"
                    value={restoreLocalPw}
                    onChange={(e) => setRestoreLocalPw(e.target.value)}
                  />
                  <Input
                    label="Override Local Name (Optional)"
                    placeholder={preview.identityName}
                    value={restoreOverrideName}
                    onChange={(e) => setRestoreOverrideName(e.target.value)}
                  />

                  <Button
                    variant="primary"
                    loading={restoring}
                    icon={<ShieldCheck size={15} />}
                    onClick={() => void handleRestoreNow()}
                  >
                    Restore SAK ID Locally
                  </Button>
                </>
              )}
            </div>
          </Card>
        )}
      </div>

      <Modal
        open={kitModalOpen && Boolean(exportOutcome)}
        onClose={() => setKitModalOpen(false)}
        title="Printable Offline Recovery Worksheet"
        description="Store this printed sheet physically separate from your .sakkey archive"
        size="lg"
      >
        {exportOutcome && (
          <div className={wf.stack}>
            <pre
              className="mono"
              style={{
                whiteSpace: "pre-wrap",
                fontSize: "0.75rem",
                padding: "12px",
                borderRadius: "var(--radius-md)",
                background: "var(--bg-subtle)",
                border: "1px solid var(--border-subtle)",
                maxHeight: "360px",
                overflowY: "auto",
              }}
            >
              {exportOutcome.printableKitText}
            </pre>
            <div className={wf.between}>
              <CopyButton value={exportOutcome.printableKitText} label="Copy Recovery Sheet" />
              <Button variant="primary" icon={<Printer size={15} />} onClick={() => window.print()}>
                Print Sheet
              </Button>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}
