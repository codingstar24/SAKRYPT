import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  CheckSquare,
  Eye,
  EyeOff,
  FilePlus2,
  FolderPlus,
  KeyRound,
  Lock,
  ShieldAlert,
  Square,
  Trash2,
  Users,
  XCircle,
} from "lucide-react";
import {
  parseSakError,
  type ArgonPreset,
  type ChunkSizeMiB,
  type EncryptionMode,
  type InputPathSummary,
  type JobProgressEvent,
  type PrivacyPaddingBucket,
} from "@sakrypt/shared";
import {
  AnimatedSuccessCheckmark,
  Badge,
  Banner,
  Button,
  Card,
  CopyButton,
  Input,
  Modal,
  PasswordStrengthMeter,
  ProgressMeter,
  SegmentedControl,
  Tooltip,
  VirtualList,
} from "@/components";
import { PageHeader } from "@/components/PageHeader";
import {
  cancelJob,
  inspectInputs,
  listOperations,
  pickOpenMultiPaths,
  pickSaveFilePath,
  startEncryptJob,
  subscribeJobProgress,
} from "@/services/tauri";
import { useAppStore } from "@/stores/appStore";
import { useIdentityStore } from "@/stores/identityStore";
import { useToastStore } from "@/stores/toastStore";
import { cx } from "@/utils/cx";
import { baseName, formatBytes, formatEtaMs, formatSpeedBps } from "@/utils/format";
import styles from "./WorkflowPage.module.css";

const STEP_LABELS = [
  "1. Inputs",
  "2. Mode",
  "3. Keys",
  "4. Privacy",
  "5. Destination",
  "6. Review",
  "7. Encrypt",
] as const;

export function EncryptPage() {
  const navigate = useNavigate();
  const identities = useIdentityStore((s) => s.identities);
  const contacts = useIdentityStore((s) => s.contacts);
  const activeIdentityId = useIdentityStore((s) => s.activeIdentityId);
  const settings = useAppStore((s) => s.settings);
  const pendingEncryptPaths = useAppStore((s) => s.pendingEncryptPaths);
  const setPendingEncryptPaths = useAppStore((s) => s.setPendingEncryptPaths);
  const setRecentOperations = useAppStore((s) => s.setRecentOperations);
  const pushToast = useToastStore((s) => s.push);

  const activeIdentities = useMemo(
    () => identities.filter((i) => !i.archived),
    [identities],
  );
  const defaultSelfId =
    activeIdentities.find((i) => i.id === activeIdentityId)?.id ??
    activeIdentities[0]?.id ??
    "";

  const [step, setStep] = useState(1);
  const [inputs, setInputs] = useState<InputPathSummary[]>([]);
  const [mode, setMode] = useState<EncryptionMode>(
    activeIdentities.length > 0 ? "personal" : "password",
  );
  const [selectedSelfId, setSelectedSelfId] = useState(defaultSelfId);
  const [selfPassphrase, setSelfPassphrase] = useState("");
  const [selectedContactIds, setSelectedContactIds] = useState<string[]>([]);
  const [contactSearch, setContactSearch] = useState("");
  const [includeSelf, setIncludeSelf] = useState(true);
  const [excludeSelfConfirmOpen, setExcludeSelfConfirmOpen] = useState(false);

  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [capsLockOn, setCapsLockOn] = useState(false);
  const [argonPreset, setArgonPreset] = useState<ArgonPreset>(
    settings?.argonPreset ?? "standard",
  );

  const [signEnabled, setSignEnabled] = useState(false);
  const [signerId, setSignerId] = useState(defaultSelfId);
  const [privacyMode, setPrivacyMode] = useState(settings?.privacyModeDefault ?? false);
  const [paddingBucket, setPaddingBucket] = useState<PrivacyPaddingBucket>("none");
  const [chunkSizeMiB, setChunkSizeMiB] = useState<ChunkSizeMiB>(
    settings?.chunkSizeMiB ?? 4,
  );
  const [outputPath, setOutputPath] = useState("");

  const [activeJobId, setActiveJobId] = useState<string | null>(null);
  const [progress, setProgress] = useState<JobProgressEvent | null>(null);

  const resolvedSelfId = selectedSelfId || defaultSelfId;
  const resolvedSignerId = signerId || defaultSelfId;
  const selfIdentity = activeIdentities.find((i) => i.id === resolvedSelfId) ?? null;
  const signerIdentity = activeIdentities.find((i) => i.id === resolvedSignerId) ?? null;

  useEffect(() => {
    if (pendingEncryptPaths.length === 0) return;
    const dropped = [...pendingEncryptPaths];
    setPendingEncryptPaths([]);
    void inspectInputs(dropped).then((items) => {
      setInputs((prev) => {
        const seen = new Set(prev.map((x) => x.path));
        return [...prev, ...items.filter((x) => !seen.has(x.path))];
      });
    });
  }, [pendingEncryptPaths, setPendingEncryptPaths]);

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    void subscribeJobProgress((ev) => {
      if (ev.jobId !== activeJobId) return;
      setProgress(ev);
      if (ev.phase === "completed") {
        void listOperations(50).then(setRecentOperations);
      }
    }).then((fn) => {
      unlisten = fn;
    });
    return () => {
      if (unlisten) unlisten();
    };
  }, [activeJobId, setRecentOperations]);

  const totalInputBytes = useMemo(
    () => inputs.reduce((acc, i) => acc + i.totalBytes, 0),
    [inputs],
  );
  const totalInputFiles = useMemo(
    () => inputs.reduce((acc, i) => acc + i.fileCount, 0),
    [inputs],
  );

  const filteredContacts = useMemo(() => {
    const q = contactSearch.trim().toLowerCase();
    if (!q) return contacts;
    return contacts.filter(
      (c) =>
        c.name.toLowerCase().includes(q) ||
        c.fingerprint.toLowerCase().includes(q) ||
        c.tags.some((t) => t.toLowerCase().includes(q)),
    );
  }, [contacts, contactSearch]);

  const selectedContacts = useMemo(
    () => contacts.filter((c) => selectedContactIds.includes(c.id)),
    [contacts, selectedContactIds],
  );
  const unverifiedSelected = selectedContacts.filter((c) => c.trustState === "unverified");

  const handleAddFiles = async (directory: boolean) => {
    const chosen = await pickOpenMultiPaths(
      directory ? "Select Folder to Encrypt" : "Select Files to Encrypt",
      directory,
    );
    if (chosen.length === 0) return;
    const summarized = await inspectInputs(chosen);
    setInputs((prev) => {
      const seen = new Set(prev.map((x) => x.path));
      return [...prev, ...summarized.filter((x) => !seen.has(x.path))];
    });
    if (!outputPath && chosen[0]) {
      const firstBase = baseName(chosen[0]);
      const fallbackDir = settings?.defaultOutputDir ?? "";
      const fileStem = privacyMode ? "archive_pq1" : firstBase;
      setOutputPath(fallbackDir ? `${fallbackDir}\\${fileStem}.sak` : `${chosen[0]}.sak`);
    }
  };

  const handleToggleContact = (id: string) => {
    setSelectedContactIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id],
    );
  };

  const handleToggleIncludeSelf = () => {
    if (includeSelf) {
      setExcludeSelfConfirmOpen(true);
    } else {
      setIncludeSelf(true);
    }
  };

  const handleBrowseOutput = async () => {
    const defaultName = privacyMode
      ? `package_${String(Date.now() % 100000)}.sak`
      : `${inputs[0]?.name ?? "encrypted"}.sak`;
    const chosen = await pickSaveFilePath("Save Encrypted .sak Container", defaultName, [
      { name: "SAKRYPT Container (.sak)", extensions: ["sak"] },
    ]);
    if (chosen) {
      setOutputPath(chosen.endsWith(".sak") ? chosen : `${chosen}.sak`);
    }
  };

  const canProceedKeys = useMemo(() => {
    if (mode === "personal") return Boolean(resolvedSelfId);
    if (mode === "recipient") {
      return selectedContactIds.length > 0 && (!includeSelf || Boolean(resolvedSelfId));
    }
    return password.length >= 12 && password === confirmPassword;
  }, [confirmPassword, includeSelf, mode, password, resolvedSelfId, selectedContactIds.length]);

  const handleStartEncrypt = async () => {
    if (inputs.length === 0 || !outputPath.trim()) {
      pushToast({ tone: "warning", title: "Select input files and destination .sak path" });
      return;
    }
    setStep(7);
    setProgress(null);
    try {
      const jobId = await startEncryptJob({
        inputPaths: inputs.map((i) => i.path),
        outputPath: outputPath.trim(),
        mode,
        identityId:
          mode === "personal" || (mode === "recipient" && includeSelf)
            ? resolvedSelfId || null
            : null,
        identityPassphrase: selfPassphrase.trim() || null,
        recipientContactIds: mode === "recipient" ? selectedContactIds : [],
        includeSelf: mode === "recipient" ? includeSelf : false,
        password: mode === "password" ? password : null,
        argonPreset,
        signerIdentityId: signEnabled && resolvedSignerId ? resolvedSignerId : null,
        signerPassphrase: selfPassphrase.trim() || null,
        privacyMode,
        paddingBucket,
        chunkSizeMiB,
      });
      setActiveJobId(jobId);
    } catch (err) {
      const sakErr = parseSakError(err);
      pushToast({
        tone: "error",
        title: `Encryption failed (${sakErr.code})`,
        description: sakErr.message,
      });
      setStep(6);
    }
  };

  const handleCancel = async () => {
    if (!activeJobId) return;
    await cancelJob(activeJobId);
  };

  const handleResetWizard = () => {
    setInputs([]);
    setOutputPath("");
    setPassword("");
    setConfirmPassword("");
    setSelfPassphrase("");
    setActiveJobId(null);
    setProgress(null);
    setStep(1);
  };

  const isRunning =
    Boolean(activeJobId) &&
    progress?.phase !== "completed" &&
    progress?.phase !== "cancelled" &&
    progress?.phase !== "failed";

  return (
    <div>
      <PageHeader
        title="Encrypt"
        description="Protect files and folders into authenticated PQ1 .sak containers."
        badge={<Badge tone="accent">XChaCha20-Poly1305 + ML-KEM-1024</Badge>}
      />

      <div className={styles.stack}>
        <div className={styles.stepperTrack} role="tablist" aria-label="Encryption workflow steps">
          {STEP_LABELS.map((label, idx) => {
            const num = idx + 1;
            const disabled = num === 7 && !activeJobId;
            return (
              <button
                key={label}
                type="button"
                disabled={disabled}
                className={cx(
                  styles.stepPill,
                  step === num && styles.stepPillActive,
                  step > num && styles.stepPillDone,
                )}
                onClick={() => {
                  if (!isRunning && num < 7) setStep(num);
                }}
              >
                {label}
              </button>
            );
          })}
        </div>

        {step === 1 && (
          <Card
            title="Step 1 · Select Files & Folders"
            subtitle="Drop files anywhere in this window or browse below — folders preserve full hierarchy."
          >
            <div className={styles.stack}>
              <div className={styles.dropZone}>
                <p style={{ margin: 0, fontWeight: 500 }}>
                  Drag files or folders into SAKRYPT, or add items from disk
                </p>
                <div className={styles.row}>
                  <Button
                    variant="primary"
                    icon={<FilePlus2 size={15} />}
                    onClick={() => void handleAddFiles(false)}
                  >
                    Add Files
                  </Button>
                  <Button
                    variant="secondary"
                    icon={<FolderPlus size={15} />}
                    onClick={() => void handleAddFiles(true)}
                  >
                    Add Folder
                  </Button>
                </div>
              </div>

              {inputs.length > 0 && (
                <>
                  <div className={styles.between}>
                    <span className="text-caption tnum">
                      {String(inputs.length)} item(s) · {String(totalInputFiles)} file(s) ·{" "}
                      {formatBytes(totalInputBytes)} total
                    </span>
                    <Button size="sm" variant="ghost" onClick={() => setInputs([])}>
                      Clear List
                    </Button>
                  </div>
                  <VirtualList
                    items={inputs}
                    rowHeight={48}
                    height={Math.min(240, Math.max(96, inputs.length * 48))}
                    ariaLabel="Selected files and folders"
                    getKey={(item) => item.path}
                    renderRow={(item) => (
                      <div className={styles.itemRow}>
                        <div style={{ minWidth: 0 }}>
                          <div style={{ fontWeight: 500, overflow: "hidden", textOverflow: "ellipsis" }}>
                            {item.name}
                          </div>
                          <div className="text-caption tnum">
                            {item.kind === "folder"
                              ? `${String(item.fileCount)} files · `
                              : ""}
                            {formatBytes(item.totalBytes)}
                          </div>
                        </div>
                        <Button
                          size="sm"
                          variant="ghost"
                          icon={<Trash2 size={14} />}
                          aria-label={`Remove ${item.name}`}
                          onClick={() =>
                            setInputs((prev) => prev.filter((x) => x.path !== item.path))
                          }
                        >
                          Remove
                        </Button>
                      </div>
                    )}
                  />
                </>
              )}

              <div className={styles.between}>
                <span className="text-caption">
                  All inputs are authenticated with per-file SHA-256 + Poly1305 AEAD tags.
                </span>
                <Button
                  variant="primary"
                  disabled={inputs.length === 0}
                  onClick={() => setStep(2)}
                >
                  Next: Choose Mode
                </Button>
              </div>
            </div>
          </Card>
        )}

        {step === 2 && (
          <Card title="Step 2 · Choose Encryption Mode" subtitle="Pick who can unlock this .sak package">
            <div className={styles.stack}>
              <div className={styles.modeGrid}>
                <button
                  type="button"
                  className={cx(styles.modeCard, mode === "personal" && styles.modeCardActive)}
                  onClick={() => setMode("personal")}
                >
                  <Lock size={18} style={{ color: "var(--accent)" }} />
                  <strong>Personal Backup</strong>
                  <span className="text-caption">
                    Encrypt strictly for your own SAK ID (`ML-KEM-1024`). Zero passwords to forget.
                  </span>
                </button>
                <button
                  type="button"
                  className={cx(styles.modeCard, mode === "recipient" && styles.modeCardActive)}
                  onClick={() => setMode("recipient")}
                >
                  <Users size={18} style={{ color: "var(--accent)" }} />
                  <strong>Share with Recipients</strong>
                  <span className="text-caption">
                    Wrap the package key independently for 1 to 256 contacts (plus optionally yourself).
                  </span>
                </button>
                <button
                  type="button"
                  className={cx(styles.modeCard, mode === "password" && styles.modeCardActive)}
                  onClick={() => setMode("password")}
                >
                  <KeyRound size={18} style={{ color: "var(--accent)" }} />
                  <strong>Password Portable</strong>
                  <span className="text-caption">
                    Unlock with a high-entropy passphrase using Argon2id memory-hard key derivation.
                  </span>
                </button>
              </div>

              <div className={styles.between}>
                <Button variant="ghost" onClick={() => setStep(1)}>
                  Back
                </Button>
                <Button variant="primary" onClick={() => setStep(3)}>
                  Next: Keys & Recipients
                </Button>
              </div>
            </div>
          </Card>
        )}

        {step === 3 && (
          <Card
            title="Step 3 · Keys, Recipients & Passphrases"
            subtitle="Configure who can decrypt this package"
          >
            <div className={styles.stack}>
              {(mode === "personal" || (mode === "recipient" && includeSelf)) && (
                <div>
                  <label className={styles.fieldLabel} htmlFor="encrypt-self-id">
                    {mode === "personal" ? "Encrypt With Local SAK ID" : "Your Included SAK ID"}
                  </label>
                  {activeIdentities.length === 0 ? (
                    <Banner
                      tone="warning"
                      title="No local SAK ID found"
                      action={
                        <Button size="sm" variant="secondary" onClick={() => navigate("/sak-id")}>
                          Create SAK ID
                        </Button>
                      }
                    >
                      Create a SAK ID first, or switch back to Password Portable mode.
                    </Banner>
                  ) : (
                    <>
                      <select
                        id="encrypt-self-id"
                        className={styles.selectInput}
                        value={resolvedSelfId}
                        onChange={(e) => setSelectedSelfId(e.target.value)}
                      >
                        {activeIdentities.map((id) => (
                          <option key={id.id} value={id.id}>
                            {id.name} ({id.shortFingerprint})
                          </option>
                        ))}
                      </select>
                      {selfIdentity?.hasPassphraseLayer && (
                        <div style={{ marginTop: "10px" }}>
                          <Input
                            label="Secondary SAK ID Passphrase (required if signing)"
                            type="password"
                            value={selfPassphrase}
                            onChange={(e) => setSelfPassphrase(e.target.value)}
                          />
                        </div>
                      )}
                    </>
                  )}
                </div>
              )}

              {mode === "recipient" && (
                <>
                  <div className={styles.between}>
                    <label className={styles.toggleLabel}>
                      <input
                        type="checkbox"
                        checked={includeSelf}
                        onChange={handleToggleIncludeSelf}
                      />
                      <span>
                        <strong>Include myself as a recipient</strong> (recommended so you can re-open your sent copy)
                      </span>
                    </label>
                    <Badge tone="neutral">{String(selectedContactIds.length)} selected</Badge>
                  </div>

                  {contacts.length === 0 ? (
                    <Banner
                      tone="info"
                      title="No recipient contacts imported yet"
                      action={
                        <Button size="sm" variant="secondary" onClick={() => navigate("/recipients")}>
                          Import .sakpub
                        </Button>
                      }
                    >
                      Import at least one contact&apos;s `.sakpub` file or QR sheet to encrypt for others.
                    </Banner>
                  ) : (
                    <>
                      <Input
                        label="Filter Recipients"
                        placeholder="Search by name, tag, or fingerprint…"
                        value={contactSearch}
                        onChange={(e) => setContactSearch(e.target.value)}
                      />
                      <VirtualList
                        items={filteredContacts}
                        rowHeight={56}
                        height={Math.min(280, Math.max(112, filteredContacts.length * 56))}
                        ariaLabel="Recipient contact selector"
                        getKey={(c) => c.id}
                        renderRow={(c) => {
                          const checked = selectedContactIds.includes(c.id);
                          return (
                            <div
                              className={cx(styles.itemRow, checked && styles.itemRowSelected)}
                              style={{ cursor: "pointer" }}
                              onClick={() => handleToggleContact(c.id)}
                            >
                              <div className={styles.row} style={{ minWidth: 0 }}>
                                {checked ? (
                                  <CheckSquare size={16} style={{ color: "var(--accent)" }} />
                                ) : (
                                  <Square size={16} style={{ color: "var(--text-muted)" }} />
                                )}
                                <div style={{ minWidth: 0 }}>
                                  <div style={{ fontWeight: 500 }}>{c.name}</div>
                                  <div className="mono text-caption">{c.shortFingerprint}</div>
                                </div>
                              </div>
                              <Badge tone={c.trustState === "verified" ? "success" : "warning"}>
                                {c.trustState === "verified" ? "Verified" : "Unverified"}
                              </Badge>
                            </div>
                          );
                        }}
                      />
                    </>
                  )}

                  {unverifiedSelected.length > 0 && (
                    <Banner
                      tone="warning"
                      title={`${String(unverifiedSelected.length)} selected recipient identity is Unverified`}
                      action={
                        <Button size="sm" variant="secondary" onClick={() => navigate("/recipients")}>
                          Verify Fingerprints
                        </Button>
                      }
                    >
                      Verify recipient fingerprints out-of-band before sending sensitive files to prevent key substitution.
                    </Banner>
                  )}
                </>
              )}

              {mode === "password" && (
                <div className={styles.stack}>
                  <Input
                    label="Package Passphrase (minimum 12 characters)"
                    type={showPassword ? "text" : "password"}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    onKeyUp={(e) => setCapsLockOn(e.getModifierState("CapsLock"))}
                    rightSlot={
                      <Button
                        size="sm"
                        variant="ghost"
                        icon={showPassword ? <EyeOff size={14} /> : <Eye size={14} />}
                        onClick={() => setShowPassword((v) => !v)}
                        aria-label="Toggle password visibility"
                      >
                        {showPassword ? "Hide" : "Show"}
                      </Button>
                    }
                  />
                  <Input
                    label="Confirm Passphrase"
                    type={showPassword ? "text" : "password"}
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    error={
                      confirmPassword.length > 0 && confirmPassword !== password
                        ? "Passphrases do not match."
                        : undefined
                    }
                  />
                  {capsLockOn && (
                    <Banner tone="warning" title="Caps Lock is ON">
                      Check casing carefully — passphrases are case-sensitive.
                    </Banner>
                  )}
                  <PasswordStrengthMeter password={password} />

                  <div>
                    <label className={styles.fieldLabel}>Argon2id Hardening Preset</label>
                    <SegmentedControl<ArgonPreset>
                      ariaLabel="Argon2id hardening preset"
                      value={argonPreset}
                      onChange={setArgonPreset}
                      options={[
                        { value: "fast", label: "Fast (~70ms)" },
                        { value: "standard", label: "Standard (~640ms)" },
                        { value: "paranoid", label: "Paranoid (~1.2s)" },
                      ]}
                    />
                  </div>
                </div>
              )}

              <div className={styles.between}>
                <Button variant="ghost" onClick={() => setStep(2)}>
                  Back
                </Button>
                <Button variant="primary" disabled={!canProceedKeys} onClick={() => setStep(4)}>
                  Next: Privacy & Signing
                </Button>
              </div>
            </div>
          </Card>
        )}

        {step === 4 && (
          <Card
            title="Step 4 · Signature, Privacy Mode & Chunking"
            subtitle="Optional ML-DSA-87 authorship seal and metadata reduction"
          >
            <div className={styles.stack}>
              {activeIdentities.length > 0 && (
                <div className={styles.stack}>
                  <label className={styles.toggleLabel}>
                    <input
                      type="checkbox"
                      checked={signEnabled}
                      onChange={(e) => setSignEnabled(e.target.checked)}
                    />
                    <span>
                      <strong>Sign package with ML-DSA-87</strong> (embeds non-repudiable signature in Section 07)
                    </span>
                  </label>
                  {signEnabled && (
                    <div className={styles.stack}>
                      <select
                        className={styles.selectInput}
                        value={resolvedSignerId}
                        onChange={(e) => setSignerId(e.target.value)}
                      >
                        {activeIdentities.map((id) => (
                          <option key={id.id} value={id.id}>
                            {id.name} ({id.shortFingerprint})
                          </option>
                        ))}
                      </select>
                      {signerIdentity?.hasPassphraseLayer && mode !== "personal" && (
                        <Input
                          label="Signer SAK ID Passphrase"
                          type="password"
                          value={selfPassphrase}
                          onChange={(e) => setSelfPassphrase(e.target.value)}
                        />
                      )}
                    </div>
                  )}
                </div>
              )}

              <div className={styles.between}>
                <label className={styles.toggleLabel}>
                  <input
                    type="checkbox"
                    checked={privacyMode}
                    onChange={(e) => setPrivacyMode(e.target.checked)}
                  />
                  <span>
                    <strong>Privacy Mode</strong> (opaque recipient identifiers + scrubbed outer history)
                  </span>
                </label>
                <Tooltip
                  text="Hides recipient names/fingerprints and internal filenames inside the encrypted package. Does NOT hide approximate total size, timing, or OS outer filename unless paired with padding and a neutral filename."
                  docTopic="privacy-mode"
                />
              </div>

              {privacyMode && (
                <div>
                  <label className={styles.fieldLabel}>Size Padding Bucket (obscures exact file length)</label>
                  <SegmentedControl<PrivacyPaddingBucket>
                    ariaLabel="Size padding bucket"
                    value={paddingBucket}
                    onChange={setPaddingBucket}
                    options={[
                      { value: "none", label: "None" },
                      { value: "64kb", label: "64 KiB" },
                      { value: "1mb", label: "1 MiB" },
                      { value: "16mb", label: "16 MiB" },
                      { value: "pow2", label: "Pow-2" },
                    ]}
                  />
                </div>
              )}

              <div>
                <label className={styles.fieldLabel}>Streaming Chunk Size (MiB)</label>
                <SegmentedControl<"1" | "2" | "4" | "8" | "16">
                  ariaLabel="Streaming chunk size"
                  value={String(chunkSizeMiB) as "1" | "2" | "4" | "8" | "16"}
                  onChange={(v) => setChunkSizeMiB(Number(v) as ChunkSizeMiB)}
                  options={[
                    { value: "1", label: "1 MiB" },
                    { value: "2", label: "2 MiB" },
                    { value: "4", label: "4 MiB (Default)" },
                    { value: "8", label: "8 MiB" },
                    { value: "16", label: "16 MiB" },
                  ]}
                />
              </div>

              <div className={styles.between}>
                <Button variant="ghost" onClick={() => setStep(3)}>
                  Back
                </Button>
                <Button variant="primary" onClick={() => setStep(5)}>
                  Next: Destination
                </Button>
              </div>
            </div>
          </Card>
        )}

        {step === 5 && (
          <Card title="Step 5 · Choose Output .sak Path" subtitle="Atomic write uses a .sak.tmp staging file">
            <div className={styles.stack}>
              <div className={styles.row}>
                <div style={{ flex: 1, minWidth: "240px" }}>
                  <Input
                    label="Output Package Path"
                    value={outputPath}
                    onChange={(e) => setOutputPath(e.target.value)}
                    placeholder="D:\Archives\bundle.sak"
                  />
                </div>
                <div style={{ marginTop: "22px" }}>
                  <Button variant="secondary" onClick={() => void handleBrowseOutput()}>
                    Browse…
                  </Button>
                </div>
              </div>
              {privacyMode && (
                <Banner tone="info" title="Privacy Mode outer filename tip">
                  Consider saving with a neutral filename like <span className="mono">archive_01.sak</span> instead of revealing project names in NTFS metadata.
                </Banner>
              )}
              <div className={styles.between}>
                <Button variant="ghost" onClick={() => setStep(4)}>
                  Back
                </Button>
                <Button
                  variant="primary"
                  disabled={!outputPath.trim()}
                  onClick={() => setStep(6)}
                >
                  Next: Review
                </Button>
              </div>
            </div>
          </Card>
        )}

        {step === 6 && (
          <Card title="Step 6 · Final Pre-Flight Review" subtitle="Confirm cryptographic settings before streaming">
            <div className={styles.stack}>
              <div className="grid-2">
                <div>
                  <div className="text-caption">Inputs</div>
                  <div style={{ fontWeight: 500 }} className="tnum">
                    {String(totalInputFiles)} file(s) · {formatBytes(totalInputBytes)}
                  </div>
                </div>
                <div>
                  <div className="text-caption">Encryption Mode</div>
                  <div style={{ fontWeight: 500 }}>
                    {mode === "personal"
                      ? `Personal (${selfIdentity?.name ?? "SAK ID"})`
                      : mode === "recipient"
                        ? `${String(selectedContactIds.length)} Recipient(s)${includeSelf ? " + Self" : ""}`
                        : `Password (${argonPreset})`}
                  </div>
                </div>
                <div>
                  <div className="text-caption">Signature & Privacy</div>
                  <div style={{ fontWeight: 500 }}>
                    {signEnabled ? `Signed (${signerIdentity?.shortFingerprint ?? "ML-DSA-87"})` : "Unsigned"}
                    {" · "}
                    {privacyMode ? `Privacy Mode (Pad: ${paddingBucket})` : "Standard Header"}
                  </div>
                </div>
                <div>
                  <div className="text-caption">Destination (.sak)</div>
                  <div className="mono text-caption" style={{ wordBreak: "break-all" }}>
                    {outputPath}
                  </div>
                </div>
              </div>

              <div className={styles.between}>
                <Button variant="ghost" onClick={() => setStep(5)}>
                  Back
                </Button>
                <Button
                  variant="primary"
                  icon={<Lock size={15} />}
                  onClick={() => void handleStartEncrypt()}
                >
                  Encrypt Now
                </Button>
              </div>
            </div>
          </Card>
        )}

        {step === 7 && (
          <Card
            title={
              progress?.phase === "completed"
                ? "Encryption Complete"
                : progress?.phase === "cancelled"
                  ? "Encryption Cancelled"
                  : progress?.phase === "failed"
                    ? "Encryption Failed"
                    : "Encrypting Stream…"
            }
          >
            <div className={styles.stack}>
              {progress?.phase === "completed" ? (
                <>
                  <div className={styles.successCard}>
                    <AnimatedSuccessCheckmark />
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div style={{ fontWeight: 600, fontSize: "1.0625rem" }}>
                        Protected with PQ1 Post-Quantum Container
                      </div>
                      <div className="mono text-caption" style={{ marginTop: "4px", wordBreak: "break-all" }}>
                        {progress.outputPath ?? outputPath}
                      </div>
                      <div className="text-caption tnum" style={{ marginTop: "4px" }}>
                        {String(progress.filesTotal)} file(s) · {formatBytes(progress.bytesTotal)} · Peak avg{" "}
                        {formatSpeedBps(progress.speedBps)}
                      </div>
                    </div>
                  </div>
                  <div className={styles.row}>
                    <CopyButton value={progress.outputPath ?? outputPath} label="Copy .sak Path" />
                    <Button variant="primary" onClick={handleResetWizard}>
                      Encrypt Another
                    </Button>
                  </div>
                </>
              ) : progress?.phase === "failed" || progress?.phase === "cancelled" ? (
                <>
                  <Banner
                    tone={progress.phase === "cancelled" ? "warning" : "danger"}
                    title={progress.phase === "cancelled" ? "Job cancelled safely" : "Encryption error"}
                  >
                    {progress.errorMessage ?? "Partial temporary staging files have been removed."}
                  </Banner>
                  <div className={styles.row}>
                    <Button variant="secondary" onClick={() => setStep(6)}>
                      Return to Review
                    </Button>
                    <Button variant="ghost" onClick={handleResetWizard}>
                      Start Over
                    </Button>
                  </div>
                </>
              ) : (
                <>
                  <ProgressMeter
                    fraction={
                      progress && progress.bytesTotal > 0
                        ? progress.bytesDone / progress.bytesTotal
                        : 0
                    }
                    label={`Phase: ${progress?.phase ?? "preparing"}`}
                    speedLabel={progress ? formatSpeedBps(progress.speedBps) : undefined}
                    etaLabel={progress ? formatEtaMs(progress.etaMs) : undefined}
                    detail={progress?.currentFile ?? "Deriving session keys…"}
                  />
                  <div className={styles.row}>
                    <Button
                      variant="danger"
                      size="sm"
                      icon={<XCircle size={14} />}
                      onClick={() => void handleCancel()}
                    >
                      Cancel & Wipe Staging
                    </Button>
                  </div>
                </>
              )}
            </div>
          </Card>
        )}
      </div>

      <Modal
        open={excludeSelfConfirmOpen}
        onClose={() => setExcludeSelfConfirmOpen(false)}
        title="Exclude Yourself From Decryption?"
        description="Only selected recipients will hold KEM key slots"
      >
        <div className={styles.stack}>
          <Banner tone="warning" title="One-way sharing warning">
            <div className={styles.row}>
              <ShieldAlert size={16} />
              <span>
                You will NOT be able to decrypt this `.sak` container yourself unless a recipient re-shares or decrypts it for you.
              </span>
            </div>
          </Banner>
          <div className={styles.between}>
            <Button variant="secondary" onClick={() => setExcludeSelfConfirmOpen(false)}>
              Keep Myself Included
            </Button>
            <Button
              variant="danger"
              onClick={() => {
                setIncludeSelf(false);
                setExcludeSelfConfirmOpen(false);
              }}
            >
              Exclude Myself Anyway
            </Button>
          </div>
        </div>
      </Modal>
    </div>
  );
}
