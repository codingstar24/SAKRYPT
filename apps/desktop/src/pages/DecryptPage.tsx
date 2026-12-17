import { useEffect, useState } from "react";
import { Eye, EyeOff, FolderOpen, KeyRound, ShieldAlert, ShieldCheck, Unlock, XCircle } from "lucide-react";
import {
  parseSakError,
  type JobProgressEvent,
  type PackageInspection,
  type SignatureOutcome,
} from "@sakrypt/shared";
import {
  AnimatedSuccessCheckmark,
  Badge,
  Banner,
  Button,
  Card,
  CopyButton,
  Input,
  ProgressMeter,
  SegmentedControl,
} from "@/components";
import { PageHeader } from "@/components/PageHeader";
import {
  cancelJob,
  inspectPackage,
  listOperations,
  pickDirectory,
  pickOpenFilePath,
  startDecryptJob,
  subscribeJobProgress,
} from "@/services/tauri";
import { useAppStore } from "@/stores/appStore";
import { useIdentityStore } from "@/stores/identityStore";
import { useToastStore } from "@/stores/toastStore";
import { formatBytes, formatEtaMs, formatSpeedBps } from "@/utils/format";
import styles from "./WorkflowPage.module.css";

function signatureBannerProps(outcome: SignatureOutcome): {
  tone: "success" | "warning" | "danger" | "info";
  title: string;
  body: string;
} {
  switch (outcome) {
    case "valid_verified":
      return {
        tone: "success",
        title: "Valid — Signer Identity Locally Verified",
        body: "ML-DSA-87 signature verified mathematically and matched to a verified contact or local SAK ID.",
      };
    case "valid_unverified":
      return {
        tone: "warning",
        title: "Valid Signature Math — Signer Identity Unverified",
        body: "This package is validly signed, but you have not verified this sender's fingerprint out-of-band yet.",
      };
    case "invalid":
      return {
        tone: "danger",
        title: "INVALID SIGNATURE",
        body: "Embedded ML-DSA-87 signature check failed.",
      };
    case "unsigned":
      return {
        tone: "info",
        title: "Unsigned Package",
        body: "This .sak package did not include an embedded sender signature (AEAD container integrity still verified).",
      };
  }
}

export function DecryptPage() {
  const identities = useIdentityStore((s) => s.identities);
  const settings = useAppStore((s) => s.settings);
  const pendingDecryptPath = useAppStore((s) => s.pendingDecryptPath);
  const setPendingDecryptPath = useAppStore((s) => s.setPendingDecryptPath);
  const setRecentOperations = useAppStore((s) => s.setRecentOperations);
  const pushToast = useToastStore((s) => s.push);

  const [initialDropped] = useState(() => pendingDecryptPath ?? "");
  const [packagePath, setPackagePath] = useState(initialDropped);
  const [inspection, setInspection] = useState<PackageInspection | null>(null);
  const [inspectError, setInspectError] = useState<string | null>(null);

  const [selectedIdentityId, setSelectedIdentityId] = useState("");
  const [identityPassphrase, setIdentityPassphrase] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [capsLockOn, setCapsLockOn] = useState(false);

  const [outputDir, setOutputDir] = useState(settings?.defaultOutputDir ?? "");
  const [overwritePolicy, setOverwritePolicy] = useState<"rename" | "skip">("rename");

  const [activeJobId, setActiveJobId] = useState<string | null>(null);
  const [progress, setProgress] = useState<JobProgressEvent | null>(null);

  const loadInspection = async (path: string) => {
    setPackagePath(path);
    setInspectError(null);
    setProgress(null);
    setActiveJobId(null);
    try {
      const info = await inspectPackage(path);
      setInspection(info);
      const firstMatch = info.recipientHints.find((h) => h.eligibleLocalIdentityId)?.eligibleLocalIdentityId;
      if (firstMatch) {
        setSelectedIdentityId(firstMatch);
      }
      if (!outputDir) {
        const lastSep = Math.max(path.lastIndexOf("\\"), path.lastIndexOf("/"));
        const parent = lastSep > 0 ? path.slice(0, lastSep) : "";
        setOutputDir(settings?.defaultOutputDir ?? (parent ? `${parent}\\extracted` : ""));
      }
    } catch (err) {
      const sakErr = parseSakError(err);
      setInspection(null);
      setInspectError(`${sakErr.code}: ${sakErr.message}`);
    }
  };

  useEffect(() => {
    if (!pendingDecryptPath) return;
    const dropped = pendingDecryptPath;
    setPendingDecryptPath(null);
    void inspectPackage(dropped).then(
      (info) => {
        setPackagePath(dropped);
        setInspection(info);
        const firstMatch = info.recipientHints.find((h) => h.eligibleLocalIdentityId)?.eligibleLocalIdentityId;
        if (firstMatch) setSelectedIdentityId(firstMatch);
      },
      (err: unknown) => {
        const sakErr = parseSakError(err);
        setInspectError(`${sakErr.code}: ${sakErr.message}`);
      },
    );
  }, [pendingDecryptPath, setPendingDecryptPath]);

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

  const handleBrowsePackage = async () => {
    const chosen = await pickOpenFilePath("Open Encrypted .sak Package", [
      { name: "SAKRYPT Container (.sak)", extensions: ["sak"] },
    ]);
    if (chosen) {
      await loadInspection(chosen);
    }
  };

  const handleBrowseOutputDir = async () => {
    const dir = await pickDirectory("Select Destination Folder for Decrypted Files");
    if (dir) setOutputDir(dir);
  };

  const matchedHints = inspection?.recipientHints.filter((h) => h.eligibleLocalIdentityId) ?? [];
  const selectedIdentity = identities.find((i) => i.id === selectedIdentityId) ?? null;

  const handleDecryptNow = async () => {
    if (!inspection || !outputDir.trim()) {
      pushToast({ tone: "warning", title: "Pick a valid .sak package and output folder" });
      return;
    }
    setProgress(null);
    try {
      const jobId = await startDecryptJob({
        packagePath,
        outputDir: outputDir.trim(),
        identityId: inspection.mode === "password" ? null : selectedIdentityId || null,
        identityPassphrase: identityPassphrase.trim() || null,
        password: inspection.mode === "password" ? password : null,
        overwritePolicy,
      });
      setActiveJobId(jobId);
    } catch (err) {
      const sakErr = parseSakError(err);
      pushToast({
        tone: "error",
        title: `Cannot start decrypt (${sakErr.code})`,
        description: sakErr.message,
      });
    }
  };

  return (
    <div>
      <PageHeader
        title="Decrypt"
        description="Inspect .sak headers safely, authenticate every stream chunk before restoring files, and verify signatures."
        badge={<Badge tone="accent">Authenticate Before Expose</Badge>}
      />

      <div className={styles.stack}>
        <Card title="1. Open .sak Package" subtitle="Drop a .sak file anywhere in SAKRYPT or browse from disk">
          <div className={styles.row}>
            <div style={{ flex: 1, minWidth: "240px" }}>
              <Input
                label="Package Path (.sak)"
                value={packagePath}
                onChange={(e) => setPackagePath(e.target.value)}
                placeholder="D:\Archives\bundle.sak"
              />
            </div>
            <div style={{ marginTop: "22px" }} className={styles.row}>
              <Button variant="secondary" icon={<FolderOpen size={15} />} onClick={() => void handleBrowsePackage()}>
                Browse .sak…
              </Button>
              <Button
                variant="ghost"
                disabled={!packagePath.trim()}
                onClick={() => void loadInspection(packagePath.trim())}
              >
                Inspect
              </Button>
            </div>
          </div>

          {inspectError && (
            <div style={{ marginTop: "12px" }}>
              <Banner tone="danger" title="Invalid or unreadable container">
                {inspectError}
              </Banner>
            </div>
          )}
        </Card>

        {inspection && (
          <Card
            title="2. Package Inspection & Credentials"
            subtitle={`Profile ${inspection.profile} · Format v${String(inspection.formatVersion)} · ${formatBytes(inspection.fileSizeBytes)}`}
            action={
              <div className={styles.row}>
                {inspection.privacyMode && <Badge tone="neutral">Privacy Mode</Badge>}
                <Badge tone={inspection.signed ? "accent" : "neutral"}>
                  {inspection.signed ? "Signed (ML-DSA-87)" : "Unsigned"}
                </Badge>
              </div>
            }
          >
            <div className={styles.stack}>
              {inspection.mode === "password" ? (
                <div className={styles.stack}>
                  <Banner tone="info" title="Password-encrypted container">
                    <div className={styles.row}>
                      <KeyRound size={15} />
                      <span>Enter the Argon2id passphrase chosen when this `.sak` file was created.</span>
                    </div>
                  </Banner>
                  <Input
                    label="Decryption Passphrase"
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
                        aria-label="Toggle passphrase visibility"
                      >
                        {showPassword ? "Hide" : "Show"}
                      </Button>
                    }
                  />
                  {capsLockOn && <Banner tone="warning" title="Caps Lock is ON">Check letter casing carefully.</Banner>}
                </div>
              ) : matchedHints.length === 0 ? (
                <Banner tone="danger" title="None of your local SAK IDs are eligible recipients">
                  <div className={styles.stack}>
                    <div className={styles.row}>
                      <ShieldAlert size={16} />
                      <span>
                        Found {String(inspection.recipientCount)} recipient slot(s) (
                        {inspection.recipientHints.map((h) => h.label).join(", ")}), none matching your local SAK IDs. Ask the sender to re-encrypt for your current `.sakpub`.
                      </span>
                    </div>
                  </div>
                </Banner>
              ) : (
                <div className={styles.stack}>
                  <Banner tone="success" title="Eligible Local SAK ID Detected">
                    <div className={styles.row}>
                      <ShieldCheck size={16} />
                      <span>
                        Matched {String(matchedHints.length)} local identity key slot(s) automatically.
                      </span>
                    </div>
                  </Banner>
                  <div>
                    <label className={styles.fieldLabel} htmlFor="decrypt-local-id">
                      Decrypt With Local SAK ID
                    </label>
                    <select
                      id="decrypt-local-id"
                      className={styles.selectInput}
                      value={selectedIdentityId}
                      onChange={(e) => setSelectedIdentityId(e.target.value)}
                    >
                      {matchedHints.map((h) => (
                        <option
                          key={h.eligibleLocalIdentityId ?? h.label}
                          value={h.eligibleLocalIdentityId ?? ""}
                        >
                          {h.eligibleLocalIdentityName ?? h.label}
                        </option>
                      ))}
                    </select>
                  </div>
                  {selectedIdentity?.hasPassphraseLayer && (
                    <Input
                      label="Secondary SAK ID Passphrase"
                      type="password"
                      value={identityPassphrase}
                      onChange={(e) => setIdentityPassphrase(e.target.value)}
                    />
                  )}
                </div>
              )}

              <div className={styles.row}>
                <div style={{ flex: 1, minWidth: "240px" }}>
                  <Input
                    label="Destination Folder"
                    value={outputDir}
                    onChange={(e) => setOutputDir(e.target.value)}
                    placeholder="D:\Restored"
                  />
                </div>
                <div style={{ marginTop: "22px" }}>
                  <Button variant="secondary" onClick={() => void handleBrowseOutputDir()}>
                    Choose Folder…
                  </Button>
                </div>
              </div>

              <div>
                <label className={styles.fieldLabel}>Existing File Collision Policy</label>
                <SegmentedControl<"rename" | "skip">
                  ariaLabel="Existing file collision policy"
                  value={overwritePolicy}
                  onChange={setOverwritePolicy}
                  options={[
                    { value: "rename", label: "Auto-Rename (Recommended)" },
                    { value: "skip", label: "Skip Existing Files" },
                  ]}
                />
              </div>

              <div className={styles.between}>
                <span className="text-caption">
                  Corrupted or unauthenticated packages never expose partial files outside staging.
                </span>
                <Button
                  variant="primary"
                  icon={<Unlock size={15} />}
                  disabled={
                    !outputDir.trim() ||
                    (inspection.mode === "password" ? password.length === 0 : matchedHints.length === 0)
                  }
                  onClick={() => void handleDecryptNow()}
                >
                  Decrypt & Verify
                </Button>
              </div>
            </div>
          </Card>
        )}

        {activeJobId && (
          <Card title="3. Decryption Progress & Authentication">
            <div className={styles.stack}>
              {progress?.phase === "completed" ? (
                <>
                  <div className={styles.successCard}>
                    <AnimatedSuccessCheckmark />
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div style={{ fontWeight: 600, fontSize: "1.0625rem" }}>
                        Authenticated & Restored {String(progress.filesTotal)} File(s)
                      </div>
                      <div className="mono text-caption" style={{ marginTop: "4px" }}>
                        {progress.outputPath ?? outputDir}
                      </div>
                      <div className="text-caption tnum" style={{ marginTop: "4px" }}>
                        {formatBytes(progress.bytesTotal)} restored · {formatSpeedBps(progress.speedBps)}
                      </div>
                    </div>
                  </div>
                  {progress.signatureOutcome && (
                    <Banner
                      tone={signatureBannerProps(progress.signatureOutcome).tone}
                      title={signatureBannerProps(progress.signatureOutcome).title}
                    >
                      {signatureBannerProps(progress.signatureOutcome).body}
                      {progress.signerFingerprint && (
                        <div className="mono text-caption" style={{ marginTop: "6px" }}>
                          Signer Fingerprint: {progress.signerFingerprint}
                        </div>
                      )}
                    </Banner>
                  )}
                  <div className={styles.row}>
                    <CopyButton value={progress.outputPath ?? outputDir} label="Copy Output Folder" />
                  </div>
                </>
              ) : progress?.phase === "failed" || progress?.phase === "cancelled" ? (
                <Banner
                  tone={progress.phase === "cancelled" ? "warning" : "danger"}
                  title={progress.phase === "cancelled" ? "Decryption cancelled" : "Decryption failed"}
                >
                  {progress.errorMessage ?? "Staging directory cleaned — zero unauthenticated bytes restored."}
                </Banner>
              ) : (
                <>
                  <ProgressMeter
                    fraction={
                      progress && progress.bytesTotal > 0
                        ? progress.bytesDone / progress.bytesTotal
                        : 0
                    }
                    label={`Phase: ${progress?.phase ?? "inspecting"}`}
                    speedLabel={progress ? formatSpeedBps(progress.speedBps) : undefined}
                    etaLabel={progress ? formatEtaMs(progress.etaMs) : undefined}
                    detail={progress?.currentFile ?? "Authenticating stream…"}
                  />
                  <div>
                    <Button
                      variant="danger"
                      size="sm"
                      icon={<XCircle size={14} />}
                      onClick={() => void cancelJob(activeJobId)}
                    >
                      Cancel
                    </Button>
                  </div>
                </>
              )}
            </div>
          </Card>
        )}
      </div>
    </div>
  );
}
