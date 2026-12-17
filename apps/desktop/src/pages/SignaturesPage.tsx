import { useEffect, useMemo, useState } from "react";
import { FileCheck2, FileSignature, FolderOpen, Save, ShieldAlert, ShieldCheck } from "lucide-react";
import {
  parseSakError,
  type SakSigFile,
  type SignatureVerificationResult,
} from "@sakrypt/shared";
import { Badge, Banner, Button, Card, Input, SegmentedControl } from "@/components";
import { PageHeader } from "@/components/PageHeader";
import {
  exportVerificationReport,
  pickOpenFilePath,
  pickSaveFilePath,
  signFileDetached,
  verifyEmbeddedSak,
  verifyFileDetached,
} from "@/services/tauri";
import { useAppStore } from "@/stores/appStore";
import { useIdentityStore } from "@/stores/identityStore";
import { useToastStore } from "@/stores/toastStore";
import { formatBytes, formatUtcShort } from "@/utils/format";
import styles from "./WorkflowPage.module.css";

type SigMode = "verify" | "sign";
type VerifyKind = "detached" | "embedded";

export function SignaturesPage() {
  const identities = useIdentityStore((s) => s.identities);
  const activeIdentityId = useIdentityStore((s) => s.activeIdentityId);
  const pendingSigPath = useAppStore((s) => s.pendingSigPath);
  const setPendingSigPath = useAppStore((s) => s.setPendingSigPath);
  const pushToast = useToastStore((s) => s.push);

  const activeIdentities = useMemo(
    () => identities.filter((i) => !i.archived),
    [identities],
  );
  const defaultSignerId =
    activeIdentities.find((i) => i.id === activeIdentityId)?.id ??
    activeIdentities[0]?.id ??
    "";

  const [initialSigDrop] = useState(() => pendingSigPath);
  const [tab, setTab] = useState<SigMode>("verify");

  // Sign tab state
  const [signTargetPath, setSignTargetPath] = useState("");
  const [signOutputPath, setSignOutputPath] = useState("");
  const [signerId, setSignerId] = useState(defaultSignerId);
  const [signerPassphrase, setSignerPassphrase] = useState("");
  const [signing, setSigning] = useState(false);
  const [signedArtifact, setSignedArtifact] = useState<SakSigFile | null>(null);

  // Verify tab state
  const [verifyKind, setVerifyKind] = useState<VerifyKind>(() =>
    initialSigDrop && initialSigDrop.toLowerCase().endsWith(".sak") ? "embedded" : "detached",
  );
  const [verifyTargetPath, setVerifyTargetPath] = useState(() => {
    if (!initialSigDrop) return "";
    if (initialSigDrop.toLowerCase().endsWith(".saksig")) {
      return initialSigDrop.slice(0, -".saksig".length);
    }
    return initialSigDrop.toLowerCase().endsWith(".sak") ? initialSigDrop : "";
  });
  const [verifySigPath, setVerifySigPath] = useState(() =>
    initialSigDrop && initialSigDrop.toLowerCase().endsWith(".saksig") ? initialSigDrop : "",
  );
  const [expectedFp, setExpectedFp] = useState("");
  const [verifying, setVerifying] = useState(false);
  const [verifyResult, setVerifyResult] = useState<SignatureVerificationResult | null>(null);

  useEffect(() => {
    if (pendingSigPath) {
      setPendingSigPath(null);
    }
  }, [pendingSigPath, setPendingSigPath]);

  const resolvedSignerId = signerId || defaultSignerId;
  const selectedSigner = activeIdentities.find((i) => i.id === resolvedSignerId) ?? null;

  const handleBrowseSignTarget = async () => {
    const file = await pickOpenFilePath("Select File to Sign", []);
    if (file) {
      setSignTargetPath(file);
      if (!signOutputPath) {
        setSignOutputPath(`${file}.saksig`);
      }
    }
  };

  const handleSignFile = async () => {
    if (!signTargetPath.trim() || !resolvedSignerId) {
      pushToast({ tone: "warning", title: "Pick a target file and signing SAK ID" });
      return;
    }
    const out = signOutputPath.trim() || `${signTargetPath.trim()}.saksig`;
    setSigning(true);
    try {
      const sig = await signFileDetached(
        signTargetPath.trim(),
        out,
        resolvedSignerId,
        signerPassphrase.trim() || null,
      );
      setSignedArtifact(sig);
      pushToast({ tone: "success", title: "Detached .saksig written", description: out });
    } catch (err) {
      const sakErr = parseSakError(err);
      pushToast({ tone: "error", title: `Sign failed (${sakErr.code})`, description: sakErr.message });
    } finally {
      setSigning(false);
    }
  };

  const handleVerify = async () => {
    if (!verifyTargetPath.trim()) {
      pushToast({ tone: "warning", title: "Select target file or .sak container" });
      return;
    }
    setVerifying(true);
    try {
      const res =
        verifyKind === "detached"
          ? await verifyFileDetached(
              verifyTargetPath.trim(),
              verifySigPath.trim(),
              expectedFp.trim() || null,
            )
          : await verifyEmbeddedSak(verifyTargetPath.trim(), expectedFp.trim() || null);
      setVerifyResult(res);
    } catch (err) {
      const sakErr = parseSakError(err);
      pushToast({
        tone: "error",
        title: `Verification error (${sakErr.code})`,
        description: sakErr.message,
      });
    } finally {
      setVerifying(false);
    }
  };

  const handleExportReport = async () => {
    if (!verifyResult) return;
    const targetName = verifyTargetPath.trim() || "artifact";
    const dest = await pickSaveFilePath("Export Signature Verification Report", `${targetName}.saksig.report`, [
      { name: "Verification Report (.report)", extensions: ["report", "txt"] },
    ]);
    if (!dest) return;
    await exportVerificationReport(targetName, verifyResult, dest);
    pushToast({ tone: "success", title: "Report saved", description: dest });
  };

  return (
    <div>
      <PageHeader
        title="Signatures"
        description="Sign any file with ML-DSA-87 (.saksig) and verify detached or embedded container authorship."
        badge={<Badge tone="accent">FIPS 204 ML-DSA-87</Badge>}
      />

      <div className={styles.stack}>
        <SegmentedControl<SigMode>
          ariaLabel="Signature workspace mode"
          value={tab}
          onChange={setTab}
          options={[
            { value: "verify", label: "Verify Signature", icon: <FileCheck2 size={14} /> },
            { value: "sign", label: "Sign File (.saksig)", icon: <FileSignature size={14} /> },
          ]}
        />

        {tab === "sign" && (
          <Card title="Sign File With Local SAK ID" subtitle="Creates a verifiable JSON + Base64 ML-DSA-87 detached signature">
            <div className={styles.stack}>
              <div className={styles.row}>
                <div style={{ flex: 1, minWidth: "240px" }}>
                  <Input
                    label="Target File"
                    value={signTargetPath}
                    onChange={(e) => setSignTargetPath(e.target.value)}
                    placeholder="Select any file on disk…"
                  />
                </div>
                <div style={{ marginTop: "22px" }}>
                  <Button variant="secondary" icon={<FolderOpen size={15} />} onClick={() => void handleBrowseSignTarget()}>
                    Browse…
                  </Button>
                </div>
              </div>

              <Input
                label="Output .saksig Path"
                value={signOutputPath}
                onChange={(e) => setSignOutputPath(e.target.value)}
                placeholder="Defaults to <target>.saksig"
              />

              <div>
                <label className={styles.fieldLabel} htmlFor="sig-signer-id">
                  Signing SAK ID
                </label>
                <select
                  id="sig-signer-id"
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
              </div>

              {selectedSigner?.hasPassphraseLayer && (
                <Input
                  label="Secondary SAK ID Passphrase"
                  type="password"
                  value={signerPassphrase}
                  onChange={(e) => setSignerPassphrase(e.target.value)}
                />
              )}

              <div>
                <Button
                  variant="primary"
                  loading={signing}
                  icon={<FileSignature size={15} />}
                  disabled={!signTargetPath.trim() || !resolvedSignerId}
                  onClick={() => void handleSignFile()}
                >
                  Sign With ML-DSA-87
                </Button>
              </div>

              {signedArtifact && (
                <Banner tone="success" title="Detached Signature Created">
                  <div className="mono text-caption" style={{ wordBreak: "break-all" }}>
                    Target: {signedArtifact.targetFileName} ({formatBytes(signedArtifact.targetSizeBytes)}) · Signed{" "}
                    {formatUtcShort(signedArtifact.signedAt)}
                    <br />
                    SHA-256: {signedArtifact.targetSha256Hex}
                  </div>
                </Banner>
              )}
            </div>
          </Card>
        )}

        {tab === "verify" && (
          <Card title="Verify Authenticity & Integrity" subtitle="Validates both cryptographic math and local contact trust">
            <div className={styles.stack}>
              <SegmentedControl<VerifyKind>
                ariaLabel="Verification source type"
                value={verifyKind}
                onChange={setVerifyKind}
                options={[
                  { value: "detached", label: "File + Detached .saksig" },
                  { value: "embedded", label: "Embedded .sak Container Signature" },
                ]}
              />

              <div className={styles.row}>
                <div style={{ flex: 1, minWidth: "240px" }}>
                  <Input
                    label={verifyKind === "detached" ? "Original Signed File" : "Encrypted .sak Container"}
                    value={verifyTargetPath}
                    onChange={(e) => setVerifyTargetPath(e.target.value)}
                  />
                </div>
                <div style={{ marginTop: "22px" }}>
                  <Button
                    variant="secondary"
                    icon={<FolderOpen size={15} />}
                    onClick={() =>
                      void pickOpenFilePath(
                        verifyKind === "detached" ? "Select Target File" : "Select .sak Package",
                        verifyKind === "embedded"
                          ? [{ name: "SAKRYPT Container (.sak)", extensions: ["sak"] }]
                          : [],
                      ).then((f) => {
                        if (f) setVerifyTargetPath(f);
                      })
                    }
                  >
                    Browse…
                  </Button>
                </div>
              </div>

              {verifyKind === "detached" && (
                <div className={styles.row}>
                  <div style={{ flex: 1, minWidth: "240px" }}>
                    <Input
                      label="Detached .saksig File"
                      value={verifySigPath}
                      onChange={(e) => setVerifySigPath(e.target.value)}
                    />
                  </div>
                  <div style={{ marginTop: "22px" }}>
                    <Button
                      variant="secondary"
                      icon={<FolderOpen size={15} />}
                      onClick={() =>
                        void pickOpenFilePath("Select .saksig Signature", [
                          { name: "SAKRYPT Signature (.saksig)", extensions: ["saksig"] },
                        ]).then((f) => {
                          if (f) setVerifySigPath(f);
                        })
                      }
                    >
                      Browse…
                    </Button>
                  </div>
                </div>
              )}

              <Input
                label="Optional Expected Signer Fingerprint (64 hex chars)"
                placeholder="Leave blank to accept any valid signer and check against local contacts"
                value={expectedFp}
                onChange={(e) => setExpectedFp(e.target.value)}
              />

              <div>
                <Button
                  variant="primary"
                  loading={verifying}
                  icon={<FileCheck2 size={15} />}
                  disabled={
                    !verifyTargetPath.trim() ||
                    (verifyKind === "detached" && !verifySigPath.trim())
                  }
                  onClick={() => void handleVerify()}
                >
                  Verify Signature
                </Button>
              </div>

              {verifyResult && (
                <div className={styles.stack}>
                  <Banner
                    tone={
                      verifyResult.outcome === "valid_verified"
                        ? "success"
                        : verifyResult.outcome === "valid_unverified"
                          ? "warning"
                          : verifyResult.outcome === "invalid"
                            ? "danger"
                            : "info"
                    }
                    title={
                      verifyResult.outcome === "valid_verified"
                        ? "VALID — SIGNER VERIFIED"
                        : verifyResult.outcome === "valid_unverified"
                          ? "VALID MATH — IDENTITY UNVERIFIED"
                          : verifyResult.outcome === "invalid"
                            ? "INVALID / TAMPERED"
                            : "UNSIGNED"
                    }
                    action={
                      <Button size="sm" variant="secondary" icon={<Save size={14} />} onClick={() => void handleExportReport()}>
                        Export .saksig.report
                      </Button>
                    }
                  >
                    <div className={styles.stack}>
                      <div className={styles.row}>
                        {verifyResult.outcome === "valid_verified" ? (
                          <ShieldCheck size={16} />
                        ) : (
                          <ShieldAlert size={16} />
                        )}
                        <span>{verifyResult.details}</span>
                      </div>
                      <div className="mono text-caption" style={{ wordBreak: "break-all" }}>
                        Signer: {verifyResult.signerName ?? "(Unknown)"} · Fingerprint:{" "}
                        {verifyResult.signerFingerprint ?? "(None)"}
                        <br />
                        Target Digest (SHA-256): {verifyResult.targetDigestHex}
                      </div>
                    </div>
                  </Banner>
                </div>
              )}
            </div>
          </Card>
        )}
      </div>
    </div>
  );
}
