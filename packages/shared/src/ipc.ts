import { z } from "zod";

export const CRYPTO_PROFILE_ID = "PQ1" as const;

export const NavSectionIdSchema = z.enum([
  "overview",
  "sak-id",
  "encrypt",
  "decrypt",
  "vaults",
  "recipients",
  "key-guardian",
  "signatures",
  "security-audit",
  "lattice-lab",
  "settings",
]);
export type NavSectionId = z.infer<typeof NavSectionIdSchema>;

export const ThemeModeSchema = z.enum(["dark", "light", "auto"]);
export type ThemeMode = z.infer<typeof ThemeModeSchema>;

export const ArgonPresetSchema = z.enum(["fast", "standard", "paranoid"]);
export type ArgonPreset = z.infer<typeof ArgonPresetSchema>;

export const ChunkSizeMiBSchema = z.union([
  z.literal(1),
  z.literal(2),
  z.literal(4),
  z.literal(8),
  z.literal(16),
]);
export type ChunkSizeMiB = z.infer<typeof ChunkSizeMiBSchema>;

export const TrustStateSchema = z.enum(["unverified", "verified"]);
export type TrustState = z.infer<typeof TrustStateSchema>;

export const SakIdentitySummarySchema = z.object({
  id: z.string(),
  name: z.string(),
  fingerprint: z.string(),
  shortFingerprint: z.string(),
  createdAt: z.string(),
  updatedAt: z.string(),
  note: z.string().nullable(),
  hasPassphraseLayer: z.boolean(),
  archived: z.boolean(),
  lastBackupAt: z.string().nullable(),
  backupStale: z.boolean(),
  kemAlgorithm: z.literal("ML-KEM-1024"),
  sigAlgorithm: z.literal("ML-DSA-87"),
});
export type SakIdentitySummary = z.infer<typeof SakIdentitySummarySchema>;

export const ContactRecordSchema = z.object({
  id: z.string(),
  name: z.string(),
  fingerprint: z.string(),
  shortFingerprint: z.string(),
  trustState: TrustStateSchema,
  verifiedAt: z.string().nullable(),
  importedAt: z.string(),
  tags: z.array(z.string()),
  note: z.string().nullable(),
  publicBundleJson: z.string(),
});
export type ContactRecord = z.infer<typeof ContactRecordSchema>;

export const ImportContactOutcomeSchema = z.object({
  contact: ContactRecordSchema,
  duplicateMatched: z.boolean(),
  nameSuffixed: z.boolean(),
});
export type ImportContactOutcome = z.infer<typeof ImportContactOutcomeSchema>;

export const ExportIdentityBundlesSchema = z.object({
  sakpubJson: z.string(),
  qrPayload: z.string(),
  fingerprint: z.string(),
  name: z.string(),
});
export type ExportIdentityBundles = z.infer<typeof ExportIdentityBundlesSchema>;

export const EncryptionModeSchema = z.enum(["personal", "recipient", "password"]);
export type EncryptionMode = z.infer<typeof EncryptionModeSchema>;

export const PrivacyPaddingBucketSchema = z.enum([
  "none",
  "64kb",
  "1mb",
  "16mb",
  "pow2",
]);
export type PrivacyPaddingBucket = z.infer<typeof PrivacyPaddingBucketSchema>;

export const EncryptRequestSchema = z.object({
  inputPaths: z.array(z.string()).min(1),
  outputPath: z.string().min(1),
  mode: EncryptionModeSchema,
  identityId: z.string().nullable(),
  identityPassphrase: z.string().nullable(),
  recipientContactIds: z.array(z.string()),
  includeSelf: z.boolean(),
  password: z.string().nullable(),
  argonPreset: ArgonPresetSchema,
  signerIdentityId: z.string().nullable(),
  signerPassphrase: z.string().nullable(),
  privacyMode: z.boolean(),
  paddingBucket: PrivacyPaddingBucketSchema,
  chunkSizeMiB: ChunkSizeMiBSchema,
});
export type EncryptRequest = z.infer<typeof EncryptRequestSchema>;

export const SignatureOutcomeSchema = z.enum([
  "valid_verified",
  "valid_unverified",
  "invalid",
  "unsigned",
]);
export type SignatureOutcome = z.infer<typeof SignatureOutcomeSchema>;

export const PackageInspectionSchema = z.object({
  path: z.string(),
  formatVersion: z.number().int(),
  profile: z.string(),
  mode: EncryptionModeSchema,
  privacyMode: z.boolean(),
  signed: z.boolean(),
  recipientCount: z.number().int().nonnegative(),
  recipientHints: z.array(
    z.object({
      label: z.string(),
      opaque: z.boolean(),
      eligibleLocalIdentityId: z.string().nullable(),
      eligibleLocalIdentityName: z.string().nullable(),
    }),
  ),
  fileSizeBytes: z.number().nonnegative(),
  signerFingerprint: z.string().nullable(),
});
export type PackageInspection = z.infer<typeof PackageInspectionSchema>;

export const DecryptRequestSchema = z.object({
  packagePath: z.string().min(1),
  outputDir: z.string().min(1),
  identityId: z.string().nullable(),
  identityPassphrase: z.string().nullable(),
  password: z.string().nullable(),
  overwritePolicy: z.enum(["rename", "prompt", "skip"]),
});
export type DecryptRequest = z.infer<typeof DecryptRequestSchema>;

export const JobPhaseSchema = z.enum([
  "preparing",
  "deriving_keys",
  "encrypting",
  "finalizing",
  "inspecting",
  "decrypting",
  "verifying",
  "vault_sync",
  "completed",
  "cancelled",
  "failed",
]);
export type JobPhase = z.infer<typeof JobPhaseSchema>;

export const JobProgressEventSchema = z.object({
  jobId: z.string(),
  kind: z.enum(["encrypt", "decrypt", "vault", "verify"]),
  phase: JobPhaseSchema,
  bytesDone: z.number().nonnegative(),
  bytesTotal: z.number().nonnegative(),
  filesDone: z.number().int().nonnegative(),
  filesTotal: z.number().int().nonnegative(),
  currentFile: z.string().nullable(),
  speedBps: z.number().nonnegative(),
  etaMs: z.number().nonnegative(),
  errorMessage: z.string().nullable(),
  warnings: z.array(z.string()),
  signatureOutcome: SignatureOutcomeSchema.nullable().optional(),
  signerDisplayName: z.string().nullable().optional(),
  signerFingerprint: z.string().nullable().optional(),
  outputPath: z.string().nullable().optional(),
});
export type JobProgressEvent = z.infer<typeof JobProgressEventSchema>;

export const VaultSummarySchema = z.object({
  id: z.string(),
  name: z.string(),
  filePath: z.string(),
  locked: z.boolean(),
  itemCount: z.number().int().nonnegative(),
  totalPlaintextBytes: z.number().nonnegative(),
  containerSizeBytes: z.number().nonnegative(),
  createdAt: z.string(),
  lastUnlockedAt: z.string().nullable(),
  lastVerifiedAt: z.string().nullable(),
});
export type VaultSummary = z.infer<typeof VaultSummarySchema>;

export const VaultItemEntrySchema = z.object({
  id: z.string(),
  relativePath: z.string(),
  sizeBytes: z.number().nonnegative(),
  addedAt: z.string(),
  sha256Hex: z.string(),
});
export type VaultItemEntry = z.infer<typeof VaultItemEntrySchema>;

export const SignatureVerificationResultSchema = z.object({
  outcome: SignatureOutcomeSchema,
  signerName: z.string().nullable(),
  signerFingerprint: z.string().nullable(),
  signedAt: z.string().nullable(),
  targetDigestHex: z.string(),
  algorithm: z.literal("ML-DSA-87"),
  details: z.string(),
});
export type SignatureVerificationResult = z.infer<
  typeof SignatureVerificationResultSchema
>;

export const OperationHistoryItemSchema = z.object({
  id: z.string(),
  opType: z.enum(["encrypt", "decrypt", "sign", "verify", "vault", "backup"]),
  timestamp: z.string(),
  sizeBytes: z.number().nonnegative(),
  outcome: z.enum(["success", "failed", "cancelled"]),
  sanitizedSummary: z.string(),
});
export type OperationHistoryItem = z.infer<typeof OperationHistoryItemSchema>;

export const AppSettingsSchema = z.object({
  theme: ThemeModeSchema,
  defaultOutputDir: z.string().nullable(),
  chunkSizeMiB: ChunkSizeMiBSchema,
  argonPreset: ArgonPresetSchema,
  historyEnabled: z.boolean(),
  historyIncludeNames: z.boolean(),
  privacyModeDefault: z.boolean(),
  autoLockMinutes: z.number().int().min(1).max(120),
  minimizeToTrayOnClose: z.boolean(),
  onboardingCompleted: z.boolean(),
  sidebarCollapsed: z.boolean(),
});
export type AppSettings = z.infer<typeof AppSettingsSchema>;

export const SystemRuntimeInfoSchema = z.object({
  appVersion: z.string(),
  profileId: z.string(),
  platform: z.string(),
  portableMode: z.boolean(),
  dataDir: z.string(),
  logsDir: z.string(),
  offlineEnforced: z.literal(true),
  auditedNotice: z.string(),
});
export type SystemRuntimeInfo = z.infer<typeof SystemRuntimeInfoSchema>;

export const LabBenchmarkResultSchema = z.object({
  algorithm: z.string(),
  family: z.enum(["ML-KEM", "ML-DSA"]),
  iterations: z.number().int().positive(),
  keygenUs: z.number().nonnegative(),
  op1Label: z.string(),
  op1Us: z.number().nonnegative(),
  op2Label: z.string(),
  op2Us: z.number().nonnegative(),
  publicKeyBytes: z.number().int().nonnegative(),
  secretKeyBytes: z.number().int().nonnegative(),
  artifactBytes: z.number().int().nonnegative(),
  estimatedPeakMemKb: z.number().nonnegative(),
  cpuBrand: z.string(),
  timestamp: z.string(),
});
export type LabBenchmarkResult = z.infer<typeof LabBenchmarkResultSchema>;

export const InputPathSummarySchema = z.object({
  path: z.string(),
  name: z.string(),
  kind: z.enum(["file", "folder"]),
  fileCount: z.number().int().nonnegative(),
  totalBytes: z.number().nonnegative(),
});
export type InputPathSummary = z.infer<typeof InputPathSummarySchema>;

export const SakSigFileSchema = z.object({
  schema: z.literal("SAKRYPT-SAKSIG-V1"),
  algorithm: z.literal("ML-DSA-87"),
  targetFileName: z.string(),
  targetSizeBytes: z.number().nonnegative(),
  targetSha256Hex: z.string(),
  signedAt: z.string(),
  signerFingerprint: z.string(),
  signerVkB64: z.string(),
  signatureB64: z.string(),
});
export type SakSigFile = z.infer<typeof SakSigFileSchema>;

export const OfflineUpdateCheckResultSchema = z.object({
  valid: z.boolean(),
  currentVersion: z.string(),
  packageVersion: z.string(),
  isNewer: z.boolean(),
  installerSha256Hex: z.string(),
  releaseNotes: z.string(),
  message: z.string(),
});
export type OfflineUpdateCheckResult = z.infer<typeof OfflineUpdateCheckResultSchema>;

export const VaultIntegrityReportSchema = z.object({
  vaultId: z.string(),
  verifiedItems: z.number().int().nonnegative(),
  verifiedBytes: z.number().nonnegative(),
  verifiedAt: z.string(),
});
export type VaultIntegrityReport = z.infer<typeof VaultIntegrityReportSchema>;

export const KeyBackupExportOutcomeSchema = z.object({
  outputPath: z.string(),
  fileSha256Hex: z.string(),
  printableKitText: z.string(),
});
export type KeyBackupExportOutcome = z.infer<typeof KeyBackupExportOutcomeSchema>;

export const SakKeyPreviewSchema = z.object({
  identityName: z.string(),
  identityFingerprint: z.string(),
  backedUpAt: z.string(),
  hasRecoveryRecipient: z.boolean(),
  recoveryRecipientFingerprint: z.string().nullable(),
  recoveryRecipientName: z.string().nullable(),
  matchingLocalRecoveryId: z.string().nullable(),
});
export type SakKeyPreview = z.infer<typeof SakKeyPreviewSchema>;

export const SecurityAuditSummarySchema = z.object({
  dpapiActive: z.boolean(),
  offlineEnforced: z.boolean(),
  profileId: z.string(),
  activeIdentities: z.number().int().nonnegative(),
  passphraseUnprotectedIdentities: z.number().int().nonnegative(),
  staleBackupIdentities: z.number().int().nonnegative(),
  unverifiedContacts: z.number().int().nonnegative(),
  verifiedContacts: z.number().int().nonnegative(),
  totalVaults: z.number().int().nonnegative(),
  unlockedVaults: z.number().int().nonnegative(),
  unverifiedVaults: z.number().int().nonnegative(),
  workingSetMiB: z.number().nonnegative().optional(),
  workingSetMib: z.number().nonnegative().optional(),
  autoLockMinutes: z.number().int().nonnegative(),
});
export type SecurityAuditSummary = z.infer<typeof SecurityAuditSummarySchema>;
