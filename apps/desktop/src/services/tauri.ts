import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { open as openDialog, save as saveDialog } from "@tauri-apps/plugin-dialog";
import { readText as readClipboardText, writeText as writeClipboardText } from "@tauri-apps/plugin-clipboard-manager";
import {
  AppSettingsSchema,
  ContactRecordSchema,
  ExportIdentityBundlesSchema,
  ImportContactOutcomeSchema,
  InputPathSummarySchema,
  JobProgressEventSchema,
  KeyBackupExportOutcomeSchema,
  LabBenchmarkResultSchema,
  OfflineUpdateCheckResultSchema,
  OperationHistoryItemSchema,
  PackageInspectionSchema,
  SakIdentitySummarySchema,
  SakKeyPreviewSchema,
  SakSigFileSchema,
  SecurityAuditSummarySchema,
  SignatureVerificationResultSchema,
  SystemRuntimeInfoSchema,
  VaultIntegrityReportSchema,
  VaultItemEntrySchema,
  VaultSummarySchema,
  type AppSettings,
  type ArgonPreset,
  type ContactRecord,
  type DecryptRequest,
  type EncryptRequest,
  type ExportIdentityBundles,
  type ImportContactOutcome,
  type InputPathSummary,
  type JobProgressEvent,
  type KeyBackupExportOutcome,
  type LabBenchmarkResult,
  type OfflineUpdateCheckResult,
  type OperationHistoryItem,
  type PackageInspection,
  type SakIdentitySummary,
  type SakKeyPreview,
  type SakSigFile,
  type SecurityAuditSummary,
  type SignatureVerificationResult,
  type SystemRuntimeInfo,
  type VaultIntegrityReport,
  type VaultItemEntry,
  type VaultSummary,
} from "@sakrypt/shared";
import { z } from "zod";

declare global {
  interface Window {
    __TAURI_INTERNALS__?: unknown;
  }
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && typeof window.__TAURI_INTERNALS__ !== "undefined";
}

export async function fetchRuntimeInfo(): Promise<SystemRuntimeInfo> {
  if (!isTauriRuntime()) {
    return {
      appVersion: "1.0.0",
      profileId: "PQ1",
      platform: "web-preview",
      portableMode: false,
      dataDir: "(Tauri desktop runtime required for DPAPI & SQLite storage)",
      logsDir: "(Tauri desktop runtime required)",
      offlineEnforced: true,
      auditedNotice:
        "Experimental software — not yet independently audited. Never claim absolute security.",
    };
  }
  const raw = await invoke<unknown>("get_runtime_info");
  return SystemRuntimeInfoSchema.parse(raw);
}

export async function sweepTempFiles(): Promise<number> {
  if (!isTauriRuntime()) return 0;
  return invoke<number>("sweep_temp_files");
}

export async function setNativeFrame(enabled: boolean): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke("set_native_frame", { enabled });
}

export async function setMinimizeToTray(enabled: boolean): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke("set_minimize_to_tray", { enabled });
}

export async function lockAllVaultsCommand(): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke("lock_all_vaults");
}

export async function windowMinimize(): Promise<void> {
  if (!isTauriRuntime()) return;
  await getCurrentWindow().minimize();
}

export async function windowToggleMaximize(): Promise<boolean> {
  if (!isTauriRuntime()) return false;
  const win = getCurrentWindow();
  await win.toggleMaximize();
  return win.isMaximized();
}

export async function windowIsMaximized(): Promise<boolean> {
  if (!isTauriRuntime()) return false;
  return getCurrentWindow().isMaximized();
}

export async function windowClose(): Promise<void> {
  if (!isTauriRuntime()) return;
  await getCurrentWindow().close();
}

// ============================================================================
// SAK ID & Contacts IPC
// ============================================================================

export async function listIdentities(includeArchived = false): Promise<SakIdentitySummary[]> {
  if (!isTauriRuntime()) return [];
  const raw = await invoke<unknown>("list_identities", { includeArchived });
  return z.array(SakIdentitySummarySchema).parse(raw);
}

export async function createIdentity(
  name: string,
  note: string | null,
  passphrase: string | null,
): Promise<SakIdentitySummary> {
  const raw = await invoke<unknown>("create_identity", { name, note, passphrase });
  return SakIdentitySummarySchema.parse(raw);
}

export async function renameIdentity(id: string, newName: string): Promise<SakIdentitySummary> {
  const raw = await invoke<unknown>("rename_identity", { id, newName });
  return SakIdentitySummarySchema.parse(raw);
}

export async function setIdentityArchived(
  id: string,
  archived: boolean,
): Promise<SakIdentitySummary> {
  const raw = await invoke<unknown>("set_identity_archived", { id, archived });
  return SakIdentitySummarySchema.parse(raw);
}

export async function deleteIdentity(id: string, confirmName: string): Promise<void> {
  await invoke("delete_identity", { id, confirmName });
}

export async function exportIdentityBundles(id: string): Promise<ExportIdentityBundles> {
  const raw = await invoke<unknown>("export_identity_bundles", { id });
  return ExportIdentityBundlesSchema.parse(raw);
}

export async function exportIdentityToFile(id: string, outputPath: string): Promise<void> {
  await invoke("export_identity_to_file", { id, outputPath });
}

export async function listContacts(): Promise<ContactRecord[]> {
  if (!isTauriRuntime()) return [];
  const raw = await invoke<unknown>("list_contacts");
  return z.array(ContactRecordSchema).parse(raw);
}

export async function importContactBundle(rawBundle: string): Promise<ImportContactOutcome> {
  const raw = await invoke<unknown>("import_contact_bundle", { rawBundle });
  return ImportContactOutcomeSchema.parse(raw);
}

export async function importContactFromFile(filePath: string): Promise<ImportContactOutcome> {
  const raw = await invoke<unknown>("import_contact_from_file", { filePath });
  return ImportContactOutcomeSchema.parse(raw);
}

export async function verifyContact(contactId: string): Promise<ContactRecord> {
  const raw = await invoke<unknown>("verify_contact", { contactId });
  return ContactRecordSchema.parse(raw);
}

export async function updateContactMeta(
  contactId: string,
  name: string | null,
  tags: string[],
  note: string | null,
): Promise<ContactRecord> {
  const raw = await invoke<unknown>("update_contact_meta", {
    contactId,
    name,
    tags,
    note,
  });
  return ContactRecordSchema.parse(raw);
}

export async function deleteContact(contactId: string): Promise<void> {
  await invoke("delete_contact", { contactId });
}

// ============================================================================
// Dialog & Clipboard Helpers
// ============================================================================

export async function pickSaveFilePath(
  title: string,
  defaultFileName: string,
  filters: Array<{ name: string; extensions: string[] }>,
): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  const chosen = await saveDialog({
    title,
    defaultPath: defaultFileName,
    filters,
  });
  return chosen;
}

export async function pickOpenFilePath(
  title: string,
  filters: Array<{ name: string; extensions: string[] }>,
): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  const chosen = await openDialog({
    title,
    multiple: false,
    directory: false,
    filters,
  });
  return typeof chosen === "string" ? chosen : null;
}

export async function writeClipboard(text: string): Promise<void> {
  if (isTauriRuntime()) {
    await writeClipboardText(text);
    return;
  }
  await navigator.clipboard.writeText(text);
}

export async function readClipboard(): Promise<string> {
  if (isTauriRuntime()) {
    return (await readClipboardText()) || "";
  }
  return navigator.clipboard.readText();
}

export async function pickOpenMultiPaths(
  title: string,
  directory: boolean,
): Promise<string[]> {
  if (!isTauriRuntime()) return [];
  const chosen = await openDialog({
    title,
    multiple: !directory,
    directory,
  });
  if (Array.isArray(chosen)) return chosen;
  if (typeof chosen === "string") return [chosen];
  return [];
}

export async function pickDirectory(title: string): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  const chosen = await openDialog({
    title,
    multiple: false,
    directory: true,
  });
  return typeof chosen === "string" ? chosen : null;
}

// ============================================================================
// Phase 5: Encrypt, Decrypt, Inspection, Signatures, History & Settings IPC
// ============================================================================

export async function inspectInputs(paths: string[]): Promise<InputPathSummary[]> {
  if (!isTauriRuntime()) return [];
  const raw = await invoke<unknown>("inspect_inputs_cmd", { paths });
  return z.array(InputPathSummarySchema).parse(raw);
}

export async function inspectPackage(packagePath: string): Promise<PackageInspection> {
  const raw = await invoke<unknown>("inspect_package_cmd", { packagePath });
  return PackageInspectionSchema.parse(raw);
}

export async function startEncryptJob(request: EncryptRequest): Promise<string> {
  return invoke<string>("start_encrypt_job", { request });
}

export async function startDecryptJob(request: DecryptRequest): Promise<string> {
  return invoke<string>("start_decrypt_job", { request });
}

export async function cancelJob(jobId: string): Promise<boolean> {
  if (!isTauriRuntime()) return false;
  return invoke<boolean>("cancel_job", { jobId });
}

export async function subscribeJobProgress(
  onProgress: (event: JobProgressEvent) => void,
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    return () => undefined;
  }
  return listen<unknown>("sakrypt://job-progress", (ev) => {
    const parsed = JobProgressEventSchema.safeParse(ev.payload);
    if (parsed.success) {
      onProgress(parsed.data);
    }
  });
}

export async function signFileDetached(
  targetPath: string,
  outputSigPath: string,
  identityId: string,
  passphrase: string | null,
): Promise<SakSigFile> {
  const raw = await invoke<unknown>("sign_file_detached_cmd", {
    targetPath,
    outputSigPath,
    identityId,
    passphrase,
  });
  return SakSigFileSchema.parse(raw);
}

export async function verifyFileDetached(
  targetPath: string,
  sigPath: string,
  expectedFingerprint: string | null,
): Promise<SignatureVerificationResult> {
  const raw = await invoke<unknown>("verify_file_detached_cmd", {
    targetPath,
    sigPath,
    expectedFingerprint,
  });
  return SignatureVerificationResultSchema.parse(raw);
}

export async function verifyEmbeddedSak(
  sakPath: string,
  expectedFingerprint: string | null,
): Promise<SignatureVerificationResult> {
  const raw = await invoke<unknown>("verify_embedded_sak_cmd", {
    sakPath,
    expectedFingerprint,
  });
  return SignatureVerificationResultSchema.parse(raw);
}

export async function exportVerificationReport(
  targetLabel: string,
  result: SignatureVerificationResult,
  outputPath: string,
): Promise<void> {
  await invoke("export_verification_report_cmd", {
    targetLabel,
    result,
    outputPath,
  });
}

export const DEFAULT_APP_SETTINGS: AppSettings = {
  theme: "dark",
  defaultOutputDir: null,
  chunkSizeMiB: 4,
  argonPreset: "standard",
  historyEnabled: true,
  historyIncludeNames: false,
  privacyModeDefault: false,
  autoLockMinutes: 15,
  minimizeToTrayOnClose: false,
  onboardingCompleted: false,
  sidebarCollapsed: false,
};

export async function loadAppSettings(): Promise<AppSettings> {
  if (!isTauriRuntime()) return DEFAULT_APP_SETTINGS;
  const raw = await invoke<unknown>("get_settings");
  return AppSettingsSchema.parse(raw);
}

export async function saveAppSettings(settings: AppSettings): Promise<AppSettings> {
  if (!isTauriRuntime()) return settings;
  const raw = await invoke<unknown>("save_settings_cmd", { settings });
  return AppSettingsSchema.parse(raw);
}

export async function listOperations(limit = 50): Promise<OperationHistoryItem[]> {
  if (!isTauriRuntime()) return [];
  const raw = await invoke<unknown>("list_operations", { limit });
  return z.array(OperationHistoryItemSchema).parse(raw);
}

export async function clearOperations(): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke("clear_operations");
}

export async function exportDiagnosticsFile(outputPath: string): Promise<void> {
  await invoke("export_diagnostics_file", { outputPath });
}

export async function verifyOfflineUpdateFile(
  packagePath: string,
): Promise<OfflineUpdateCheckResult> {
  const raw = await invoke<unknown>("verify_offline_update_file", { packagePath });
  return OfflineUpdateCheckResultSchema.parse(raw);
}

export async function resetAppData(confirmation: string): Promise<void> {
  await invoke("reset_app_data", { confirmation });
}

export type DragDropEventPayload =
  | { kind: "enter"; paths: string[] }
  | { kind: "leave" }
  | { kind: "drop"; paths: string[] };

export async function subscribeDragDrop(
  onEvent: (event: DragDropEventPayload) => void,
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    return () => undefined;
  }
  return getCurrentWebview().onDragDropEvent((event) => {
    if (event.payload.type === "enter") {
      onEvent({ kind: "enter", paths: event.payload.paths });
    } else if (event.payload.type === "leave") {
      onEvent({ kind: "leave" });
    } else if (event.payload.type === "drop") {
      onEvent({ kind: "drop", paths: event.payload.paths });
    }
  });
}

// ============================================================================
// Phase 6: Secure Vaults, Key Guardian & Live Security Audit IPC
// ============================================================================

export async function createVault(
  name: string,
  filePath: string,
  password: string,
  argonPreset: ArgonPreset,
): Promise<VaultSummary> {
  const raw = await invoke<unknown>("create_vault_cmd", {
    name,
    filePath,
    password,
    argonPreset,
  });
  return VaultSummarySchema.parse(raw);
}

export async function openExistingVault(
  filePath: string,
  nameOverride: string | null = null,
): Promise<VaultSummary> {
  const raw = await invoke<unknown>("open_vault_cmd", {
    nameOverride,
    filePath,
  });
  return VaultSummarySchema.parse(raw);
}

export async function listVaults(): Promise<VaultSummary[]> {
  if (!isTauriRuntime()) return [];
  const raw = await invoke<unknown>("list_vaults_cmd");
  return z.array(VaultSummarySchema).parse(raw);
}

export async function unlockVault(
  vaultId: string,
  password: string,
): Promise<VaultItemEntry[]> {
  const raw = await invoke<unknown>("unlock_vault_cmd", { vaultId, password });
  return z.array(VaultItemEntrySchema).parse(raw);
}

export async function lockVault(vaultId: string): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke("lock_vault_cmd", { vaultId });
}

export async function listVaultItems(vaultId: string): Promise<VaultItemEntry[]> {
  if (!isTauriRuntime()) return [];
  const raw = await invoke<unknown>("list_vault_items_cmd", { vaultId });
  return z.array(VaultItemEntrySchema).parse(raw);
}

export async function addVaultFiles(
  vaultId: string,
  filePaths: string[],
): Promise<VaultItemEntry[]> {
  const raw = await invoke<unknown>("add_vault_files_cmd", { vaultId, filePaths });
  return z.array(VaultItemEntrySchema).parse(raw);
}

export async function extractVaultItem(
  vaultId: string,
  itemId: string,
  destPath: string,
): Promise<void> {
  await invoke("extract_vault_item_cmd", { vaultId, itemId, destPath });
}

export async function removeVaultItem(
  vaultId: string,
  itemId: string,
): Promise<VaultItemEntry[]> {
  const raw = await invoke<unknown>("remove_vault_item_cmd", { vaultId, itemId });
  return z.array(VaultItemEntrySchema).parse(raw);
}

export async function verifyVaultIntegrity(vaultId: string): Promise<VaultIntegrityReport> {
  const raw = await invoke<unknown>("verify_vault_integrity_cmd", { vaultId });
  return VaultIntegrityReportSchema.parse(raw);
}

export async function deleteVault(vaultId: string, deleteFile = false): Promise<void> {
  await invoke("delete_vault_cmd", { vaultId, deleteFile });
}

export async function subscribeVaultsLocked(onLocked: () => void): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => undefined;
  return listen("sakrypt://vaults-locked", () => onLocked());
}

export async function exportSakkeyBackup(params: {
  identityId: string;
  identityPassphrase: string | null;
  backupPassphrase: string;
  argonPreset: ArgonPreset;
  recoveryContactId: string | null;
  outputPath: string;
}): Promise<KeyBackupExportOutcome> {
  const raw = await invoke<unknown>("export_sakkey_backup_cmd", params);
  return KeyBackupExportOutcomeSchema.parse(raw);
}

export async function previewSakkeyBackup(backupPath: string): Promise<SakKeyPreview> {
  const raw = await invoke<unknown>("preview_sakkey_backup_cmd", { backupPath });
  return SakKeyPreviewSchema.parse(raw);
}

export async function restoreSakkeyBackup(params: {
  backupPath: string;
  backupPassphrase: string | null;
  recoveryIdentityId: string | null;
  recoveryIdentityPassphrase: string | null;
  localPassphrase: string | null;
  overrideName: string | null;
}): Promise<SakIdentitySummary> {
  const raw = await invoke<unknown>("restore_sakkey_backup_cmd", params);
  return SakIdentitySummarySchema.parse(raw);
}

export async function fetchSecurityAuditSummary(): Promise<SecurityAuditSummary | null> {
  if (!isTauriRuntime()) return null;
  const raw = await invoke<unknown>("get_security_audit_summary");
  return SecurityAuditSummarySchema.parse(raw);
}

export async function runLabBenchmarks(iterations = 5): Promise<LabBenchmarkResult[]> {
  if (!isTauriRuntime()) return [];
  const raw = await invoke<unknown>("run_lab_benchmarks_cmd", { iterations });
  return z.array(LabBenchmarkResultSchema).parse(raw);
}
