import { invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { open as openDialog, save as saveDialog } from "@tauri-apps/plugin-dialog";
import { readText as readClipboardText, writeText as writeClipboardText } from "@tauri-apps/plugin-clipboard-manager";
import {
  ContactRecordSchema,
  ExportIdentityBundlesSchema,
  ImportContactOutcomeSchema,
  SakIdentitySummarySchema,
  SystemRuntimeInfoSchema,
  type ContactRecord,
  type ExportIdentityBundles,
  type ImportContactOutcome,
  type SakIdentitySummary,
  type SystemRuntimeInfo,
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
