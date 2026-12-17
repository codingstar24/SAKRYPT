import { create } from "zustand";
import {
  parseSakError,
  type ContactRecord,
  type ImportContactOutcome,
  type SakIdentitySummary,
} from "@sakrypt/shared";
import {
  createIdentity as ipcCreateIdentity,
  deleteContact as ipcDeleteContact,
  deleteIdentity as ipcDeleteIdentity,
  importContactBundle as ipcImportContactBundle,
  importContactFromFile as ipcImportContactFromFile,
  listContacts as ipcListContacts,
  listIdentities as ipcListIdentities,
  renameIdentity as ipcRenameIdentity,
  setIdentityArchived as ipcSetIdentityArchived,
  updateContactMeta as ipcUpdateContactMeta,
  verifyContact as ipcVerifyContact,
} from "@/services/tauri";

const ACTIVE_ID_KEY = "sakrypt.activeIdentityId";

function readInitialActiveId(): string | null {
  if (typeof window === "undefined") return null;
  try {
    return window.localStorage.getItem(ACTIVE_ID_KEY);
  } catch {
    return null;
  }
}

function saveActiveId(id: string | null): void {
  if (typeof window === "undefined") return;
  try {
    if (id) {
      window.localStorage.setItem(ACTIVE_ID_KEY, id);
    } else {
      window.localStorage.removeItem(ACTIVE_ID_KEY);
    }
  } catch {
    // Ignore storage quota errors
  }
}

interface IdentityStore {
  identities: SakIdentitySummary[];
  contacts: ContactRecord[];
  activeIdentityId: string | null;
  includeArchived: boolean;
  loading: boolean;
  error: string | null;
  setActiveIdentityId: (id: string | null) => void;
  setIncludeArchived: (include: boolean) => Promise<void>;
  refreshAll: () => Promise<void>;
  createIdentity: (
    name: string,
    note: string | null,
    passphrase: string | null,
  ) => Promise<SakIdentitySummary>;
  renameIdentity: (id: string, newName: string) => Promise<SakIdentitySummary>;
  toggleArchiveIdentity: (id: string, archived: boolean) => Promise<SakIdentitySummary>;
  deleteIdentity: (id: string, confirmName: string) => Promise<void>;
  importContactBundle: (rawBundle: string) => Promise<ImportContactOutcome>;
  importContactFromFile: (filePath: string) => Promise<ImportContactOutcome>;
  verifyContact: (contactId: string) => Promise<ContactRecord>;
  updateContactMeta: (
    contactId: string,
    name: string | null,
    tags: string[],
    note: string | null,
  ) => Promise<ContactRecord>;
  deleteContact: (contactId: string) => Promise<void>;
}

export const useIdentityStore = create<IdentityStore>((set, get) => ({
  identities: [],
  contacts: [],
  activeIdentityId: readInitialActiveId(),
  includeArchived: false,
  loading: false,
  error: null,

  setActiveIdentityId: (id) => {
    saveActiveId(id);
    set({ activeIdentityId: id });
  },

  setIncludeArchived: async (include) => {
    set({ includeArchived: include });
    await get().refreshAll();
  },

  refreshAll: async () => {
    set({ loading: true, error: null });
    try {
      const [identities, contacts] = await Promise.all([
        ipcListIdentities(get().includeArchived),
        ipcListContacts(),
      ]);
      const currentActive = get().activeIdentityId;
      const activeExists = identities.some((i) => i.id === currentActive && !i.archived);
      const nextActive = activeExists
        ? currentActive
        : (identities.find((i) => !i.archived)?.id ?? null);
      saveActiveId(nextActive);
      set({ identities, contacts, activeIdentityId: nextActive, loading: false });
    } catch (err) {
      const parsed = parseSakError(err);
      set({ error: parsed.message, loading: false });
    }
  },

  createIdentity: async (name, note, passphrase) => {
    const created = await ipcCreateIdentity(name, note, passphrase);
    saveActiveId(created.id);
    await get().refreshAll();
    set({ activeIdentityId: created.id });
    return created;
  },

  renameIdentity: async (id, newName) => {
    const updated = await ipcRenameIdentity(id, newName);
    await get().refreshAll();
    return updated;
  },

  toggleArchiveIdentity: async (id, archived) => {
    const updated = await ipcSetIdentityArchived(id, archived);
    await get().refreshAll();
    return updated;
  },

  deleteIdentity: async (id, confirmName) => {
    await ipcDeleteIdentity(id, confirmName);
    if (get().activeIdentityId === id) {
      saveActiveId(null);
    }
    await get().refreshAll();
  },

  importContactBundle: async (rawBundle) => {
    const outcome = await ipcImportContactBundle(rawBundle);
    await get().refreshAll();
    return outcome;
  },

  importContactFromFile: async (filePath) => {
    const outcome = await ipcImportContactFromFile(filePath);
    await get().refreshAll();
    return outcome;
  },

  verifyContact: async (contactId) => {
    const updated = await ipcVerifyContact(contactId);
    await get().refreshAll();
    return updated;
  },

  updateContactMeta: async (contactId, name, tags, note) => {
    const updated = await ipcUpdateContactMeta(contactId, name, tags, note);
    await get().refreshAll();
    return updated;
  },

  deleteContact: async (contactId) => {
    await ipcDeleteContact(contactId);
    await get().refreshAll();
  },
}));
