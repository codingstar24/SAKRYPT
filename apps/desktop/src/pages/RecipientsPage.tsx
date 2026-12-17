import { useMemo, useState } from "react";
import {
  CheckCircle2,
  ClipboardPaste,
  FileUp,
  Plus,
  QrCode,
  ShieldAlert,
  Tag,
  Trash2,
  Users,
} from "lucide-react";
import { parseSakError, type ContactRecord } from "@sakrypt/shared";
import {
  Badge,
  Banner,
  Button,
  Card,
  EmptyState,
  FingerprintDisplay,
  Input,
  Modal,
  SegmentedControl,
  Tooltip,
} from "@/components";
import { PageHeader } from "@/components/PageHeader";
import { pickOpenFilePath, readClipboard } from "@/services/tauri";
import { useIdentityStore } from "@/stores/identityStore";
import { useToastStore } from "@/stores/toastStore";
import { cx } from "@/utils/cx";
import styles from "./RecipientsPage.module.css";

type TrustFilter = "all" | "verified" | "unverified";
type ImportMode = "file" | "qr" | "clipboard";

export function RecipientsPage() {
  const contacts = useIdentityStore((s) => s.contacts);
  const importContactBundle = useIdentityStore((s) => s.importContactBundle);
  const importContactFromFile = useIdentityStore((s) => s.importContactFromFile);
  const verifyContact = useIdentityStore((s) => s.verifyContact);
  const updateContactMeta = useIdentityStore((s) => s.updateContactMeta);
  const deleteContact = useIdentityStore((s) => s.deleteContact);
  const pushToast = useToastStore((s) => s.push);

  const [query, setQuery] = useState("");
  const [trustFilter, setTrustFilter] = useState<TrustFilter>("all");

  // Import modal
  const [importOpen, setImportOpen] = useState(false);
  const [importMode, setImportMode] = useState<ImportMode>("file");
  const [bundleText, setBundleText] = useState("");
  const [importing, setImporting] = useState(false);
  const [importError, setImportError] = useState<string | null>(null);

  // Side-by-side verification dialog
  const [verifyTarget, setVerifyTarget] = useState<ContactRecord | null>(null);
  const [verifying, setVerifying] = useState(false);

  // Tag / note editor
  const [editTarget, setEditTarget] = useState<ContactRecord | null>(null);
  const [editName, setEditName] = useState("");
  const [editTags, setEditTags] = useState("");
  const [editNote, setEditNote] = useState("");

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return contacts.filter((c) => {
      if (trustFilter !== "all" && c.trustState !== trustFilter) return false;
      if (!q) return true;
      return (
        c.name.toLowerCase().includes(q) ||
        c.fingerprint.toLowerCase().includes(q) ||
        c.tags.some((t) => t.toLowerCase().includes(q))
      );
    });
  }, [contacts, query, trustFilter]);

  const handleOutcome = (
    contactName: string,
    duplicateMatched: boolean,
    nameSuffixed: boolean,
  ) => {
    if (duplicateMatched) {
      pushToast({
        tone: "info",
        title: "Identity already in contacts",
        description: `Matched existing contact "${contactName}" by SHA-256 fingerprint.`,
      });
    } else if (nameSuffixed) {
      pushToast({
        tone: "warning",
        title: `Imported as "${contactName}"`,
        description: "Name collided with another contact; verify fingerprint before encrypting.",
      });
    } else {
      pushToast({
        tone: "success",
        title: `Imported "${contactName}" (Unverified)`,
        description: "Compare fingerprints out-of-band before marking verified.",
      });
    }
    setImportOpen(false);
    setBundleText("");
    setImportError(null);
  };

  const handlePickFile = async () => {
    setImportError(null);
    setImporting(true);
    try {
      const path = await pickOpenFilePath("Import Public Identity (.sakpub)", [
        { name: "SAKRYPT Public Identity", extensions: ["sakpub", "json", "txt"] },
      ]);
      if (!path) {
        setImporting(false);
        return;
      }
      const res = await importContactFromFile(path);
      handleOutcome(res.contact.name, res.duplicateMatched, res.nameSuffixed);
    } catch (err) {
      setImportError(parseSakError(err).message);
    } finally {
      setImporting(false);
    }
  };

  const handleQrImageUpload = async (file: File | null) => {
    if (!file) return;
    setImportError(null);
    setImporting(true);
    try {
      const { decodeQrFromImageFile } = await import("@/services/qrCodec");
      const payload = await decodeQrFromImageFile(file);
      const res = await importContactBundle(payload);
      handleOutcome(res.contact.name, res.duplicateMatched, res.nameSuffixed);
    } catch (err) {
      setImportError(err instanceof Error ? err.message : parseSakError(err).message);
    } finally {
      setImporting(false);
    }
  };

  const handleImportText = async () => {
    if (!bundleText.trim()) {
      setImportError("Paste a .sakpub JSON bundle or SAKPUBZ1: QR text first.");
      return;
    }
    setImportError(null);
    setImporting(true);
    try {
      const res = await importContactBundle(bundleText);
      handleOutcome(res.contact.name, res.duplicateMatched, res.nameSuffixed);
    } catch (err) {
      setImportError(parseSakError(err).message);
    } finally {
      setImporting(false);
    }
  };

  return (
    <div>
      <PageHeader
        title="Recipients"
        description="Imported public identities for multi-recipient encryption and signature verification."
        badge={
          <Tooltip
            text="Importing a public identity never proves who owns it. Compare fingerprints out-of-band before marking a contact Verified."
            docTopic="fingerprints"
          />
        }
        actions={
          <Button variant="primary" icon={<Plus size={15} />} onClick={() => setImportOpen(true)}>
            Import Public Identity
          </Button>
        }
      />

      <div className={styles.toolbar}>
        <div className={styles.searchWrap}>
          <Input
            placeholder="Search recipients by name, fingerprint, or tag…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="Search recipients"
          />
        </div>
        <SegmentedControl<TrustFilter>
          ariaLabel="Filter recipients by verification state"
          value={trustFilter}
          onChange={setTrustFilter}
          options={[
            { value: "all", label: `All (${String(contacts.length)})` },
            {
              value: "verified",
              label: `Verified (${String(contacts.filter((c) => c.trustState === "verified").length)})`,
            },
            {
              value: "unverified",
              label: `Unverified (${String(contacts.filter((c) => c.trustState === "unverified").length)})`,
            },
          ]}
        />
      </div>

      {filtered.length === 0 ? (
        <EmptyState
          icon={<Users size={26} strokeWidth={1.6} />}
          title={contacts.length === 0 ? "No recipients imported yet" : "No matching recipients"}
          description={
            contacts.length === 0
              ? "Import a contact's .sakpub file, QR PNG card, or clipboard text bundle to start encrypting packages for them offline."
              : "Try clearing your search query or trust-state filter."
          }
          action={
            contacts.length === 0 ? (
              <Button variant="primary" icon={<Plus size={15} />} onClick={() => setImportOpen(true)}>
                Import Public Identity
              </Button>
            ) : undefined
          }
        />
      ) : (
        <div className={cx(styles.list, "sak-stagger")}>
          {filtered.map((contact) => (
            <Card key={contact.id}>
              <div className={styles.rowTop}>
                <div>
                  <div className={styles.rowMeta}>
                    <h3>{contact.name}</h3>
                    {contact.trustState === "verified" ? (
                      <Badge tone="success">Verified</Badge>
                    ) : (
                      <Badge tone="warning">Unverified</Badge>
                    )}
                  </div>
                  <p className="text-caption">
                    Imported {contact.importedAt}
                    {contact.verifiedAt ? ` · Verified ${contact.verifiedAt}` : ""}
                    {contact.note ? ` · ${contact.note}` : ""}
                  </p>
                </div>

                <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
                  {contact.trustState !== "verified" && (
                    <Button
                      size="sm"
                      variant="primary"
                      icon={<CheckCircle2 size={14} />}
                      onClick={() => setVerifyTarget(contact)}
                    >
                      Verify Fingerprint
                    </Button>
                  )}
                  <Button
                    size="sm"
                    variant="secondary"
                    icon={<Tag size={14} />}
                    onClick={() => {
                      setEditTarget(contact);
                      setEditName(contact.name);
                      setEditTags(contact.tags.join(", "));
                      setEditNote(contact.note ?? "");
                    }}
                  >
                    Tags & Note
                  </Button>
                  <Button
                    size="sm"
                    variant="danger"
                    icon={<Trash2 size={14} />}
                    onClick={() => {
                      void deleteContact(contact.id).then(() =>
                        pushToast({ tone: "info", title: `Removed ${contact.name}` }),
                      );
                    }}
                  >
                    Remove
                  </Button>
                </div>
              </div>

              <FingerprintDisplay fingerprint={contact.fingerprint} />

              {contact.tags.length > 0 && (
                <div className={styles.tagRow}>
                  {contact.tags.map((t) => (
                    <span key={t} className={styles.tag}>
                      #{t}
                    </span>
                  ))}
                </div>
              )}
            </Card>
          ))}
        </div>
      )}

      {/* Import Modal (File / QR Image / Clipboard) */}
      <Modal
        open={importOpen}
        onClose={() => {
          setImportOpen(false);
          setImportError(null);
        }}
        size="lg"
        title="Import Public Identity"
        description="Imported contacts always begin in an Unverified state until you compare their fingerprint."
        footer={
          importMode === "clipboard" ? (
            <>
              <Button variant="ghost" onClick={() => setImportOpen(false)}>
                Cancel
              </Button>
              <Button variant="primary" loading={importing} onClick={() => void handleImportText()}>
                Import Bundle
              </Button>
            </>
          ) : (
            <Button variant="ghost" onClick={() => setImportOpen(false)}>
              Close
            </Button>
          )
        }
      >
        <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
          <SegmentedControl<ImportMode>
            ariaLabel="Choose import source"
            value={importMode}
            onChange={(m) => {
              setImportMode(m);
              setImportError(null);
            }}
            options={[
              { value: "file", label: ".sakpub File", icon: <FileUp size={14} /> },
              { value: "qr", label: "QR Image", icon: <QrCode size={14} /> },
              { value: "clipboard", label: "Clipboard Text", icon: <ClipboardPaste size={14} /> },
            ]}
          />

          {importError && <Banner tone="danger" title="Import failed">{importError}</Banner>}

          {importMode === "file" && (
            <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
              <p className="text-secondary" style={{ fontSize: "var(--text-dense)" }}>
                Select a <code>.sakpub</code> file received from a USB drive or offline transfer.
              </p>
              <div>
                <Button variant="primary" loading={importing} icon={<FileUp size={15} />} onClick={() => void handlePickFile()}>
                  Browse for .sakpub File
                </Button>
              </div>
            </div>
          )}

          {importMode === "qr" && (
            <label className={styles.dropLabel}>
              <QrCode size={26} strokeWidth={1.6} />
              <strong>Choose a QR PNG / JPG / SVG identity card</strong>
              <span className="text-caption">
                Supports single QR images and 3-frame PNG cards exported from SAKRYPT.
              </span>
              <input
                type="file"
                accept="image/png,image/jpeg,image/webp,image/svg+xml"
                style={{ display: "none" }}
                onChange={(e) => void handleQrImageUpload(e.target.files?.[0] ?? null)}
              />
            </label>
          )}

          {importMode === "clipboard" && (
            <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span className="text-caption">Paste full .sakpub JSON or SAKPUBZ1: text</span>
                <Button
                  size="sm"
                  variant="secondary"
                  icon={<ClipboardPaste size={13} />}
                  onClick={() => {
                    void readClipboard().then((txt) => setBundleText(txt));
                  }}
                >
                  Paste from Clipboard
                </Button>
              </div>
              <textarea
                className={styles.textarea}
                value={bundleText}
                onChange={(e) => setBundleText(e.target.value)}
                placeholder='{"schema": "SAKRYPT-SAKPUB-V1", ...} or SAKPUBZ1:...'
              />
            </div>
          )}
        </div>
      </Modal>

      {/* Side-by-Side Fingerprint Verification Dialog (§8.2, §16.3 #8) */}
      <Modal
        open={Boolean(verifyTarget)}
        onClose={() => setVerifyTarget(null)}
        size="lg"
        title={`Verify Fingerprint — ${verifyTarget?.name ?? ""}`}
        description="Importing a key never proves ownership. Confirm every character below matches your contact's screen or printed card."
        footer={
          <>
            <Button variant="ghost" onClick={() => setVerifyTarget(null)}>
              Keep Unverified
            </Button>
            <Button
              variant="primary"
              loading={verifying}
              icon={<CheckCircle2 size={15} />}
              onClick={() => {
                if (!verifyTarget) return;
                setVerifying(true);
                void verifyContact(verifyTarget.id)
                  .then((updated) => {
                    pushToast({
                      tone: "success",
                      title: `${updated.name} verified`,
                      description: "Fingerprint confirmed and trust state saved locally.",
                    });
                    setVerifyTarget(null);
                  })
                  .finally(() => setVerifying(false));
              }}
            >
              Confirm Exact Match & Mark Verified
            </Button>
          </>
        }
      >
        {verifyTarget && (
          <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
            <Banner tone="warning" title="Compare out-of-band before trusting">
              Read these 8 blocks aloud in person, over a trusted voice/video call, or compare against a printed QR card. Never trust an unverified key for sensitive transfers.
            </Banner>
            <FingerprintDisplay fingerprint={verifyTarget.fingerprint} scanSweep />
            <div style={{ display: "flex", alignItems: "center", gap: "8px", fontSize: "var(--text-caption)", color: "var(--text-secondary)" }}>
              <ShieldAlert size={14} style={{ color: "var(--warning)" }} />
              <span>Short ID: <span className="mono">{verifyTarget.shortFingerprint}</span></span>
            </div>
          </div>
        )}
      </Modal>

      {/* Tags & Note Editor */}
      <Modal
        open={Boolean(editTarget)}
        onClose={() => setEditTarget(null)}
        title="Edit Contact Details"
        footer={
          <>
            <Button variant="ghost" onClick={() => setEditTarget(null)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              onClick={() => {
                if (!editTarget) return;
                const parsedTags = editTags
                  .split(",")
                  .map((s) => s.trim())
                  .filter(Boolean);
                void updateContactMeta(
                  editTarget.id,
                  editName.trim() || null,
                  parsedTags,
                  editNote.trim() || null,
                ).then(() => {
                  pushToast({ tone: "success", title: "Contact updated" });
                  setEditTarget(null);
                });
              }}
            >
              Save Changes
            </Button>
          </>
        }
      >
        <div style={{ display: "flex", flexDirection: "column", gap: "14px" }}>
          <Input label="Display Name" value={editName} onChange={(e) => setEditName(e.target.value)} />
          <Input
            label="Tags (comma-separated)"
            placeholder="team, hardware, family"
            value={editTags}
            onChange={(e) => setEditTags(e.target.value)}
          />
          <Input label="Note" value={editNote} onChange={(e) => setEditNote(e.target.value)} />
        </div>
      </Modal>
    </div>
  );
}
