import { OFFLINE_DOCS } from "@/services/offlineDocs";
import { useAppStore, type DocTopicId } from "@/stores/appStore";
import { Button } from "./Button";
import { Modal } from "./Modal";

const TOPIC_ORDER: DocTopicId[] = [
  "philosophy",
  "pq1-profile",
  "fingerprints",
  "argon2id",
  "privacy-mode",
  "offline-guarantee",
  "limitations",
];

export function OfflineDocsModal() {
  const docsTopic = useAppStore((s) => s.docsTopic);
  const openDocs = useAppStore((s) => s.openDocs);
  const closeDocs = useAppStore((s) => s.closeDocs);

  if (!docsTopic) return null;
  const article = OFFLINE_DOCS[docsTopic];

  return (
    <Modal
      open
      onClose={closeDocs}
      size="lg"
      title={article.title}
      description="Bundled offline reference — zero network access"
      footer={
        <Button variant="primary" onClick={closeDocs}>
          Close Guide
        </Button>
      }
    >
      <div style={{ display: "flex", flexWrap: "wrap", gap: "8px", marginBottom: "20px" }}>
        {TOPIC_ORDER.map((id) => (
          <Button
            key={id}
            size="sm"
            variant={id === docsTopic ? "primary" : "secondary"}
            onClick={() => openDocs(id)}
          >
            {OFFLINE_DOCS[id].title.split("—")[0]?.trim() ?? id}
          </Button>
        ))}
      </div>
      <p style={{ color: "var(--text-secondary)", marginBottom: "16px" }}>{article.summary}</p>
      <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
        {article.sections.map((sec) => (
          <div
            key={sec.heading}
            style={{
              padding: "14px 16px",
              borderRadius: "var(--radius-card)",
              backgroundColor: "var(--bg-surface)",
              border: "1px solid var(--border-subtle)",
            }}
          >
            <h3 style={{ marginBottom: "6px" }}>{sec.heading}</h3>
            <p style={{ color: "var(--text-secondary)", fontSize: "var(--text-dense)" }}>
              {sec.body}
            </p>
          </div>
        ))}
      </div>
    </Modal>
  );
}
