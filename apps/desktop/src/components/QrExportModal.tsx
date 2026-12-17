import { useEffect, useState } from "react";
import { Download, QrCode } from "lucide-react";
import { useToastStore } from "@/stores/toastStore";
import { Banner } from "./Banner";
import { Button } from "./Button";
import { CopyButton } from "./CopyButton";
import { Modal } from "./Modal";
import { Skeleton } from "./Skeleton";

export interface QrExportModalProps {
  open: boolean;
  onClose: () => void;
  identityName: string;
  shortFingerprint: string;
  qrPayload: string;
}

export function QrExportModal({
  open,
  onClose,
  identityName,
  shortFingerprint,
  qrPayload,
}: QrExportModalProps) {
  const pushToast = useToastStore((s) => s.push);
  const [partIdx, setPartIdx] = useState(0);
  const [rendered, setRendered] = useState<{
    parts: string[];
    partDataUrls: string[];
    sheetDataUrl: string;
  } | null>(null);
  const [renderError, setRenderError] = useState<string | null>(null);

  useEffect(() => {
    if (!open || !qrPayload) return undefined;
    let active = true;

    void import("@/services/qrCodec")
      .then(({ renderQrSheetPngDataUrl }) =>
        renderQrSheetPngDataUrl(identityName, shortFingerprint, qrPayload),
      )
      .then((res) => {
        if (active) setRendered(res);
      })
      .catch((err: unknown) => {
        if (active) {
          setRenderError(err instanceof Error ? err.message : "QR generation failed.");
        }
      });

    return () => {
      active = false;
    };
  }, [identityName, open, qrPayload, shortFingerprint]);

  const handleDownloadSheet = () => {
    if (!rendered) return;
    const link = document.createElement("a");
    const safeName = identityName.toLowerCase().replace(/[^a-z0-9]+/g, "-");
    link.href = rendered.sheetDataUrl;
    link.download = `${safeName || "sakrypt"}-sakpub-qr.png`;
    link.click();
    pushToast({
      tone: "success",
      title: "QR identity card saved",
      description: "Share this PNG card with recipients for one-step QR import.",
    });
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      size="lg"
      title={`Public QR Bundle — ${identityName}`}
      description="Contains only public keys (ML-KEM-1024 + ML-DSA-87). Never contains private keys."
      footer={
        <>
          <CopyButton value={qrPayload} label="Copy Compact Text" />
          <Button
            variant="primary"
            icon={<Download size={15} />}
            disabled={!rendered}
            onClick={handleDownloadSheet}
          >
            Save QR Sheet (.png)
          </Button>
        </>
      }
    >
      <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
        <Banner tone="info" title="Why 3 QR frames are shown">
          Post-quantum PQ1 public keys are ~4.18 KB (larger than a single QR code's 2.95 KB cap). Saving the PNG card places all 3 frames cleanly on one sheet for single-file import on another offline machine.
        </Banner>

        {renderError && <Banner tone="danger" title="QR rendering failed">{renderError}</Banner>}

        {!rendered && !renderError && (
          <div style={{ display: "flex", justifyContent: "center", padding: "24px" }}>
            <Skeleton width="300px" height="300px" />
          </div>
        )}

        {rendered && (
          <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: "14px" }}>
            <div
              style={{
                padding: "16px",
                borderRadius: "var(--radius-card)",
                backgroundColor: "#ffffff",
                border: "1px solid var(--border-default)",
              }}
            >
              <img
                src={rendered.partDataUrls[partIdx]}
                alt={`QR frame ${String(partIdx + 1)} of ${String(rendered.parts.length)}`}
                width={260}
                height={260}
                style={{ display: "block" }}
              />
            </div>

            <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
              {rendered.parts.map((_p, idx) => (
                <Button
                  key={idx}
                  size="sm"
                  icon={<QrCode size={13} />}
                  variant={idx === partIdx ? "primary" : "secondary"}
                  onClick={() => setPartIdx(idx)}
                >
                  Frame {String(idx + 1)} / {String(rendered.parts.length)}
                </Button>
              ))}
            </div>
          </div>
        )}
      </div>
    </Modal>
  );
}
