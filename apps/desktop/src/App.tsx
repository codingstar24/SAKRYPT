import { lazy, Suspense } from "react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { KeyRound, Vault } from "lucide-react";
import { Card, Skeleton } from "@/components";
import { AppShell } from "@/layouts/AppShell";
import { DecryptPage } from "@/pages/DecryptPage";
import { EncryptPage } from "@/pages/EncryptPage";
import { ModuleViewPage } from "@/pages/ModuleViewPage";
import { OverviewPage } from "@/pages/OverviewPage";
import { RecipientsPage } from "@/pages/RecipientsPage";
import { SakIdPage } from "@/pages/SakIdPage";
import { SecurityAuditPage } from "@/pages/SecurityAuditPage";
import { SettingsPage } from "@/pages/SettingsPage";
import { SignaturesPage } from "@/pages/SignaturesPage";

const LatticeLabPage = lazy(() => import("@/pages/LatticeLabPage"));

function LabLoadingFallback() {
  return (
    <Card title="Loading Lattice Laboratory" subtitle="Initializing Canvas 2D projection">
      <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
        <Skeleton height="24px" width="40%" />
        <Skeleton height="260px" />
      </div>
    </Card>
  );
}

export function AppRoutes() {
  return (
    <AppShell>
      <Routes>
        <Route path="/" element={<OverviewPage />} />
        <Route path="/sak-id" element={<SakIdPage />} />
        <Route path="/encrypt" element={<EncryptPage />} />
        <Route path="/decrypt" element={<DecryptPage />} />
        <Route
          path="/vaults"
          element={
            <ModuleViewPage
              title="Vaults"
              description="Single-file .sakvault containers with Argon2id key wrapping, crash-safe journaling, and auto-lock."
              milestoneLabel="Phase 6"
              icon={<Vault size={24} strokeWidth={1.6} />}
              emptyTitle="Secure Vaults arrive in Phase 6"
              emptyDescription="Encrypted local vaults with inactivity auto-lock and Ctrl+L instant lock are scheduled for Phase 6."
            />
          }
        />
        <Route path="/recipients" element={<RecipientsPage />} />
        <Route
          path="/key-guardian"
          element={
            <ModuleViewPage
              title="Key Guardian"
              description="Encrypted .sakkey backups, printable offline recovery kits, and backup staleness tracking."
              milestoneLabel="Phase 6"
              icon={<KeyRound size={24} strokeWidth={1.6} />}
              emptyTitle="Key Guardian arrives in Phase 6"
              emptyDescription="Export encrypted identity backups and printable recovery kits so you can restore keys on an air-gapped machine."
            />
          }
        />
        <Route path="/signatures" element={<SignaturesPage />} />
        <Route path="/security-audit" element={<SecurityAuditPage />} />
        <Route
          path="/lattice-lab"
          element={
            <Suspense fallback={<LabLoadingFallback />}>
              <LatticeLabPage />
            </Suspense>
          }
        />
        <Route path="/settings" element={<SettingsPage />} />
      </Routes>
    </AppShell>
  );
}

export function App() {
  return (
    <MemoryRouter
      future={{
        v7_startTransition: true,
        v7_relativeSplatPath: true,
      }}
    >
      <AppRoutes />
    </MemoryRouter>
  );
}

export default App;
