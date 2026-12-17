import { lazy, Suspense } from "react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { Card, Skeleton } from "@/components";
import { AppShell } from "@/layouts/AppShell";
import { DecryptPage } from "@/pages/DecryptPage";
import { EncryptPage } from "@/pages/EncryptPage";
import { KeyGuardianPage } from "@/pages/KeyGuardianPage";
import { OverviewPage } from "@/pages/OverviewPage";
import { RecipientsPage } from "@/pages/RecipientsPage";
import { SakIdPage } from "@/pages/SakIdPage";
import { SecurityAuditPage } from "@/pages/SecurityAuditPage";
import { SettingsPage } from "@/pages/SettingsPage";
import { SignaturesPage } from "@/pages/SignaturesPage";
import { VaultsPage } from "@/pages/VaultsPage";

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
        <Route path="/vaults" element={<VaultsPage />} />
        <Route path="/recipients" element={<RecipientsPage />} />
        <Route path="/key-guardian" element={<KeyGuardianPage />} />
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
