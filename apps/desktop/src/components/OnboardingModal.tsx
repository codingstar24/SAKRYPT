import { useState } from "react";
import { Fingerprint, KeyRound, Moon, ShieldCheck, Sun, WifiOff } from "lucide-react";
import type { ThemeMode } from "@sakrypt/shared";
import { Badge, Banner, Button, Input, Modal, PasswordStrengthMeter, SegmentedControl } from "@/components";
import { createIdentity, DEFAULT_APP_SETTINGS, saveAppSettings } from "@/services/tauri";
import { useAppStore } from "@/stores/appStore";
import { useIdentityStore } from "@/stores/identityStore";
import { useThemeStore } from "@/stores/themeStore";
import { useToastStore } from "@/stores/toastStore";

export function OnboardingModal() {
  const onboardingOpen = useAppStore((s) => s.onboardingOpen);
  const setOnboardingOpen = useAppStore((s) => s.setOnboardingOpen);
  const settings = useAppStore((s) => s.settings);
  const setSettings = useAppStore((s) => s.setSettings);
  const identities = useIdentityStore((s) => s.identities);
  const refreshAll = useIdentityStore((s) => s.refreshAll);
  const setActiveIdentityId = useIdentityStore((s) => s.setActiveIdentityId);
  const themeMode = useThemeStore((s) => s.mode);
  const setThemeMode = useThemeStore((s) => s.setMode);
  const pushToast = useToastStore((s) => s.push);

  const [step, setStep] = useState(1);
  const [name, setName] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [creating, setCreating] = useState(false);

  if (!onboardingOpen) return null;

  const completeOnboarding = async (overrideTheme?: ThemeMode) => {
    const base = settings ?? DEFAULT_APP_SETTINGS;
    const nextSettings = {
      ...base,
      theme: overrideTheme ?? themeMode,
      onboardingCompleted: true,
    };
    const saved = await saveAppSettings(nextSettings);
    setSettings(saved);
    setOnboardingOpen(false);
    setStep(1);
  };

  const handleCreateFirstId = async () => {
    const trimmed = name.trim();
    if (!trimmed) {
      pushToast({ tone: "warning", title: "Enter an identity name or click Skip" });
      return;
    }
    setCreating(true);
    try {
      const created = await createIdentity(
        trimmed,
        "Created during onboarding",
        passphrase.trim() ? passphrase.trim() : null,
      );
      setActiveIdentityId(created.id);
      await refreshAll();
      pushToast({
        tone: "success",
        title: "First SAK ID created",
        description: created.shortFingerprint,
      });
      setStep(3);
    } catch (err) {
      pushToast({
        tone: "error",
        title: "Could not create SAK ID",
        description: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setCreating(false);
    }
  };

  return (
    <Modal
      open={onboardingOpen}
      onClose={() => {
        void completeOnboarding();
      }}
      title="Welcome to SAKRYPT"
      description={`Step ${String(step)} of 4 · Post-Quantum Offline Workspace`}
      size="md"
    >
      <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
        {step === 1 && (
          <>
            <Banner tone="info" title="100% Local. Zero Network Requests.">
              SAKRYPT performs all post-quantum cryptography (`ML-KEM-1024`, `ML-DSA-87`, `XChaCha20-Poly1305`, `Argon2id`) locally on your CPU and protects private keys with Windows DPAPI.
            </Banner>
            <Banner tone="warning" title="Experimental Notice">
              SAKRYPT (`PQ1`) uses audited Rust cryptographic primitives composed into custom formats that have not yet undergone an independent third-party security audit.
            </Banner>
            <div style={{ display: "flex", justifyContent: "space-between" }}>
              <Button variant="ghost" onClick={() => void completeOnboarding()}>
                Skip Tour
              </Button>
              <Button variant="primary" icon={<WifiOff size={15} />} onClick={() => setStep(2)}>
                Next: Create SAK ID
              </Button>
            </div>
          </>
        )}

        {step === 2 && (
          <>
            {identities.length > 0 ? (
              <Banner tone="success" title="You already have a local SAK ID">
                {identities[0]?.name} ({identities[0]?.shortFingerprint}) is ready.
              </Banner>
            ) : (
              <>
                <Input
                  label="SAK ID Display Name"
                  placeholder="e.g., Personal Workstation"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
                <Input
                  label="Optional Secondary Passphrase"
                  type="password"
                  placeholder="Extra Argon2id wrap over Windows DPAPI"
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                />
                {passphrase.length > 0 && <PasswordStrengthMeter password={passphrase} />}
              </>
            )}
            <div style={{ display: "flex", justifyContent: "space-between", gap: "8px" }}>
              <Button variant="ghost" onClick={() => setStep(3)}>
                Skip Step
              </Button>
              {identities.length > 0 ? (
                <Button variant="primary" onClick={() => setStep(3)}>
                  Continue
                </Button>
              ) : (
                <Button
                  variant="primary"
                  loading={creating}
                  icon={<Fingerprint size={15} />}
                  onClick={() => void handleCreateFirstId()}
                >
                  Generate SAK ID
                </Button>
              )}
            </div>
          </>
        )}

        {step === 3 && (
          <>
            <div style={{ display: "flex", alignItems: "flex-start", gap: "12px" }}>
              <KeyRound size={24} style={{ color: "var(--warning)", flexShrink: 0, marginTop: "2px" }} />
              <div>
                <div style={{ fontWeight: 600 }}>Back Up Before Relying on DPAPI</div>
                <p className="text-caption" style={{ marginTop: "4px" }}>
                  Windows DPAPI protects private keys on this account, meaning wiping Windows or switching accounts will lose unbacked-up keys. Use <strong>Key Guardian</strong> (available in the sidebar) to export an encrypted <span className="mono">.sakkey</span> archive onto offline media.
                </p>
              </div>
            </div>
            <div style={{ display: "flex", justifyContent: "space-between" }}>
              <Button variant="ghost" onClick={() => setStep(2)}>
                Back
              </Button>
              <Button variant="primary" onClick={() => setStep(4)}>
                Next: Theme
              </Button>
            </div>
          </>
        )}

        {step === 4 && (
          <>
            <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
              <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                <ShieldCheck size={18} style={{ color: "var(--success)" }} />
                <span style={{ fontWeight: 600 }}>Pick your default surface theme</span>
              </div>
              <SegmentedControl<ThemeMode>
                ariaLabel="Choose default theme"
                value={themeMode}
                onChange={(mode) => setThemeMode(mode)}
                options={[
                  { value: "dark", label: "Graphite Night", icon: <Moon size={14} /> },
                  { value: "light", label: "Daylight", icon: <Sun size={14} /> },
                ]}
              />
              <Badge tone="neutral">You can switch themes or re-run this tour anytime in Settings.</Badge>
            </div>
            <div style={{ display: "flex", justifyContent: "space-between" }}>
              <Button variant="ghost" onClick={() => setStep(3)}>
                Back
              </Button>
              <Button variant="primary" onClick={() => void completeOnboarding()}>
                Launch SAKRYPT
              </Button>
            </div>
          </>
        )}
      </div>
    </Modal>
  );
}
