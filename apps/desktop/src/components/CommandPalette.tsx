import { useEffect, useMemo, useRef, useState, type ReactElement } from "react";
import { useNavigate } from "react-router-dom";
import {
  Atom,
  BookOpen,
  FileCheck2,
  Fingerprint,
  KeyRound,
  LayoutDashboard,
  Lock,
  Moon,
  Search,
  Settings,
  ShieldCheck,
  Sun,
  Unlock,
  Users,
  Vault,
} from "lucide-react";
import { useAppStore } from "@/stores/appStore";
import { useThemeStore } from "@/stores/themeStore";
import { useToastStore } from "@/stores/toastStore";
import { lockAllVaultsCommand } from "@/services/tauri";
import { cx } from "@/utils/cx";
import styles from "./CommandPalette.module.css";

interface PaletteCommand {
  id: string;
  label: string;
  category: string;
  keywords: string;
  shortcut?: string;
  icon: ReactElement;
  run: () => void;
}

function CommandPaletteDialog() {
  const setOpen = useAppStore((s) => s.setCommandPaletteOpen);
  const openDocs = useAppStore((s) => s.openDocs);
  const markVaultsLocked = useAppStore((s) => s.markVaultsLocked);
  const setThemeMode = useThemeStore((s) => s.setMode);
  const resolvedTheme = useThemeStore((s) => s.resolved);
  const pushToast = useToastStore((s) => s.push);
  const navigate = useNavigate();

  const [query, setQuery] = useState("");
  const [selectedIdx, setSelectedIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  const commands = useMemo<PaletteCommand[]>(() => {
    const go = (path: string) => {
      navigate(path);
      setOpen(false);
    };
    return [
      {
        id: "nav-overview",
        label: "Go to Overview",
        category: "Navigation",
        keywords: "dashboard home summary",
        icon: <LayoutDashboard size={16} strokeWidth={1.6} />,
        run: () => go("/"),
      },
      {
        id: "nav-sak-id",
        label: "Go to SAK ID (Identities)",
        category: "Navigation",
        keywords: "identity keys ml-kem ml-dsa fingerprint",
        icon: <Fingerprint size={16} strokeWidth={1.6} />,
        run: () => go("/sak-id"),
      },
      {
        id: "nav-encrypt",
        label: "Encrypt Files or Folders",
        category: "Actions",
        keywords: "protect sak package share",
        shortcut: "Ctrl+E",
        icon: <Lock size={16} strokeWidth={1.6} />,
        run: () => go("/encrypt"),
      },
      {
        id: "nav-decrypt",
        label: "Decrypt a .sak Package",
        category: "Actions",
        keywords: "open extract verify package",
        shortcut: "Ctrl+D",
        icon: <Unlock size={16} strokeWidth={1.6} />,
        run: () => go("/decrypt"),
      },
      {
        id: "nav-vaults",
        label: "Go to Secure Vaults",
        category: "Navigation",
        keywords: "sakvault container private storage",
        icon: <Vault size={16} strokeWidth={1.6} />,
        run: () => go("/vaults"),
      },
      {
        id: "nav-recipients",
        label: "Go to Recipients",
        category: "Navigation",
        keywords: "contacts public keys verify sakpub",
        icon: <Users size={16} strokeWidth={1.6} />,
        run: () => go("/recipients"),
      },
      {
        id: "nav-guardian",
        label: "Go to Key Guardian",
        category: "Navigation",
        keywords: "backup recovery kit sakkey",
        icon: <KeyRound size={16} strokeWidth={1.6} />,
        run: () => go("/key-guardian"),
      },
      {
        id: "nav-signatures",
        label: "Go to Signatures",
        category: "Navigation",
        keywords: "sign verify saksig ml-dsa",
        icon: <FileCheck2 size={16} strokeWidth={1.6} />,
        run: () => go("/signatures"),
      },
      {
        id: "nav-audit",
        label: "Go to Security Audit",
        category: "Navigation",
        keywords: "threat model limitations status",
        icon: <ShieldCheck size={16} strokeWidth={1.6} />,
        run: () => go("/security-audit"),
      },
      {
        id: "nav-lab",
        label: "Open Lattice Laboratory",
        category: "Navigation",
        keywords: "lwe module-lwe visualization benchmark research",
        icon: <Atom size={16} strokeWidth={1.6} />,
        run: () => go("/lattice-lab"),
      },
      {
        id: "nav-settings",
        label: "Open Settings",
        category: "Navigation",
        keywords: "theme preferences chunk size argon2 offline updates",
        icon: <Settings size={16} strokeWidth={1.6} />,
        run: () => go("/settings"),
      },
      {
        id: "act-lock-all",
        label: "Lock All Vaults",
        category: "Security",
        keywords: "lock vault clear plaintext",
        shortcut: "Ctrl+L",
        icon: <Lock size={16} strokeWidth={1.6} />,
        run: () => {
          void lockAllVaultsCommand();
          markVaultsLocked();
          setOpen(false);
          pushToast({
            tone: "info",
            title: "All vaults locked",
            description: "Active vault keys cleared from session state.",
          });
        },
      },
      {
        id: "act-toggle-theme",
        label:
          resolvedTheme === "dark" ? "Switch to Daylight (Light Theme)" : "Switch to Graphite Night (Dark Theme)",
        category: "Appearance",
        keywords: "theme dark light daylight graphite",
        icon:
          resolvedTheme === "dark" ? (
            <Sun size={16} strokeWidth={1.6} />
          ) : (
            <Moon size={16} strokeWidth={1.6} />
          ),
        run: () => {
          setThemeMode(resolvedTheme === "dark" ? "light" : "dark");
          setOpen(false);
        },
      },
      {
        id: "act-docs",
        label: "Open Offline Cryptography Guide",
        category: "Documentation",
        keywords: "help docs pq1 profile security limitations",
        icon: <BookOpen size={16} strokeWidth={1.6} />,
        run: () => {
          setOpen(false);
          openDocs("pq1-profile");
        },
      },
    ];
  }, [markVaultsLocked, navigate, openDocs, pushToast, resolvedTheme, setOpen, setThemeMode]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return commands;
    return commands.filter(
      (c) =>
        c.label.toLowerCase().includes(q) ||
        c.category.toLowerCase().includes(q) ||
        c.keywords.toLowerCase().includes(q),
    );
  }, [commands, query]);

  useEffect(() => {
    const raf = requestAnimationFrame(() => inputRef.current?.focus());
    return () => cancelAnimationFrame(raf);
  }, []);

  return (
    <div
      className={styles.backdrop}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) setOpen(false);
      }}
    >
      <div
        className={styles.panel}
        role="dialog"
        aria-modal="true"
        aria-label="Command Palette"
        onKeyDown={(e) => {
          if (e.key === "Escape") {
            e.preventDefault();
            setOpen(false);
          } else if (e.key === "ArrowDown") {
            e.preventDefault();
            setSelectedIdx((i) => Math.min(Math.max(0, filtered.length - 1), i + 1));
          } else if (e.key === "ArrowUp") {
            e.preventDefault();
            setSelectedIdx((i) => Math.max(0, i - 1));
          } else if (e.key === "Enter") {
            e.preventDefault();
            filtered[selectedIdx]?.run();
          }
        }}
      >
        <div className={styles.searchRow}>
          <Search size={16} strokeWidth={1.6} className={styles.searchIcon} aria-hidden="true" />
          <input
            ref={inputRef}
            type="text"
            className={styles.input}
            placeholder="Search commands, screens, or actions…"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setSelectedIdx(0);
            }}
            aria-label="Search commands"
          />
          <kbd className={styles.kbd}>Esc</kbd>
        </div>
        <div className={styles.list} role="listbox">
          {filtered.length === 0 ? (
            <div className={styles.empty}>No matching actions found.</div>
          ) : (
            filtered.map((cmd, idx) => {
              const active = idx === selectedIdx;
              return (
                <button
                  key={cmd.id}
                  type="button"
                  role="option"
                  aria-selected={active}
                  className={cx(styles.item, active && styles.itemActive)}
                  onMouseEnter={() => setSelectedIdx(idx)}
                  onClick={() => cmd.run()}
                >
                  <div className={styles.itemLeft}>
                    <span className={styles.itemIcon}>{cmd.icon}</span>
                    <div>
                      <div className={styles.itemTitle}>{cmd.label}</div>
                      <div className={styles.itemSub}>{cmd.category}</div>
                    </div>
                  </div>
                  {cmd.shortcut && <kbd className={styles.kbd}>{cmd.shortcut}</kbd>}
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}

export function CommandPalette() {
  const open = useAppStore((s) => s.commandPaletteOpen);
  if (!open) return null;
  return <CommandPaletteDialog />;
}
