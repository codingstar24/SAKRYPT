import type { DocTopicId } from "@/stores/appStore";

export interface OfflineDocArticle {
  id: DocTopicId;
  title: string;
  summary: string;
  sections: Array<{ heading: string; body: string }>;
}

export const OFFLINE_DOCS: Record<DocTopicId, OfflineDocArticle> = {
  philosophy: {
    id: "philosophy",
    title: "Your files. Your keys. Your control.",
    summary:
      "SAKRYPT is an offline-first Windows desktop cryptography suite built so two disconnected machines can exchange encrypted data safely using physical media.",
    sections: [
      {
        heading: "Zero internet dependency",
        body: "No online accounts, no activation servers, no remote key directories, and no telemetry. Every font, icon, script, and documentation guide is bundled inside the application.",
      },
      {
        heading: "What SAKRYPT is not",
        body: "SAKRYPT is not a messaging platform, cloud sync provider, or generic ZIP utility. It is a local cryptographic environment focused on authenticated encryption, post-quantum key exchange, and isolated local vaults.",
      },
    ],
  },
  "pq1-profile": {
    id: "pq1-profile",
    title: "Cryptographic Profile PQ1",
    summary:
      "Production cryptography uses standardized, non-experimental algorithms pinned under versioned profile identifier PQ1.",
    sections: [
      {
        heading: "Primitives in PQ1",
        body: "ML-KEM-1024 (FIPS 203) establishes recipient shared secrets; ML-DSA-87 (FIPS 204) signs packages and files; XChaCha20-Poly1305 secretstream encrypts file chunks; HKDF-SHA-256 and AES-256-KW protect each per-package Content Encryption Key (CEK).",
      },
      {
        heading: "No silent downgrades",
        body: "Unknown format versions or unrecognized profiles produce a hard error. SAKRYPT never negotiates or falls back to weaker algorithms automatically.",
      },
    ],
  },
  fingerprints: {
    id: "fingerprints",
    title: "Fingerprints & Identity Trust",
    summary:
      "Importing a public identity proves you received a key bundle — never that the person you expect actually owns it.",
    sections: [
      {
        heading: "Two separate keypairs per SAK ID",
        body: "Each SAK ID separates encryption (ML-KEM-1024) from signing (ML-DSA-87). Its fingerprint is the SHA-256 digest of the canonical public bundle.",
      },
      {
        heading: "Explicit verification",
        body: "Newly imported identities begin in an Unverified (amber) state. Compare all 64 hexadecimal characters out-of-band (in person, phone, or printed card) before marking an identity Verified (green).",
      },
    ],
  },
  argon2id: {
    id: "argon2id",
    title: "Argon2id Password Protection",
    summary:
      "When encrypting by password or unlocking a vault, SAKRYPT uses memory-hard Argon2id with a fresh 16-byte random salt.",
    sections: [
      {
        heading: "Key wrapping, never raw passwords",
        body: "Argon2id derives a Key Encryption Key (KEK) which wraps a fresh random 256-bit CEK via AES-256-KW. The Standard preset defaults to 256 MiB memory, 3 iterations, and 2 lanes.",
      },
      {
        heading: "Offline guessing risk",
        body: "An attacker holding an encrypted .sak or .sakvault file can guess passwords offline without app rate limits. Always use long, unique passphrases.",
      },
    ],
  },
  "privacy-mode": {
    id: "privacy-mode",
    title: "Privacy Mode & Size Padding",
    summary:
      "Baseline encryption always hides filenames and directory trees inside the encrypted manifest. Privacy Mode goes further.",
    sections: [
      {
        heading: "Additional protections",
        body: "Privacy Mode replaces recipient labels with opaque HKDF-derived identifiers, minimizes outer header metadata, uses generic outer filenames (package-YYYYMMDD.sak), and rounds ciphertext to configurable size buckets.",
      },
      {
        heading: "Honest limits",
        body: "Padding is best-effort. Total package size ranges, file transfer timestamps, and physical transport patterns can still reveal metadata to an observer.",
      },
    ],
  },
  "offline-guarantee": {
    id: "offline-guarantee",
    title: "Complete Offline Operation",
    summary:
      "SAKRYPT enforces zero network calls via Content Security Policy, static lint gates, and local-only OS primitives.",
    sections: [
      {
        heading: "Offline signed updates",
        body: "Application updates are distributed as .sakupdate packages obtained out-of-band and verified offline against a pinned ML-DSA-87 update public key with strict anti-downgrade enforcement.",
      },
    ],
  },
  limitations: {
    id: "limitations",
    title: "Honest Security Limitations",
    summary:
      "No software can promise absolute or unbreakable security. Understand the boundaries of the threat model.",
    sections: [
      {
        heading: "Outside SAKRYPT's control",
        body: "SAKRYPT cannot protect against malware or keyloggers on the host OS, compromise of your unlocked Windows session, weak user passwords, unauthorized readers viewing already-decrypted files, or undiscovered implementation bugs.",
      },
      {
        heading: "Key backup discipline",
        body: "Windows DPAPI binds stored private keys to your local Windows user account. Create a Key Guardian backup before migrating machines or reinstalling Windows.",
      },
    ],
  },
};
