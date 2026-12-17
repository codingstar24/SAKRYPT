# Honest Security Limitations & Unaudited Notice

> **Important:** SAKRYPT (`Project 1179`, Profile `PQ1`, v1.0.0) is **experimental software** that has **not yet undergone an independent third-party cryptographic security audit**. Do not claim absolute security or deploy as sole protection for life-safety secrets without defense-in-depth backups.

## What SAKRYPT Does Not Protect Against

1. **Active OS Malware / Keyloggers / Admin Compromise:** If your Windows account is infected with spyware or screen/memory capture tools, attackers can observe passphrases as typed, extract unlocked vault CEKs (`VaultSummary.locked == false`), or tamper with plaintext files before encryption or after decryption.
2. **Original Plaintext Left on Disk:** Encrypting `document.pdf` creates `document.pdf.sak`. Secure erasure of the original plaintext file from SSD wear-leveling blocks or Windows Shadow Copies (`VSS`) is **not** guaranteed by file deletion on modern NVMe/QLC SSDs — enable full-disk encryption (BitLocker / VeraCrypt) on your Windows OS volume if physical disk seizure is in your threat model.
3. **DPAPI Host Binding (`Standard` vs `Portable`):** Private keys protected only by Windows DPAPI (`CryptProtectData`) are tied to your current Windows user SID + domain/machine credentials. Reinstalling Windows, deleting your Windows profile, or copying `./sakrypt-data/keys/` onto a different Windows PC **cannot decrypt DPAPI key blobs** unless you exported a **Key Guardian `.sakkey` backup** protected by an independent backup passphrase or recovery recipient.
4. **Side-Channel Metadata Outside Containers:** File sizes (unless padded with Privacy Mode padding buckets), timestamps of NTFS container creation, outer OS filenames, and physical transfer timing remain observable to anyone with disk access.
5. **Lattice Hardness Assumptions:** `ML-KEM-1024` and `ML-DSA-87` follow NIST FIPS 203/204 standards, whose security rests on Module-LWE and Module-SIS hardness assumptions. Future breakthroughs in classical or quantum cryptanalysis could alter security margins.
