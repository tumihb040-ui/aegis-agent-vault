# AEGIS: Post-AI Security Vault for Autonomous Agents

**AEGIS** is an experimental, zero-dependency Python research prototype demonstrating **cryptographically constrained spending vaults for AI agents** paired with **Post-Quantum / Post-AI (PQAI) cryptographic agility**.

> **Important Disclaimer:** This is an unaudited single-node research prototype (`aegis-hybrid-3.2`). **Do NOT use with real money or production funds.** It does not implement P2P networking or distributed consensus.

## Why AEGIS?
As autonomous AI agents begin executing payments, two major risks emerge:
1. **Runaway or Prompt-Injected Agents:** An agent tricked by malicious input may try to drain funds or probe unauthorized addresses.
2. **Cryptographic Obsolescence:** Hardcoding a single signature scheme leaves wallets vulnerable if advances in AI or quantum computing weaken that primitive.

## Core Features
* **Hash-Based One-Time Signatures (`Lamport` + `HMAC`):** Deterministic key derivation from a 32-byte seed with zero elliptic-curve assumptions and strict integer-only accounting.
* **Wabik (Decoy Trap Addresses):** Owners register hashed decoy trap addresses (`SHA3-256`). If a compromised agent attempts to pay a decoy, the vault **freezes instantaneously**.
* **3-Strike Auto-Freeze & Hourly Limits:** Enforces strict per-hour spending caps and destination whitelists; 3 policy violations within an hour automatically lock the vault.
* **Crypto-Agility & Backup Recovery (`recover`):** Supports `LAMPORT-SHA256`, `LAMPORT-SHA3-256`, and `LAMPORT-BLAKE2S` in parallel, with one-time backup key migration if a primary algorithm is retired.
* **AI Canary Immune System (Commit-Reveal):** Researchers submit a hidden commit (`60s` reveal delay) and prove a canary preimage compromise to automatically disable a weakened algorithm and claim a treasury bounty.
* **Tamper-Evident Disk Ledger:** Append-only JSONL log with SHA3 hash-chaining, `fsync`, and full deterministic `_replay()` verification.

## Quick Start (Python 3.10+, Zero External Packages)

Run the automated test suite:
```bash
python -m unittest test_aegis.py -v