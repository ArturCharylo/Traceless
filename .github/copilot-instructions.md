# Project Instructions: Secure E2EE Messenger

## Architecture
- Monorepo using a Rust Cargo Workspace: `shared-protocol` (crypto and packet formats), `relay-server` (zero-knowledge WebSocket relay), and `desktop-client` (Tauri v2, React, and TypeScript).
- Strict separation of concerns: all cryptography, key storage, and SQLite access live exclusively in Rust (`shared-protocol` and `desktop-client/src-tauri`). The React frontend never receives private keys or raw cryptographic secrets.

## Cryptography & Security Rules
- Always derive symmetric AEAD keys from X25519 shared secrets using HKDF-SHA256 with domain separation; never use raw ECDH output as an encryption key.
- Generate a fresh cryptographically secure random nonce (`OsRng`) for every encrypted message. Never hardcode or reuse nonces.
- Derive `Zeroize` / `ZeroizeOnDrop` on all structs holding private keys, shared secrets, or derived message keys.
- Preserve Sealed Sender privacy: `OuterEnvelope` must expose only protocol version, recipient `mailbox_id`, sender ephemeral public key, nonce, and ciphertext. Never include sender identity in plaintext metadata.
- Pad `InnerPayload` to fixed block sizes before encryption to mitigate message length analysis.

## Rust Guidelines
- Use `thiserror` for library errors and avoid `.unwrap()` / `.expect()` in non-test code.
- Prefer async Tokio primitives in `relay-server` and `desktop-client/src-tauri/src/network.rs`.
- Write unit tests for both happy paths and failure cases (tampered ciphertext, invalid Ed25519 signature, wrong key).

## Frontend Guidelines (Tauri v2 + React + TS)
- Use Tauri v2 APIs only (`@tauri-apps/api/core`). Never import deprecated Tauri v1 paths.
- Keep all Tauri `invoke()` calls centralized inside `desktop-client/src/services/`.
- Styling must use classic CSS in dedicated `.css` files with CSS custom properties (`:root`). Never use inline styles (`style={{ ... }}`), Tailwind, or third-party CSS frameworks.

## General Conventions
- All code comments, docstrings, commit messages, and identifiers must be in English.
