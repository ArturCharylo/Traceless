use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::error::ProtocolError;
use crate::packet::{
    InnerPayload, OuterEnvelope, MAX_PAYLOAD_SIZE, PADDING_BLOCK_SIZE, PROTOCOL_VERSION,
};

const MAILBOX_DOMAIN: &[u8] = b"traceless-mailbox-v1";
const SIGNATURE_DOMAIN: &[u8] = b"traceless-sig-v1";
const KDF_INFO_PREFIX: &[u8] = b"traceless-envelope-v1";

/// Long-term user identity backed by Ed25519.
/// `SigningKey` implements `ZeroizeOnDrop` when the `zeroize` feature is enabled.
pub struct IdentityKeyPair {
    signing_key: SigningKey,
}

impl IdentityKeyPair {
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self { signing_key }
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(bytes),
        }
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn mailbox_id(&self) -> [u8; 32] {
        derive_mailbox_id(&self.public_key_bytes())
    }
}

/// Medium-term X25519 key pair used by recipients to decrypt incoming envelopes.
/// `StaticSecret` implements `ZeroizeOnDrop` when the `zeroize` feature is enabled.
pub struct PreKeyPair {
    secret: StaticSecret,
}

impl PreKeyPair {
    pub fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        Self { secret }
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self {
            secret: StaticSecret::from(bytes),
        }
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        X25519PublicKey::from(&self.secret).to_bytes()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptedMessage {
    pub sender_identity_pub: [u8; 32],
    pub timestamp: u64,
    pub plaintext: Vec<u8>,
}

/// Derives a deterministic 32-byte relay mailbox identifier from an Ed25519 public key.
pub fn derive_mailbox_id(identity_pub: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(MAILBOX_DOMAIN);
    hasher.update(identity_pub);
    let result = hasher.finalize(); 
    result.into()
}

/// Builds the canonical byte transcript signed by Ed25519.
/// Including `recipient_mailbox_id` prevents surreptitious forwarding attacks.
fn build_signature_transcript(
    recipient_mailbox_id: &[u8; 32],
    timestamp: u64,
    plaintext: &[u8],
) -> Vec<u8> {
    let mut transcript = Vec::new();
    transcript.extend_from_slice(SIGNATURE_DOMAIN);
    transcript.extend_from_slice(recipient_mailbox_id);
    transcript.extend_from_slice(&timestamp.to_be_bytes());
    transcript.extend_from_slice(&((plaintext.len() as u64).to_be_bytes()));
    transcript.extend_from_slice(plaintext);
    transcript
}

/// Derives a 32-byte AES-256-GCM key using HKDF-SHA256 bound to both X25519 public keys.
fn derive_message_key(
    shared_secret: &[u8; 32],
    ephemeral_pub: &[u8; 32],
    recipient_prekey_pub: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, ProtocolError> {
    let hk = Hkdf::<Sha256>::new(None, shared_secret);
    let mut info = Vec::new();
    info.extend_from_slice(KDF_INFO_PREFIX);
    info.extend_from_slice(ephemeral_pub);
    info.extend_from_slice(recipient_prekey_pub);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(&info, key.as_mut())
        .map_err(|_| ProtocolError::KeyDerivation)?;
    Ok(key)
}

/// Frames and pads serialized payload bytes to a multiple of `PADDING_BLOCK_SIZE`.
/// Layout: `[len: u32 BE][data][random padding bytes]`.
pub fn pad_payload(data: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    if data.len() > MAX_PAYLOAD_SIZE {
        return Err(ProtocolError::PayloadTooLarge);
    }
    let total = 4 + data.len();
    let padded_len = total.div_ceil(PADDING_BLOCK_SIZE).max(1) * PADDING_BLOCK_SIZE;
    let mut result = Vec::with_capacity(padded_len);
    result.extend_from_slice(&(data.len() as u32).to_be_bytes());
    result.extend_from_slice(data);
    result.resize(padded_len, 0);
    OsRng.fill_bytes(&mut result[4 + data.len()..]);
    Ok(result)
}

/// Validates framing and strips random padding, returning a slice of the original serialized bytes.
pub fn unpad_payload(padded: &[u8]) -> Result<&[u8], ProtocolError> {
    if padded.len() < 4 || padded.len() % PADDING_BLOCK_SIZE != 0 {
        return Err(ProtocolError::InvalidPadding);
    }
    let len = u32::from_be_bytes(padded[..4].try_into().unwrap()) as usize;
    if len > MAX_PAYLOAD_SIZE || 4 + len > padded.len() {
        return Err(ProtocolError::InvalidPadding);
    }
    Ok(&padded[4..4 + len])
}

/// Encrypts and signs a message into a Sealed Sender `OuterEnvelope`.
pub fn seal_message(
    sender_identity: &IdentityKeyPair,
    recipient_identity_pub: &[u8; 32],
    recipient_prekey_pub: &[u8; 32],
    timestamp: u64,
    plaintext: &[u8],
) -> Result<OuterEnvelope, ProtocolError> {
    // TODO:
    // 1. Compute `recipient_mailbox_id = derive_mailbox_id(recipient_identity_pub)`.
    // 2. Build transcript via `build_signature_transcript` and sign with `sender_identity.signing_key.sign(...)`.
    // 3. Construct `InnerPayload` and serialize it with `bincode` (map error to `ProtocolError::Serialization`).
    // 4. Pad the serialized bytes using `pad_payload` (wrap in `Zeroizing::new(...)` so plaintext bytes are wiped on drop).
    // 5. Generate `ephemeral_secret = EphemeralSecret::random_from_rng(OsRng)` and its `ephemeral_pub`.
    // 6. Compute `shared_secret = ephemeral_secret.diffie_hellman(&X25519PublicKey::from(*recipient_prekey_pub))`.
    // 7. Derive AES key via `derive_message_key(shared_secret.as_bytes(), &ephemeral_pub, recipient_prekey_pub)?`.
    // 8. Generate a random 12-byte nonce using `OsRng.fill_bytes(&mut nonce_bytes)`.
    // 9. Build an `OuterEnvelope` (initially with empty `ciphertext`) to compute `aad = envelope.aad_bytes()`.
    // 10. Encrypt using `Aes256Gcm::new_from_slice(key.as_ref())` with `Payload { msg: &padded, aad: &aad }`.
    // 11. Put resulting `ciphertext` into `envelope` and return `Ok(envelope)`.
    todo!()
}

/// Decrypts an `OuterEnvelope`, strips padding, and strictly verifies the sender's Ed25519 signature.
pub fn open_message(
    recipient_identity: &IdentityKeyPair,
    recipient_prekey: &PreKeyPair,
    envelope: &OuterEnvelope,
) -> Result<DecryptedMessage, ProtocolError> {
    // TODO:
    // 1. Verify `envelope.version == PROTOCOL_VERSION`, else `UnsupportedVersion`.
    // 2. Verify `envelope.recipient_mailbox_id == recipient_identity.mailbox_id()`, else `Decryption`.
    // 3. Compute `shared_secret = recipient_prekey.secret.diffie_hellman(&X25519PublicKey::from(envelope.ephemeral_public_key))`.
    // 4. Derive AES key using `derive_message_key(shared_secret.as_bytes(), &envelope.ephemeral_public_key, &recipient_prekey.public_key_bytes())?`.
    // 5. Decrypt `envelope.ciphertext` using `Nonce::from(envelope.nonce)` and `aad = envelope.aad_bytes()`.
    //    Wrap decrypted bytes in `Zeroizing::new(...)`.
    // 6. Strip padding via `unpad_payload`.
    // 7. Deserialize `InnerPayload` via `bincode`.
    // 8. Reconstruct `VerifyingKey::from_bytes(&inner.sender_identity_pub)` (map error to `InvalidKey`).
    // 9. Build transcript with `recipient_identity.mailbox_id()`, `inner.timestamp`, `&inner.plaintext`.
    // 10. Call `verifying_key.verify_strict(&transcript, &Signature::from_bytes(&inner.signature))`
    //     and map failure to `ProtocolError::InvalidSignature`.
    // 11. Return `Ok(DecryptedMessage { ... })`.
    todo!()
}