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
const AUTH_CHALLENGE_DOMAIN: &[u8] = b"traceless-auth-v1";
const AUTH_TRANSCRIPT_LEN: usize = AUTH_CHALLENGE_DOMAIN.len() + 32;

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
    pub fn sign_auth_challenge(&self, challenge: &[u8; 32]) -> [u8; 64] {
        let transcript = build_auth_transcript(challenge);
        self.signing_key.sign(&transcript).to_bytes()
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
    transcript.extend_from_slice(&(plaintext.len() as u64).to_be_bytes());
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
    if padded.len() < 4 || !padded.len().is_multiple_of(PADDING_BLOCK_SIZE) {
        return Err(ProtocolError::InvalidPadding);
    }
    let len_bytes: [u8; 4] = padded[..4]
        .try_into()
        .map_err(|_| ProtocolError::InvalidPadding)?;
    let len = u32::from_be_bytes(len_bytes) as usize;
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
    let recipient_mailbox_id = derive_mailbox_id(recipient_identity_pub);
    let transcript = Zeroizing::new(build_signature_transcript(
        &recipient_mailbox_id,
        timestamp,
        plaintext,
    ));
    let signature = sender_identity.signing_key.sign(&transcript);

    let inner_payload = InnerPayload {
        sender_identity_pub: sender_identity.public_key_bytes(),
        timestamp,
        plaintext: plaintext.to_vec(),
        signature: signature.to_bytes(),
    };

    let inner_payload_bytes = Zeroizing::new(
        bincode::serialize(&inner_payload)
            .map_err(|e| ProtocolError::Serialization(e.to_string()))?,
    );
    let padded = Zeroizing::new(pad_payload(&inner_payload_bytes)?);

    let ephemeral_secret = EphemeralSecret::random_from_rng(OsRng);
    let ephemeral_pub = X25519PublicKey::from(&ephemeral_secret).to_bytes();
    let shared_secret =
        ephemeral_secret.diffie_hellman(&X25519PublicKey::from(*recipient_prekey_pub));
    if !shared_secret.was_contributory() {
        return Err(ProtocolError::InvalidKey);
    }
    let key = derive_message_key(
        shared_secret.as_bytes(),
        &ephemeral_pub,
        recipient_prekey_pub,
    )?;

    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);

    let mut envelope = OuterEnvelope {
        version: PROTOCOL_VERSION,
        recipient_mailbox_id,
        sender_ephemeral_public_key: ephemeral_pub,
        nonce: nonce_bytes,
        ciphertext: Vec::new(),
    };

    let aad = envelope.aad_bytes();
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| ProtocolError::InvalidKey)?;
    let nonce = Nonce::from(nonce_bytes);

    envelope.ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: padded.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| ProtocolError::Encryption)?;

    Ok(envelope)
}

/// Decrypts an `OuterEnvelope`, strips padding, and strictly verifies the sender's Ed25519 signature.
pub fn open_message(
    recipient_identity: &IdentityKeyPair,
    recipient_prekey: &PreKeyPair,
    envelope: &OuterEnvelope,
) -> Result<DecryptedMessage, ProtocolError> {
    if envelope.version != PROTOCOL_VERSION {
        return Err(ProtocolError::UnsupportedVersion(envelope.version));
    }

    let expected_mailbox_id = recipient_identity.mailbox_id();
    if envelope.recipient_mailbox_id != expected_mailbox_id {
        return Err(ProtocolError::Decryption);
    }

    let shared_secret = recipient_prekey
        .secret
        .diffie_hellman(&X25519PublicKey::from(envelope.sender_ephemeral_public_key));
    if !shared_secret.was_contributory() {
        return Err(ProtocolError::InvalidKey);
    }

    let key = derive_message_key(
        shared_secret.as_bytes(),
        &envelope.sender_ephemeral_public_key,
        &recipient_prekey.public_key_bytes(),
    )?;

    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| ProtocolError::InvalidKey)?;
    let nonce = Nonce::from(envelope.nonce);
    let aad = envelope.aad_bytes();

    // Wrap decrypted bytes in Zeroizing so plaintext is wiped from RAM on drop
    let decrypted_padded = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: envelope.ciphertext.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| ProtocolError::Decryption)?,
    );

    let unpadded = unpad_payload(&decrypted_padded)?;
    let mut inner: InnerPayload =
        bincode::deserialize(unpadded).map_err(|e| ProtocolError::Serialization(e.to_string()))?;

    let verifying_key = VerifyingKey::from_bytes(&inner.sender_identity_pub)
        .map_err(|_| ProtocolError::InvalidKey)?;
    let transcript = Zeroizing::new(build_signature_transcript(
        &expected_mailbox_id,
        inner.timestamp,
        &inner.plaintext,
    ));
    let signature = Signature::from_bytes(&inner.signature);

    verifying_key
        .verify_strict(&transcript, &signature)
        .map_err(|_| ProtocolError::InvalidSignature)?;

    Ok(DecryptedMessage {
        sender_identity_pub: inner.sender_identity_pub,
        timestamp: inner.timestamp,
        plaintext: std::mem::take(&mut inner.plaintext),
    })
}

// Builds a domain-separated signing transcript on the stack to prevent
// cross-protocol signature reuse between authentication and messaging.
fn build_auth_transcript(challenge: &[u8; 32]) -> [u8; AUTH_TRANSCRIPT_LEN] {
    let mut transcript = [0u8; AUTH_TRANSCRIPT_LEN];
    transcript[..AUTH_CHALLENGE_DOMAIN.len()].copy_from_slice(AUTH_CHALLENGE_DOMAIN);
    transcript[AUTH_CHALLENGE_DOMAIN.len()..].copy_from_slice(challenge);
    transcript
}

// Verifies a relay authentication response against the claimed Ed25519 public key.
// Uses strict verification to reject malleable signatures and small-order keys.
pub fn verify_auth_challenge(
    identity_pub: &[u8; 32],
    challenge: &[u8; 32],
    signature: &[u8; 64],
) -> Result<(), ProtocolError> {
    let verifying_key =
        VerifyingKey::from_bytes(identity_pub).map_err(|_| ProtocolError::InvalidKey)?;
    let sig = Signature::from_bytes(signature);
    let transcript = build_auth_transcript(challenge);

    verifying_key
        .verify_strict(&transcript, &sig)
        .map_err(|_| ProtocolError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GCM_TAG_LEN: usize = 16;

    /// Helper that builds a validly encrypted OuterEnvelope from an arbitrary InnerPayload.
    /// Useful for testing signature and padding checks past the AES-GCM authentication layer.
    fn encrypt_raw_inner(
        recipient_identity_pub: &[u8; 32],
        recipient_prekey_pub: &[u8; 32],
        inner: &InnerPayload,
    ) -> OuterEnvelope {
        let recipient_mailbox_id = derive_mailbox_id(recipient_identity_pub);
        let serialized = bincode::serialize(inner).expect("serialization should succeed");
        let padded = pad_payload(&serialized).expect("padding should succeed");

        let ephemeral_secret = EphemeralSecret::random_from_rng(OsRng);
        let ephemeral_pub = X25519PublicKey::from(&ephemeral_secret).to_bytes();
        let shared_secret =
            ephemeral_secret.diffie_hellman(&X25519PublicKey::from(*recipient_prekey_pub));
        let key = derive_message_key(
            shared_secret.as_bytes(),
            &ephemeral_pub,
            recipient_prekey_pub,
        )
        .expect("key derivation should succeed");

        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);

        let mut envelope = OuterEnvelope {
            version: PROTOCOL_VERSION,
            recipient_mailbox_id,
            sender_ephemeral_public_key: ephemeral_pub,
            nonce: nonce_bytes,
            ciphertext: Vec::new(),
        };

        let aad = envelope.aad_bytes();
        let cipher = Aes256Gcm::new_from_slice(key.as_ref()).expect("valid AES key");
        envelope.ciphertext = cipher
            .encrypt(
                &Nonce::from(nonce_bytes),
                Payload {
                    msg: padded.as_slice(),
                    aad: &aad,
                },
            )
            .expect("encryption should succeed");

        envelope
    }

    #[test]
    fn seal_and_open_round_trip() {
        let alice_id = IdentityKeyPair::generate();
        let bob_id = IdentityKeyPair::generate();
        let bob_prekey = PreKeyPair::generate();

        let timestamp = 1_765_900_000;
        let message = b"Hello Bob, this is a sealed message.";

        let envelope = seal_message(
            &alice_id,
            &bob_id.public_key_bytes(),
            &bob_prekey.public_key_bytes(),
            timestamp,
            message,
        )
        .expect("sealing should succeed");

        let decrypted =
            open_message(&bob_id, &bob_prekey, &envelope).expect("opening should succeed");

        assert_eq!(decrypted.sender_identity_pub, alice_id.public_key_bytes());
        assert_eq!(decrypted.timestamp, timestamp);
        assert_eq!(decrypted.plaintext, message);
    }

    #[test]
    fn ciphertext_is_padded_to_fixed_blocks() {
        let alice_id = IdentityKeyPair::generate();
        let bob_id = IdentityKeyPair::generate();
        let bob_prekey = PreKeyPair::generate();
        let timestamp = 1_765_900_000;

        let short = seal_message(
            &alice_id,
            &bob_id.public_key_bytes(),
            &bob_prekey.public_key_bytes(),
            timestamp,
            b"hi",
        )
        .expect("sealing short message should succeed");

        let medium_msg = vec![b'a'; 500];
        let medium = seal_message(
            &alice_id,
            &bob_id.public_key_bytes(),
            &bob_prekey.public_key_bytes(),
            timestamp,
            &medium_msg,
        )
        .expect("sealing medium message should succeed");

        let large_msg = vec![b'b'; 1200];
        let large = seal_message(
            &alice_id,
            &bob_id.public_key_bytes(),
            &bob_prekey.public_key_bytes(),
            timestamp,
            &large_msg,
        )
        .expect("sealing large message should succeed");

        assert_eq!(short.ciphertext.len(), PADDING_BLOCK_SIZE + GCM_TAG_LEN);
        assert_eq!(medium.ciphertext.len(), PADDING_BLOCK_SIZE + GCM_TAG_LEN);
        assert_eq!(large.ciphertext.len(), 2 * PADDING_BLOCK_SIZE + GCM_TAG_LEN);
    }

    #[test]
    fn tampered_ciphertext_fails_decryption() {
        let alice_id = IdentityKeyPair::generate();
        let bob_id = IdentityKeyPair::generate();
        let bob_prekey = PreKeyPair::generate();

        let mut envelope = seal_message(
            &alice_id,
            &bob_id.public_key_bytes(),
            &bob_prekey.public_key_bytes(),
            1_765_900_000,
            b"Confidential payload",
        )
        .expect("sealing should succeed");

        envelope.ciphertext[0] ^= 0x01;

        assert_eq!(
            open_message(&bob_id, &bob_prekey, &envelope),
            Err(ProtocolError::Decryption)
        );
    }

    #[test]
    fn tampered_header_and_version_fail() {
        let alice_id = IdentityKeyPair::generate();
        let bob_id = IdentityKeyPair::generate();
        let bob_prekey = PreKeyPair::generate();

        let envelope = seal_message(
            &alice_id,
            &bob_id.public_key_bytes(),
            &bob_prekey.public_key_bytes(),
            1_765_900_000,
            b"Header-authenticated message",
        )
        .expect("sealing should succeed");

        let mut bad_version = envelope.clone();
        bad_version.version = 99;
        assert_eq!(
            open_message(&bob_id, &bob_prekey, &bad_version),
            Err(ProtocolError::UnsupportedVersion(99))
        );

        let mut bad_mailbox = envelope.clone();
        bad_mailbox.recipient_mailbox_id[0] ^= 0x01;
        assert_eq!(
            open_message(&bob_id, &bob_prekey, &bad_mailbox),
            Err(ProtocolError::Decryption)
        );

        let mut bad_ephemeral = envelope.clone();
        bad_ephemeral.sender_ephemeral_public_key[0] ^= 0x01;
        assert_eq!(
            open_message(&bob_id, &bob_prekey, &bad_ephemeral),
            Err(ProtocolError::Decryption)
        );
    }

    #[test]
    fn wrong_recipient_prekey_fails() {
        let alice_id = IdentityKeyPair::generate();
        let bob_id = IdentityKeyPair::generate();
        let bob_prekey = PreKeyPair::generate();
        let wrong_prekey = PreKeyPair::generate();

        let envelope = seal_message(
            &alice_id,
            &bob_id.public_key_bytes(),
            &bob_prekey.public_key_bytes(),
            1_765_900_000,
            b"Wrong prekey test",
        )
        .expect("sealing should succeed");

        assert_eq!(
            open_message(&bob_id, &wrong_prekey, &envelope),
            Err(ProtocolError::Decryption)
        );
    }

    #[test]
    fn low_order_x25519_public_key_is_rejected() {
        let alice_id = IdentityKeyPair::generate();
        let bob_id = IdentityKeyPair::generate();
        let bob_prekey = PreKeyPair::generate();

        let seal_result = seal_message(
            &alice_id,
            &bob_id.public_key_bytes(),
            &[0u8; 32],
            1_765_900_000,
            b"Low order key test",
        );
        assert_eq!(seal_result, Err(ProtocolError::InvalidKey));

        let mut envelope = seal_message(
            &alice_id,
            &bob_id.public_key_bytes(),
            &bob_prekey.public_key_bytes(),
            1_765_900_000,
            b"Low order key test",
        )
        .expect("sealing should succeed");
        envelope.sender_ephemeral_public_key = [0u8; 32];

        assert_eq!(
            open_message(&bob_id, &bob_prekey, &envelope),
            Err(ProtocolError::InvalidKey)
        );
    }

    #[test]
    fn surreptitious_forwarding_and_forged_signature_fail() {
        let alice_id = IdentityKeyPair::generate();
        let bob_id = IdentityKeyPair::generate();
        let bob_prekey = PreKeyPair::generate();
        let charlie_id = IdentityKeyPair::generate();
        let charlie_prekey = PreKeyPair::generate();

        let timestamp = 1_765_900_000;
        let plaintext = b"Intended for Bob only";
        let transcript = build_signature_transcript(&bob_id.mailbox_id(), timestamp, plaintext);
        let signature = alice_id.signing_key.sign(&transcript);

        let inner = InnerPayload {
            sender_identity_pub: alice_id.public_key_bytes(),
            timestamp,
            plaintext: plaintext.to_vec(),
            signature: signature.to_bytes(),
        };

        let forwarded_envelope = encrypt_raw_inner(
            &charlie_id.public_key_bytes(),
            &charlie_prekey.public_key_bytes(),
            &inner,
        );
        assert_eq!(
            open_message(&charlie_id, &charlie_prekey, &forwarded_envelope),
            Err(ProtocolError::InvalidSignature)
        );

        let mut forged_inner = inner;
        forged_inner.signature[0] ^= 0x01;
        let forged_envelope = encrypt_raw_inner(
            &bob_id.public_key_bytes(),
            &bob_prekey.public_key_bytes(),
            &forged_inner,
        );
        assert_eq!(
            open_message(&bob_id, &bob_prekey, &forged_envelope),
            Err(ProtocolError::InvalidSignature)
        );
    }

    #[test]
    fn padding_edge_cases() {
        let padded_empty = pad_payload(b"").expect("padding empty slice should succeed");
        assert_eq!(padded_empty.len(), PADDING_BLOCK_SIZE);
        assert_eq!(unpad_payload(&padded_empty), Ok(b"".as_slice()));

        let oversized = vec![0u8; MAX_PAYLOAD_SIZE + 1];
        assert_eq!(pad_payload(&oversized), Err(ProtocolError::PayloadTooLarge));

        assert_eq!(unpad_payload(&[0u8; 3]), Err(ProtocolError::InvalidPadding));
        assert_eq!(
            unpad_payload(&[0u8; 100]),
            Err(ProtocolError::InvalidPadding)
        );

        let mut bad_length = vec![0u8; PADDING_BLOCK_SIZE];
        bad_length[..4].copy_from_slice(&2000u32.to_be_bytes());
        assert_eq!(
            unpad_payload(&bad_length),
            Err(ProtocolError::InvalidPadding)
        );
    }
}
