use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),

    #[error("packet serialization failed: {0}")]
    Serialization(String),

    #[error("payload exceeds maximum allowed size")]
    PayloadTooLarge,

    #[error("invalid padding format")]
    InvalidPadding,

    #[error("key derivation failed")]
    KeyDerivation,

    #[error("encryption failed")]
    Encryption,

    #[error("decryption failed")]
    Decryption,

    #[error("invalid cryptographic key material")]
    InvalidKey,

    #[error("invalid sender signature")]
    InvalidSignature,
}
