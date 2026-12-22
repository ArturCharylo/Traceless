use std::fmt;

use bincode::Options;
use serde::{Deserialize, Serialize};
use crate::packet::OuterEnvelope;

/// Maximum accepted wire frame size (128 KiB) to prevent OOM DoS attacks.
pub const MAX_FRAME_BYTES: usize = 128 * 1024;

pub type MailboxId = [u8; 32];
pub type EnvelopeId = [u8; 32];
pub type IdentityPubKey = [u8; 32];
pub type AuthNonce = [u8; 32];
pub type AuthSignature = [u8; 64];

/// Frames sent from a client to the relay server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientFrame {
    SendEnvelope(OuterEnvelope),
    AuthInit {
        mailbox_id: MailboxId,
    },

    AuthResponse {
        identity_pub: IdentityPubKey,
        #[serde(with = "serde_sig_64")]
        signature: AuthSignature,
    },

    /// Confirms receipt so the relay can safely purge the envelope from storage.
    Ack {
        envelope_id: EnvelopeId,
    },
}

/// Frames sent from the relay server to a client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServerFrame {
    AuthChallenge {
        nonce: AuthNonce,
    },

    AuthOk,

    Deliver {
        envelope_id: EnvelopeId,
        envelope: OuterEnvelope,
    },

    Accepted {
        envelope_id: EnvelopeId,
    },
    Error(String),
}

/// Errors produced while encoding or decoding wire frames.
#[derive(Debug)]
pub enum WireError {
    FrameTooLarge { actual: usize, max: usize },
    Codec(bincode::Error),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameTooLarge { actual, max } => {
                write!(f, "wire frame too large: {actual} bytes (max {max})")
            }
            Self::Codec(err) => write!(f, "wire codec error: {err}"),
        }
    }
}

impl std::error::Error for WireError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::FrameTooLarge { .. } => None,
            Self::Codec(err) => Some(err),
        }
    }
}

impl From<bincode::Error> for WireError {
    fn from(err: bincode::Error) -> Self {
        Self::Codec(err)
    }
}

/// Shared bincode configuration used by both client and relay server.
///
/// Using a single helper guarantees identical integer encoding, size limits,
/// and strict trailing-byte rejection on both ends of the WebSocket.
fn codec() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_FRAME_BYTES as u64)
        .reject_trailing_bytes()
}

fn encode_frame<T: Serialize>(frame: &T) -> Result<Vec<u8>, WireError> {
    let encoded_len = codec().serialized_size(frame)?;
    let encoded_len_usize = usize::try_from(encoded_len).unwrap_or(usize::MAX);
    if encoded_len_usize > MAX_FRAME_BYTES {
        return Err(WireError::FrameTooLarge {
            actual: encoded_len_usize,
            max: MAX_FRAME_BYTES,
        });
    }

    Ok(codec().serialize(frame)?)
}

fn decode_frame<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, WireError> {
    // Fast-fail before handing untrusted input to bincode.
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(WireError::FrameTooLarge {
            actual: bytes.len(),
            max: MAX_FRAME_BYTES,
        });
    }

    Ok(codec().deserialize(bytes)?)
}

impl ClientFrame {
    pub fn to_bytes(&self) -> Result<Vec<u8>, WireError> {
        encode_frame(self)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WireError> {
        decode_frame(bytes)
    }
}

impl ServerFrame {
    pub fn to_bytes(&self) -> Result<Vec<u8>, WireError> {
        encode_frame(self)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WireError> {
        decode_frame(bytes)
    }
}

/// Zero-dependency serde adapter for `[u8; 64]` encoded as a fixed-size tuple.
mod serde_sig_64 {
    use std::fmt;

    use serde::de::{Error, SeqAccess, Visitor};
    use serde::ser::SerializeTuple;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut tuple = serializer.serialize_tuple(64)?;
        for byte in bytes {
            tuple.serialize_element(byte)?;
        }
        tuple.end()
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Sig64Visitor;

        impl<'de> Visitor<'de> for Sig64Visitor {
            type Value = [u8; 64];

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a 64-byte Ed25519 signature")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut out = [0u8; 64];
                for (index, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| Error::invalid_length(index, &self))?;
                }
                Ok(out)
            }
        }

        deserializer.deserialize_tuple(64, Sig64Visitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_auth_frames_round_trip() {
        let init = ClientFrame::AuthInit {
            mailbox_id: [0x11; 32],
        };
        let encoded_init = init.to_bytes().expect("AuthInit should serialize");
        assert_eq!(
            ClientFrame::from_bytes(&encoded_init).expect("AuthInit should deserialize"),
            init
        );

        let resp = ClientFrame::AuthResponse {
            identity_pub: [0x22; 32],
            signature: [0xAB; 64],
        };
        let encoded_resp = resp.to_bytes().expect("AuthResponse should serialize");
        assert_eq!(
            ClientFrame::from_bytes(&encoded_resp).expect("AuthResponse should deserialize"),
            resp
        );

        let ack = ClientFrame::Ack {
            envelope_id: [0x33; 32],
        };
        let encoded_ack = ack.to_bytes().expect("Ack should serialize");
        assert_eq!(
            ClientFrame::from_bytes(&encoded_ack).expect("Ack should deserialize"),
            ack
        );
    }

    #[test]
    fn server_control_frames_round_trip() {
        let frames = [
            ServerFrame::AuthChallenge { nonce: [0x44; 32] },
            ServerFrame::AuthOk,
            ServerFrame::Accepted {
                envelope_id: [0x55; 32],
            },
            ServerFrame::Error("invalid signature".to_owned()),
        ];

        for frame in frames {
            let bytes = frame.to_bytes().expect("ServerFrame should serialize");
            let decoded = ServerFrame::from_bytes(&bytes).expect("ServerFrame should deserialize");
            assert_eq!(decoded, frame);
        }
    }

    #[test]
    fn rejects_trailing_bytes() {
        let mut bytes = ServerFrame::AuthOk
            .to_bytes()
            .expect("AuthOk should serialize");
        bytes.push(0xFF);

        let err = ServerFrame::from_bytes(&bytes).expect_err("trailing bytes must be rejected");
        assert!(matches!(err, WireError::Codec(_)));
    }

    #[test]
    fn rejects_truncated_signature() {
        let mut bytes = ClientFrame::AuthResponse {
            identity_pub: [0x22; 32],
            signature: [0xAB; 64],
        }
        .to_bytes()
        .expect("AuthResponse should serialize");

        bytes.pop();

        let err =
            ClientFrame::from_bytes(&bytes).expect_err("truncated signature must be rejected");
        assert!(matches!(err, WireError::Codec(_)));
    }

    #[test]
    fn rejects_oversized_frame() {
        let oversized = vec![0u8; MAX_FRAME_BYTES + 1];
        let err =
            ClientFrame::from_bytes(&oversized).expect_err("oversized frame must be rejected");
        assert!(matches!(err, WireError::FrameTooLarge { .. }));
    }
}