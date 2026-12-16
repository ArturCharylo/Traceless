use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

pub const PROTOCOL_VERSION: u8 = 1;
pub const PADDING_BLOCK_SIZE: usize = 1024;
pub const MAX_PAYLOAD_SIZE: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OuterEnvelope {
    pub version: u8,
    pub recipient_mailbox_id: [u8; 32],
    pub sender_ephemeral_public_key: [u8; 32],
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

impl OuterEnvelope {
    pub fn aad_bytes(&self) -> [u8; 65] {
        let mut aad = [0u8; 65];
        aad[0] = self.version;
        aad[1..33].copy_from_slice(&self.recipient_mailbox_id);
        aad[33..65].copy_from_slice(&self.sender_ephemeral_public_key);
        aad
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InnerPayload {
    pub sender_identity_pub: [u8; 32],
    pub timestamp: u64,
    pub plaintext: Vec<u8>,
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
}

impl Drop for InnerPayload {
    fn drop(&mut self) {
        self.plaintext.zeroize();
    }
}

mod sig_bytes {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S>(sig: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let first: [u8; 32] = sig[..32].try_into().map_err(serde::ser::Error::custom)?;
        let second: [u8; 32] = sig[32..].try_into().map_err(serde::ser::Error::custom)?;
        (first, second).serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        let (first, second): ([u8; 32], [u8; 32]) = Deserialize::deserialize(deserializer)?;
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&first);
        out[32..].copy_from_slice(&second);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::OuterEnvelope;

    #[test]
    fn outer_envelope_round_trips_through_bincode() {
        let envelope = OuterEnvelope {
            version: 1,
            recipient_mailbox_id: [1u8; 32],
            sender_ephemeral_public_key: [4u8; 32],
            nonce: [7u8; 12],
            ciphertext: vec![10, 11, 12],
        };

        let encoded = bincode::serialize(&envelope).expect("serialization should succeed");
        let decoded: OuterEnvelope =
            bincode::deserialize(&encoded).expect("deserialization should succeed");

        assert_eq!(decoded, envelope);
    }
}
