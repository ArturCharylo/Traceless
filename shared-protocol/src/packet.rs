use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OuterEnvelope {
    pub protocol_version: u8,
    pub mailbox_id: Vec<u8>,
    pub sender_ephemeral_public_key: Vec<u8>,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InnerPayload {
    pub sender_identity: Vec<u8>,
    pub message: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::OuterEnvelope;

    #[test]
    fn outer_envelope_round_trips_through_bincode() {
        let envelope = OuterEnvelope {
            protocol_version: 1,
            mailbox_id: vec![1, 2, 3],
            sender_ephemeral_public_key: vec![4, 5, 6],
            nonce: vec![7, 8, 9],
            ciphertext: vec![10, 11, 12],
        };

        let encoded = bincode::serialize(&envelope).expect("serialization should succeed");
        let decoded: OuterEnvelope =
            bincode::deserialize(&encoded).expect("deserialization should succeed");

        assert_eq!(decoded, envelope);
    }
}
