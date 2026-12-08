use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("packet serialization failed")]
    Serialization(#[from] Box<bincode::ErrorKind>),
}
