//! WebSocket routing functionality will be implemented here.

pub fn route(
    _message: tokio_tungstenite::tungstenite::Message,
) -> Option<shared_protocol::packet::OuterEnvelope> {
    None
}
