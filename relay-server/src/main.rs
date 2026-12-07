mod queue;
pub mod router;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();
    tracing::info!("relay server scaffold started");
}
