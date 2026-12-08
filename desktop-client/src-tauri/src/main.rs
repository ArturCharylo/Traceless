#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod network;
mod storage;

pub use shared_protocol as protocol;

fn main() {
    if let Err(error) = tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![commands::ping])
        .run(tauri::generate_context!())
    {
        eprintln!("failed to run Traceless: {error}");
        std::process::exit(1);
    }
}
