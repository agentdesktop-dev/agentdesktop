#[path = "../build-info.rs"]
mod build_info;

fn main() {
    // Generate the native desktop application context.
    tauri_build::build();
    // Version, commit and commit date shown in the About card.
    build_info::embed();
}
