use std::{env, path::PathBuf};

#[path = "../build-info.rs"]
mod build_info;

fn main() {
    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let ui_dir = manifest_dir.join("../../frontend/controller");

    for path in [
        "migrations",
        "../../frontend/pnpm-lock.yaml",
        "../../frontend/ui/src",
        "../../frontend/controller/index.html",
        "../../frontend/controller/package.json",
        "../../frontend/controller/public",
        "../../frontend/controller/tsconfig.app.json",
        "../../frontend/controller/vite.config.ts",
        "../../frontend/controller/src",
    ] {
        println!("cargo:rerun-if-changed={path}");
    }
    // rust-embed only embeds files without debug assertions; debug builds read
    // dist/ from disk at runtime, so the UI may be built later.
    let embeds_ui = env::var_os("CARGO_CFG_DEBUG_ASSERTIONS").is_none();
    assert!(
        !embeds_ui || ui_dir.join("dist/index.html").is_file(),
        "controller UI is not built; run `make frontend` first"
    );
    build_info::embed();
}
