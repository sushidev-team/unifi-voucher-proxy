fn main() {
    let manifest = tauri_build::AppManifest::new().commands(&[
        "manage",
        "check_controller",
        "diagnose",
        "discover_proxies",
        "suggest_port",
        "software_update",
    ]);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest))
        .expect("Tauri desktop build failed");
}
