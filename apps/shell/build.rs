fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let manifest = tauri_build::AppManifest::new().commands(&[
            "snapshot",
            "submit",
            "device_thumbnail",
            "window_control",
            "host_notice",
            "host_action",
            "host_drag",
        ]);
        if let Err(error) =
            tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest))
        {
            panic!("{error}");
        }
    }
}
