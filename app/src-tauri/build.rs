fn main() {
    println!("cargo:rerun-if-env-changed=KEEPERPASS_UPDATE_URL");
    tauri_build::build()
}
