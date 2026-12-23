fn main() {
    // Compile the aarch64 thread-pointer setter assembly only on aarch64 targets.
    if std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default() == "aarch64" {
        cc::Build::new()
            .file("src/set_tp.S")
            .compile("set_tp");
    }
}
