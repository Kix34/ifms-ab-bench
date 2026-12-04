// Compiles Protocol Buffers with `protox` (pure Rust), so no system `protoc` is required.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto_root = std::env::var("IFMS_PROTO_DIR").unwrap_or_else(|_| "../proto".to_string());
    let files = [
        "ifms/v1/health.proto",
        "ifms/v1/auth.proto",
        "ifms/v1/catalog.proto",
        "ifms/v1/inventory.proto",
        "ifms/v1/orders.proto",
        "ifms/v1/admin.proto",
        "ifms/v1/users.proto",
        "ifms/v1/files.proto",
    ];

    println!("cargo:rerun-if-env-changed=IFMS_PROTO_DIR");
    println!("cargo:rerun-if-changed={proto_root}");

    let fds = protox::compile(files, [proto_root.as_str()])?;
    tonic_prost_build::configure()
        .build_client(true)
        .build_server(true)
        .compile_fds(fds)?;
    Ok(())
}
