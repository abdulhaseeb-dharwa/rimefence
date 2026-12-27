//! Compiles the vendored Tetragon protos with protox (no protoc needed).
//! Generated code goes to OUT_DIR, never into the repo.

use std::{env, error::Error, fs, path::PathBuf};

use prost::Message;

const PROTOS: &[&str] = &["tetragon/sensors.proto"];
const INCLUDE: &str = "../../proto";

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed={INCLUDE}");
    let fds = protox::compile(PROTOS, [INCLUDE])?;
    let out = PathBuf::from(env::var("OUT_DIR")?);
    let descriptors = out.join("tetragon_descriptors.bin");
    fs::write(&descriptors, fds.encode_to_vec())?;

    tonic_prost_build::configure()
        // The server side is only used by tests, as a stand-in Tetragon.
        .build_server(true)
        .generate_default_stubs(true)
        .compile_well_known_types(true)
        .extern_path(".google.protobuf", "::pbjson_types")
        .compile_fds(fds)?;

    pbjson_build::Builder::new()
        .register_descriptors(&fs::read(&descriptors)?)?
        .preserve_proto_field_names()
        .build(&[".tetragon"])?;
    Ok(())
}
