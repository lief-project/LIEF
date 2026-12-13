use std::{env, error::Error, path::{Path, PathBuf}};

const CRATE_DIR: &str = env!("CARGO_MANIFEST_DIR");

/// Builds the LIEF source using cmake.
/// Expects a full repository clone with C++ source.
fn build_lief_source(out_dir: &Path) -> Result<(), Box<dyn Error>> {
    let lief_source_dir = PathBuf::from(CRATE_DIR).join("../../../..");

    cmake::Config::new(lief_source_dir)
        .define("BUILD_SHARED_LIBS", "off")
        .define("LIEF_PYTHON_API", "off")
        .define("LIEF_RUST_API", "on")
        .define("LIEF_EXAMPLES", "off")
        .define("LIEF_USE_MELKOR", "off")
        .profile("Release")
        .out_dir(out_dir)
        .build();

    Ok(())
}

/// Builds the LIEF Rust bindings using cmake.
/// Expects a full repository clone with C++ source.
fn build_lief_sys(out_dir: &Path, lief_source_dir: &Path, ffi_bindings_dir: &Path) -> Result<(), Box<dyn Error>> {
    let bindings_source_dir = PathBuf::from(CRATE_DIR).join("../../cmake-ffi");
    let lief_dir = lief_source_dir.join("lib/cmake/LIEF/");

    cmake::Config::new(bindings_source_dir)
        .define("LIEF_DIR", lief_dir.display().to_string())
        .define("LIEF_RUST_FFI_SRC", ffi_bindings_dir.display().to_string())
        .out_dir(out_dir)
        .build();

    Ok(())
}

/// Builds the full bindings, including LIEF source and FFI.
/// Expects a full repository clone with C++ source.
pub fn build_bindings() -> Result<PathBuf, Box<dyn Error>> {
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());

    // Build lief source
    let lief_build_out_dir = out_dir.join("LIEF");
    build_lief_source(&lief_build_out_dir)?;

    // Generate FFI bindings
    let lief_ffi_dir = PathBuf::from(CRATE_DIR).join("../lief-ffi");
    let bindings_out_dir = out_dir.join("ffi-output");
    lief_ffigen::generate_bindings(&lief_ffi_dir, &bindings_out_dir)?;

    // Build bindings
    let final_out_dir = out_dir.join("bindings");
    build_lief_sys(&final_out_dir, &lief_build_out_dir, &bindings_out_dir)?;

    // Overwrite cmake emitted root directives with the final output directory
    println!("cargo:root={}", final_out_dir.display());

    Ok(final_out_dir.join("lib"))
}
