use std::{env, error::Error, path::{Path, PathBuf}};

const EXPECTED_SOURCE_PATHS: &[&str] = &["src", "include", "cmake", "api/rust", "CMakeLists.txt"];

/// Gets the path to the LIEF C++ source directory.
/// Expects a full repository clone if the `vendored` dir is not available.
fn get_lief_source_path() -> PathBuf {
    let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let vendored_dir = crate_dir.join("vendored");

    // Use the vendored LIEF source if it exists
    if vendored_dir.exists() {
        return vendored_dir;
    }

    // Assume full repository clone and use repository root path
    crate_dir.join("../../../..")
}

/// Gets the path to the C++ bindings directory.
/// Expects a full repository clone if the `vendored` dir is not available.
fn get_bindings_source_path() -> PathBuf {
    get_lief_source_path().join("api/rust/cmake-ffi")
}

/// Checks if LIEF should be compiled with a static crt.
/// Only affects Windows MSVC builds.
fn use_static_crt() -> Option<bool> {
    let os = env::var("CARGO_CFG_TARGET_OS").expect("Can't access 'CARGO_CFG_TARGET_OS");
    if os.to_lowercase() == "windows" {
        let target_features = env::var("CARGO_CFG_TARGET_FEATURE").unwrap_or_default();
        let use_static_crt = target_features.split(',').any(|f| f == "crt-static");

        return Some(use_static_crt);
    }

    None
}

/// Builds the LIEF source using cmake.
fn build_lief_source(out_dir: &Path) -> Result<(), Box<dyn Error>> {
    let lief_source_dir = get_lief_source_path();

    // Check if we can find the expected files in the LIEF source directory
    for expected_path in EXPECTED_SOURCE_PATHS {
        let expected_path = lief_source_dir.join(expected_path);

        if !expected_path.exists() {
            panic!("Cannot find expected source path '{}'", expected_path.display());
        }
    }

    // Create cmake configuration
    let mut cmake = cmake::Config::new(lief_source_dir);
    cmake.define("BUILD_SHARED_LIBS", "off")
        .define("LIEF_PYTHON_API", "off")
        .define("LIEF_RUST_API", "on")
        .define("LIEF_EXAMPLES", "off")
        .define("LIEF_USE_MELKOR", "off")
        .define("LIEF_DISABLE_PACKAGE", "on")
        .profile("Release")
        .out_dir(out_dir);

    // Check static crt    
    if let Some(use_static_crt) = use_static_crt() {
        cmake.static_crt(use_static_crt);
    }

    cmake.build();

    Ok(())
}

/// Builds the LIEF Rust bindings using cmake.
fn build_lief_sys(out_dir: &Path, lief_build_dir: &Path, ffi_bindings_dir: &Path) -> Result<(), Box<dyn Error>> {
    let bindings_source_dir = get_bindings_source_path();
    let lief_dir = lief_build_dir.join("lib/cmake/LIEF/");

    // Check if the expected bindings dir exists
    if !bindings_source_dir.exists() {
        panic!("Cannot find expected bindings source path '{}'", bindings_source_dir.display());
    }

    // Create cmake configuration
    let mut cmake = cmake::Config::new(bindings_source_dir);
    cmake.define("LIEF_DIR", lief_dir.display().to_string())
        .define("LIEF_RUST_FFI_SRC", ffi_bindings_dir.display().to_string())
        .out_dir(out_dir);

    // Check static crt    
    if let Some(use_static_crt) = use_static_crt() {
        cmake.static_crt(use_static_crt);
    }

    cmake.build();

    Ok(())
}

/// Builds the full bindings, including LIEF source and FFI.
/// Expects a full repository clone if the `vendored` dir is not available.
pub fn build_bindings(lief_ffi_path: &Path) -> Result<PathBuf, Box<dyn Error>> {
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());

    // Build lief source
    let lief_build_out_dir = out_dir.join("LIEF");
    build_lief_source(&lief_build_out_dir)?;

    // Generate FFI bindings
    let bindings_out_dir = out_dir.join("ffi-output");
    lief_ffigen::generate_bindings(lief_ffi_path, &bindings_out_dir)?;

    // Build bindings
    let final_out_dir = out_dir.join("bindings");
    build_lief_sys(&final_out_dir, &lief_build_out_dir, &bindings_out_dir)?;

    // Overwrite cmake emitted root directives with the final output directory
    println!("cargo:root={}", final_out_dir.display());

    Ok(final_out_dir)
}
