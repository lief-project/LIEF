use std::{env, error::Error, path::{Path, PathBuf}};

#[cfg(feature = "precompiled")]
mod precompiled;

/// Emits the cargo directives needed to link LIEF.
fn emit_cargo_directives(root: &Path) -> Result<(), Box<dyn Error>> {
    println!("cargo:rustc-link-search=native={}/lib", root.display());

    println!("cargo:rustc-link-lib=lief-sys");
    println!("cargo:rustc-link-lib=LIEF");

    let os = env::var("CARGO_CFG_TARGET_OS").expect("Can't access 'CARGO_CFG_TARGET_OS");
    if os.to_lowercase() == "windows" {
        println!("cargo:rustc-link-lib=bcrypt");
        println!("cargo:rustc-link-lib=shell32");
    }

    Ok(())
}

/// Gets the LIEF path, based on the environment variables and enabled features.
/// See [`build`] for the search order.
fn get_lief_path(lief_ffi_path: &Path) -> Result<PathBuf, Box<dyn Error>> {
    #[cfg(not(feature = "build-source"))] {_ = lief_ffi_path;} // Ignore unused warning

    // Return path specified in LIEF_RUST_PRECOMPILED
    if let Ok(var) = env::var("LIEF_RUST_PRECOMPILED") {
        return Ok(PathBuf::from(var));
    }

    // Build LIEF from source
    #[cfg(feature = "build-source")]
    return lief_src::build_bindings(lief_ffi_path);

    // Download precompiled LIEF
    #[cfg(feature = "precompiled")]
    return precompiled::download_precompiled();

    #[cfg(not(any(feature = "build-source", feature = "precompiled")))]
    panic!(
        "Either 'build-source' or 'precompiled' must be enabled or 'LIEF_RUST_PRECOMPILED' must be set."
    );
}

/// Builds LIEF and prepares linking
/// Uses precompiled LIEF or builds from source based on the feature flags:
/// - If 'LIEF_RUST_PRECOMPILED' is available, the path in that variable is linked
/// - If the 'build-source' feature is enabled, LIEF is build from source and linked
/// - If the 'precompiled' feature is enabled, precompiled LIEF is downloaded and linked
/// - If no of the above options are available, the build panics
pub fn build(lief_ffi_path: &Path) -> Result<(), Box<dyn Error>> {
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH")?;
    let target_os = env::var("CARGO_CFG_TARGET_OS")?;
    let target = env::var("TARGET")?;

    println!("Target:    {}", target);
    println!("Arch:      {}", target_arch);
    println!("OS:        {}", target_os);

    let destination = get_lief_path(lief_ffi_path)?;
    emit_cargo_directives(&destination)?;

    Ok(())
}
