use std::{env, error::Error, path::Path};

mod precompiled;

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

pub fn build() -> Result<(), Box<dyn Error>> {
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH")?;
    let target_os = env::var("CARGO_CFG_TARGET_OS")?;
    let target = env::var("TARGET")?;

    println!("Target:    {}", target);
    println!("Arch:      {}", target_arch);
    println!("OS:        {}", target_os);

    let destination = precompiled::download_precompiled()?;
    emit_cargo_directives(&destination)?;

    Ok(())
}
