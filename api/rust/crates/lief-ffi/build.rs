use std::{env, error::Error, path::PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    let source_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("Expected 'CARGO_MANIFEST_DIR'"));

    lief_build::build(&source_dir)
}
