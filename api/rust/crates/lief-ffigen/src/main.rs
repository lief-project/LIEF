use clap::Parser;
use lief_ffigen::generate_bindings;
use std::error::Error;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    /// The output directory for the generated bindings
    #[arg(short, long)]
    output_dir: String,

    /// The `lief-ffi` source directory, uses path relative to this crate by default
    #[arg(long)]
    source_dir: Option<String>,
}

fn main() -> Result<(), Box<dyn Error>> {
    let args = Args::parse();

    let ffi_dir = args.source_dir.map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("lief-ffi")
    });

    let dst_root_dir = PathBuf::from(args.output_dir);
    
    generate_bindings(&ffi_dir, &dst_root_dir)
}
