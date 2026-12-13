use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    lief_build::build()
}
