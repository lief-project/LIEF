use lief::Binary;
use lief::generic;

use lief::elf;

fn explore_elf(elf: &elf::Binary) {
    let binary: &dyn generic::Binary = elf;
    println!("{}", binary.entrypoint());
    for section in elf.sections() {
        println!("{:?}", section);
    }
    for segment in elf.segments() {
        println!("{:?}", segment);
    }
    for note in elf.notes() {
        println!("{:?}", note);
    }
    for symbol in elf.dynamic_symbols() {
        println!("{:?}", symbol);
    }
}

fn main() {
    let path = std::env::args().next_back().unwrap();
    let mut file = std::fs::File::open(path).expect("Can't open the file");
    match Binary::from(&mut file) {
        Some(Binary::ELF(elf)) => {
            explore_elf(&elf);
        }
        Some(Binary::PE(_)) => {}
        _ => {}
    }
}
