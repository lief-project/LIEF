mod utils;
use lief::Binary;
use lief::generic::Binary as _;
use std::io::Cursor;

#[test]
fn test_from_truncated_pe() {
    let mut pe = [0u8; 68];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    pe[0x40..].copy_from_slice(b"PE\0\0");
    assert!(Binary::from(&mut Cursor::new(pe)).is_none());
}

#[test]
fn test_from_truncated_coff() {
    let mut coff = [0u8; 20];
    coff[..2].copy_from_slice(&0x14cu16.to_le_bytes());
    coff[16..18].copy_from_slice(&1u16.to_le_bytes());
    assert!(Binary::from(&mut Cursor::new(coff)).is_none());
}

#[test]
fn test_imported_libraries() {
    let ls = utils::get_elf_sample("ELF64_x86-64_binary_ls.bin").unwrap();
    let elf = lief::elf::Binary::parse(ls).unwrap();
    assert_eq!(elf.imported_libraries(), ["libcap.so.2", "libc.so.6"]);

    let tiny = utils::get_elf_sample("ELF64_x86-64_binary_tiny.bin").unwrap();
    let elf = lief::elf::Binary::parse(tiny).unwrap();
    assert!(elf.imported_libraries().is_empty());

    let console = utils::get_pe_sample("PE64_x86-64_binary_ConsoleApplication1.exe").unwrap();
    let pe = lief::pe::Binary::parse(console).unwrap();
    assert_eq!(
        pe.imported_libraries(),
        [
            "VCRUNTIME140.dll",
            "api-ms-win-crt-stdio-l1-1-0.dll",
            "api-ms-win-crt-runtime-l1-1-0.dll",
            "api-ms-win-crt-math-l1-1-0.dll",
            "api-ms-win-crt-locale-l1-1-0.dll",
            "api-ms-win-crt-heap-l1-1-0.dll",
            "KERNEL32.dll",
        ]
    );

    let id = utils::get_macho_sample("MachO64_x86-64_binary_id.bin").unwrap();
    let fat = lief::macho::FatBinary::parse(id).unwrap();
    let macho = fat.iter().next().unwrap();
    assert_eq!(macho.imported_libraries(), ["/usr/lib/libSystem.B.dylib"]);
}
