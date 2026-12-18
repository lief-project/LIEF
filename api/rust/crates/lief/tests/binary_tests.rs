use lief::Binary;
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
