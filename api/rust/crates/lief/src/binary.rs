use lief_ffi as ffi;

use super::coff;
use super::elf;
use super::macho;
use super::pe;
use crate::common::into_optional;
use std::io::{Read, Seek};
use std::path::Path;

#[derive(Debug)]
/// Enum that wraps all the executable formats supported by LIEF
pub enum Binary {
    /// An ELF binary
    ELF(elf::Binary),

    /// A PE binary
    PE(pe::Binary),

    /// A Mach-O (FAT) binary
    MachO(macho::FatBinary),

    /// A COFF binary object
    COFF(coff::Binary),
}

impl Binary {
    /// Parse from a file path
    ///
    /// ```
    /// if let Some(Binary::ELF(elf)) = Binary::parse("/bin/ls") {
    ///     // ...
    /// }
    /// ```
    pub fn parse<P: AsRef<Path>>(path: P) -> Option<Binary> {
        let path_str = path.as_ref().as_os_str().as_encoded_bytes();
        cxx::let_cxx_string!(__cxx_s = path_str);
        if ffi::ELF_Utils::is_elf(&__cxx_s) {
            if let Some(elf) = elf::Binary::parse(path) {
                return Some(Binary::ELF(elf));
            }
            return None;
        }
        cxx::let_cxx_string!(__cxx_s = path_str);
        if ffi::PE_Utils::is_pe(&__cxx_s) {
            if let Some(pe) = pe::Binary::parse(path) {
                return Some(Binary::PE(pe));
            }
            return None;
        }
        cxx::let_cxx_string!(__cxx_s = path_str);
        if ffi::MachO_Utils::is_macho(&__cxx_s) {
            if let Some(fat) = macho::FatBinary::parse(path) {
                return Some(Binary::MachO(fat));
            }
            return None;
        }

        cxx::let_cxx_string!(__cxx_s = path_str);
        if ffi::COFF_Utils::is_coff(&__cxx_s) {
            if let Some(coff) = coff::Binary::parse(path) {
                return Some(Binary::COFF(coff));
            }
            return None;
        }
        None
    }
    /// Parse from an input that implements `Read + Seek` traits
    ///
    /// ```
    /// let mut file = std::fs::File::open("C:/test.ext").expect("Can't open the file");
    /// if let Some(Binary::PE(pe)) = Binary::from(&mut file) {
    ///     // ...
    /// }
    /// ```
    pub fn from<R: Read + Seek>(reader: &mut R) -> Option<Binary> {
        let mut buffer = std::vec::Vec::new();
        if reader.read_to_end(&mut buffer).is_err() {
            return None;
        }

        let mut ffi_stream =
            unsafe { ffi::RustStream::from_rust(buffer.as_mut_ptr(), buffer.len()) };
        buffer.clear();

        if ffi_stream.is_elf() {
            return into_optional(ffi_stream.pin_mut().as_elf()).map(Binary::ELF);
        }
        if ffi_stream.is_macho() {
            return into_optional(ffi_stream.pin_mut().as_macho()).map(Binary::MachO);
        }
        if ffi_stream.is_pe() {
            return into_optional(ffi_stream.pin_mut().as_pe()).map(Binary::PE);
        }
        if ffi_stream.is_coff() {
            return into_optional(ffi_stream.pin_mut().as_coff()).map(Binary::COFF);
        }
        None
    }
}
