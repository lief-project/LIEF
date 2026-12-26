use std::fs;
use std::ops::Deref;
use std::path::Path;
use std::process::Command;

use lief::elf::dynamic;
use lief::elf::segment;
use lief::generic::Symbol as _;

pub use test_utils::{EMPTY_MAIN, Expect, LIBFOO, MAIN_USING_FOO, disable_gnu_stack, read};

pub const EI_OSABI: usize = 7;

/// A [`test_utils::Workspace`] in the directory that Cargo gives to these tests.
pub struct Workspace(test_utils::Workspace);

impl Workspace {
    pub fn new(name: &str) -> Self {
        let tmpdir = Path::new(env!("CARGO_TARGET_TMPDIR"));
        Self(test_utils::Workspace::new(tmpdir, name))
    }
}

impl Deref for Workspace {
    type Target = test_utils::Workspace;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

pub fn patchelf() -> Command {
    Command::new(env!("CARGO_BIN_EXE_lief-patchelf"))
}

pub fn parse(path: &Path) -> lief::elf::Binary {
    lief::elf::Binary::parse(path).unwrap_or_else(|| panic!("can't parse {path:?}"))
}

pub fn runpath_of(path: &Path) -> Option<String> {
    parse(path).dynamic_entries().find_map(|entry| match entry {
        dynamic::Entries::RunPath(runpath) => Some(runpath.runpath()),
        _ => None,
    })
}

pub fn rpath_of(path: &Path) -> Option<String> {
    parse(path).dynamic_entries().find_map(|entry| match entry {
        dynamic::Entries::Rpath(rpath) => Some(rpath.rpath()),
        _ => None,
    })
}

pub fn add_dt_runpath(path: &Path, value: &str) {
    let mut elf = parse(path);
    elf.add_dynamic_entry(&dynamic::RunPath::new(value));
    elf.write(path);
}

pub fn needed_libraries(path: &Path) -> Vec<String> {
    parse(path)
        .dynamic_entries()
        .filter_map(|entry| match entry {
            dynamic::Entries::Library(library) => Some(library.name()),
            _ => None,
        })
        .collect()
}

pub fn dt_flags_1(path: &Path) -> Option<dynamic::DtFlags> {
    match parse(path).dynamic_entry_by_tag(dynamic::Tag::FLAGS_1) {
        Some(dynamic::Entries::Flags(flags)) => Some(flags.flags()),
        _ => None,
    }
}

pub fn soname_of(path: &Path) -> Option<String> {
    parse(path).dynamic_entries().find_map(|entry| match entry {
        dynamic::Entries::SharedObject(soname) => Some(soname.name()),
        _ => None,
    })
}

pub fn gnu_stack_flags(path: &Path) -> Option<segment::Flags> {
    parse(path)
        .segment_by_type(segment::Type::GNU_STACK)
        .map(|gnu_stack| segment::Flags::from_value(gnu_stack.flags()))
}

pub fn interpreter_of(path: &Path) -> String {
    parse(path).interpreter()
}

pub fn ei_osabi(path: &Path) -> u8 {
    read(path)[EI_OSABI]
}

pub fn set_ei_osabi(path: &Path, value: u8) {
    let mut content = read(path);
    content[EI_OSABI] = value;
    fs::write(path, content).unwrap();
}

pub fn symbol_version(path: &Path, name: &str) -> u16 {
    parse(path)
        .dynamic_symbols()
        .find(|symbol| symbol.name() == name)
        .and_then(|symbol| symbol.symbol_version().map(|version| version.value()))
        .unwrap_or_else(|| panic!("{name} has no symbol version"))
}

pub fn has_dynamic_symbol(path: &Path, name: &str) -> bool {
    parse(path)
        .dynamic_symbols()
        .any(|symbol| symbol.name() == name)
}

pub fn required_versions(path: &Path, library: &str) -> Vec<String> {
    parse(path)
        .find_version_requirement(library)
        .map(|requirement| {
            requirement
                .auxiliary_symbols()
                .map(|aux| aux.name())
                .collect()
        })
        .unwrap_or_default()
}
