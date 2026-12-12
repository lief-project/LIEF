use std::ffi::OsStr;
use std::fmt::Display;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use lief::elf::dynamic;
use lief::elf::segment;
use lief::generic::Symbol as _;

pub const EMPTY_MAIN: &str = "int main(void) { return 0; }\n";
pub const LIBFOO: &str = "int foo(void) { return 42; }\n";
pub const MAIN_USING_FOO: &str = "int foo(void);\nint main(void) { return foo() == 42 ? 0 : 1; }\n";
pub const EI_OSABI: usize = 7;

pub struct Workspace {
    root: PathBuf,
}

impl Workspace {
    pub fn new(name: &str) -> Self {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        if root.exists() {
            fs::remove_dir_all(&root).unwrap();
        }
        fs::create_dir_all(&root).unwrap();
        Self { root }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    pub fn compile(&self, output: &str, source: &str) -> Compilation {
        let output = self.path(output);
        let source_path = output.with_extension("c");
        fs::create_dir_all(output.parent().unwrap()).unwrap();
        fs::write(&source_path, source).unwrap();
        let mut command = Command::new(std::env::var_os("CC").unwrap_or("cc".into()));
        command.arg("-o").arg(&output).arg(&source_path);
        Compilation { command, output }
    }

    pub fn libfoo_dir(&self, name: &str) -> PathBuf {
        self.compile(&format!("{name}/libfoo.so"), LIBFOO)
            .shared_library("libfoo.so")
            .build();
        self.path(name)
    }

    pub fn versioned_library(&self, function: &str, version: &str) {
        let script = self.path(&format!("{function}.map"));
        fs::write(
            &script,
            format!("{version} {{ global: {function}; local: *; }};\n"),
        )
        .unwrap();
        let soname = format!("lib{function}.so");
        self.compile(
            &format!("lib/{soname}"),
            &format!("int {function}(void) {{ return 0; }}\n"),
        )
        .shared_library(&soname)
        .arg(format!("-Wl,--version-script={}", script.display()))
        .build();
    }
}

pub struct Compilation {
    command: Command,
    output: PathBuf,
}

impl Compilation {
    pub fn arg(mut self, arg: impl AsRef<OsStr>) -> Self {
        self.command.arg(arg);
        self
    }

    pub fn shared_library(self, soname: &str) -> Self {
        self.arg("-shared")
            .arg("-fPIC")
            .arg(format!("-Wl,-soname,{soname}"))
    }

    pub fn link(self, dir: &Path, library: &str) -> Self {
        self.arg(format!("-L{}", dir.display()))
            .arg(format!("-l{library}"))
    }

    pub fn rpath(self, value: impl Display) -> Self {
        self.arg("-Wl,--disable-new-dtags")
            .arg(format!("-Wl,-rpath,{value}"))
    }

    pub fn runpath(self, value: impl Display) -> Self {
        self.arg("-Wl,--enable-new-dtags")
            .arg(format!("-Wl,-rpath,{value}"))
    }

    pub fn build(mut self) -> PathBuf {
        let status = self.command.status().expect("can't run the C compiler");
        assert!(status.success(), "can't build {:?}", self.output);
        self.output
    }
}

pub struct Outcome {
    pub stdout: String,
    pub stderr: String,
}

pub trait Expect {
    fn succeeds(&mut self) -> Outcome;
    fn fails(&mut self) -> Outcome;
}

impl Expect for Command {
    fn succeeds(&mut self) -> Outcome {
        let (success, outcome) = run(self);
        assert!(success, "{self:?} failed: {}", outcome.stderr);
        outcome
    }

    fn fails(&mut self) -> Outcome {
        let (success, outcome) = run(self);
        assert!(!success, "{self:?} succeeded: {}", outcome.stdout);
        outcome
    }
}

fn run(command: &mut Command) -> (bool, Outcome) {
    let output = command.output().expect("can't run the command");
    let outcome = Outcome {
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    };
    (output.status.success(), outcome)
}

pub fn patchelf() -> Command {
    Command::new(env!("CARGO_BIN_EXE_lief-patchelf"))
}

pub fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap()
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

pub fn disable_gnu_stack(path: &Path) {
    const PT_NULL: u32 = 0;
    const PT_GNU_STACK: u32 = 0x6474_e551;
    let mut content = read(path);
    assert_eq!(
        content[..6],
        *b"\x7fELF\x02\x01",
        "{path:?} is not an ELF64 LSB file"
    );
    let field = |offset: usize, size: usize| -> usize {
        let mut bytes = [0u8; 8];
        bytes[..size].copy_from_slice(&content[offset..offset + size]);
        usize::try_from(u64::from_le_bytes(bytes)).unwrap()
    };
    let (phoff, phentsize, phnum) = (field(0x20, 8), field(0x36, 2), field(0x38, 2));
    let gnu_stack = (0..phnum)
        .map(|index| phoff + index * phentsize)
        .find(|&phdr| field(phdr, 4) == PT_GNU_STACK as usize)
        .expect("no PT_GNU_STACK segment");
    content[gnu_stack..gnu_stack + 4].copy_from_slice(&PT_NULL.to_le_bytes());
    fs::write(path, content).unwrap();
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
