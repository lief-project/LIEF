use anyhow::{Context, Ok, Result};
use clap::{Arg, ArgAction, ArgGroup, ArgMatches, Command, value_parser};
use clap_complete::aot::{Generator, Shell, generate};
use indoc::indoc;
use lief::elf::{Segment, dynamic};
use lief::generic::Symbol;
use lief::{
    self,
    elf::{header, segment},
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use thiserror::Error;

use common::version::get_lief_version;

static DEBUG: AtomicBool = AtomicBool::new(false);

const DYNAMIC_PRINTERS: &str = "dynamic-printers";
const DYNAMIC_MODIFIERS: &str = "dynamic-modifiers";

fn debug(msg: &str) {
    if DEBUG.load(Ordering::Relaxed) {
        eprintln!("{msg}");
    }
}

fn warn(msg: &str) {
    lief::logging::log(lief::logging::Level::Warn, msg);
}

struct PatchContext {
    pub elf: lief::elf::Binary,
    pub options: ArgMatches,
    pub modified: bool,
    pub input: PathBuf,
    pub output: PathBuf,
}

impl PatchContext {
    pub fn new(input: &Path, options: &ArgMatches, output: &Path) -> Result<PatchContext> {
        let mut parser_config = lief::elf::parser_config::Config::default();
        if let Some(pagesize) = options.get_one::<u64>("page-size") {
            parser_config.page_size = *pagesize;
        }

        let str_path = input
            .to_str()
            .with_context(|| format!("Can't convert {input:?} into a string"))?;
        let elf = lief::elf::parse_with_config(str_path, &parser_config)
            .with_context(|| format!("Can't parse ELF: {input:?}"))?;
        Ok(Self {
            elf,
            options: options.clone(),
            modified: false,
            input: input.to_path_buf(),
            output: output.to_path_buf(),
        })
    }

    pub fn process(&mut self) -> Result<()> {
        debug(&format!("patching ELF file {:?}", self.input));
        if self.options.get_flag("no-sort") {
            lief::logging::log(
                lief::logging::Level::Warn,
                "--no-sort is not supported by LIEF",
            )
        }

        let has_dynamic = self.check_dynamic()?;
        self.process_print(has_dynamic)?;
        self.update_soname()?;
        self.update_osabi()?;
        self.update_interpreter()?;
        self.update_rpath()?;
        self.update_needed()?;
        self.update_symbol_version()?;
        self.update_execstack()?;
        self.rename_dynamic_symbols()?;
        self.add_debug_tag()?;
        self.update_defaultlibs()?;

        if self.modified {
            let content = self.elf.write_to_bytes();
            if content.is_empty() {
                return Err(PatchElfError::Other(format!(
                    "can't rebuild {:?} (see the LIEF errors above)",
                    self.input
                ))
                .into());
            }
            write_file(&self.output, &content)?;
        } else if self.options.contains_id("output") {
            let content =
                fs::read(&self.input).with_context(|| format!("can't read {:?}", self.input))?;
            write_file(&self.output, &content)?;
        }
        Ok(())
    }

    /// Like patchelf, fail if an option needs the dynamic section that is not present (e.g. static binary).
    ///
    /// Return false if the section exists but has no content and it is only printed.
    fn check_dynamic(&self) -> Result<bool> {
        let modify = self.options.contains_id(DYNAMIC_MODIFIERS);
        let print = self.options.contains_id(DYNAMIC_PRINTERS);
        if !modify && !print {
            return Ok(true);
        }

        match self.elf.segment_by_type(segment::Type::DYNAMIC) {
            None => Err(PatchElfError::Other(format!(
                "{:?} has no dynamic section: it is most likely statically linked",
                self.input
            ))
            .into()),
            Some(seg) if seg.physical_size() == 0 => {
                if modify {
                    return Err(PatchElfError::Other(format!(
                        "the dynamic section of {:?} has no content (separate debug info?)",
                        self.input
                    ))
                    .into());
                }
                debug("the dynamic section has no content");
                Ok(false)
            }
            Some(_) => Ok(true),
        }
    }

    /// Return the interpreter or an error if the binary does not use one
    fn interpreter(&self) -> Result<String> {
        if !self.elf.has_segment_type(segment::Type::INTERP) {
            return Err(PatchElfError::Other(format!(
                "{:?} has no PT_INTERP segment: it is most likely statically linked",
                self.input
            ))
            .into());
        }
        Ok(self.elf.interpreter())
    }

    fn update_interpreter(&mut self) -> Result<()> {
        if let Some(interpreter) = self.options.get_one::<String>("interpreter") {
            if self.interpreter()? == *interpreter {
                debug("given interpreter is already set");
                return Ok(());
            }
            self.elf.set_interpreter(interpreter);
            self.modified = true;
        }
        Ok(())
    }

    fn add_debug_tag(&mut self) -> Result<()> {
        if !self.options.get_flag("add-debug-tag") {
            return Ok(());
        }

        if self
            .elf
            .dynamic_entry_by_tag(dynamic::Tag::DEBUG_TAG)
            .is_none()
        {
            self.modified = true;
            self.elf
                .add_dynamic_entry(&dynamic::Entries::with_tag(dynamic::Tag::DEBUG_TAG));
        }

        Ok(())
    }

    fn process_print(&mut self, has_dynamic: bool) -> Result<()> {
        if self.options.get_flag("print-interpreter") {
            println!("{}", self.interpreter()?);
        }

        if self.options.get_flag("print-os-abi") {
            let os_abi = u32::from(self.elf.header().identity_os_abi());
            match OS_ABIS.iter().find(|(value, ..)| *value == os_abi) {
                Some((_, name, _)) => println!("{name}"),
                None => println!("{os_abi:#04x}"),
            }
        }

        if self.options.get_flag("print-soname") {
            match self.elf.dynamic_entry_by_tag(dynamic::Tag::SONAME) {
                Some(dynamic::Entries::SharedObject(so)) if !so.name().is_empty() => {
                    println!("{}", so.name());
                }
                Some(_) => debug("DT_SONAME is empty"),
                None => debug("no DT_SONAME found"),
            }
        }

        if self.options.get_flag("print-rpath") && has_dynamic {
            for dt in self.elf.dynamic_entries() {
                match dt {
                    dynamic::Entries::Rpath(e) => println!("{} (legacy)", e.rpath()),
                    dynamic::Entries::RunPath(e) => println!("{}", e.runpath()),
                    _ => {}
                }
            }
        }

        if self.options.get_flag("print-needed") {
            for entry in self.elf.dynamic_entries() {
                if let dynamic::Entries::Library(lib) = entry {
                    println!("{}", lib.name());
                }
            }
        }

        if self.options.get_flag("print-execstack") {
            let mut result = '?';
            if let Some(gnu_stack) = self.elf.segment_by_type(segment::Type::GNU_STACK) {
                let flags = segment::Flags::from_value(gnu_stack.flags());
                if (flags & segment::Flags::X) == segment::Flags::X {
                    result = 'X';
                } else {
                    result = '-';
                }
            }
            println!("execstack: {result}")
        }
        Ok(())
    }

    fn update_soname(&mut self) -> Result<()> {
        let Some(soname) = self.options.get_one::<String>("set-soname") else {
            return Ok(());
        };

        if let Some(dynamic::Entries::SharedObject(mut so)) =
            self.elf.dynamic_entry_by_tag(dynamic::Tag::SONAME)
        {
            if so.name() == *soname {
                debug("current and new SONAME are equal");
                return Ok(());
            }
            so.set_name(soname);
        } else {
            self.elf
                .add_dynamic_entry(&dynamic::SharedObject::new(soname));
        }
        self.modified = true;
        Ok(())
    }

    fn update_osabi(&mut self) -> Result<()> {
        let Some(new_osabi) = self.options.get_one::<String>("set-os-abi") else {
            return Ok(());
        };
        let new_osabi = new_osabi.trim().to_lowercase();
        let Some((value, ..)) = OS_ABIS
            .iter()
            .find(|(_, _, aliases)| aliases.contains(&new_osabi.as_str()))
        else {
            return Err(PatchElfError::Other("unrecognized OS ABI".to_string()).into());
        };
        if u32::from(self.elf.header().identity_os_abi()) == *value {
            debug("current and requested OS ABIs are equal");
            return Ok(());
        }
        self.elf.header().set_osabi(header::OsAbi::from(*value));
        self.modified = true;
        Ok(())
    }

    /// Transform the given rpath to only keep the directories that contain the needed libraries
    fn shrink_rpath(&self, rpath: &str, needed: &[String]) -> String {
        let allowed_prefixes: Vec<&str> = self
            .options
            .get_many::<String>("allowed-rpath-prefixes")
            .into_iter()
            .flatten()
            .flat_map(|prefixes| split_colon(prefixes))
            .collect();

        // Only consider the libraries that could be loaded by this binary
        let ident = elf_ident(&self.elf);

        let mut found = vec![false; needed.len()];
        let new_rpath: Vec<&str> = split_colon(rpath)
            .into_iter()
            .filter(|path| {
                // Non-absolute entries (e.g. $ORIGIN) are kept as is
                if !path.is_empty() && !path.starts_with('/') {
                    return true;
                }

                if !allowed_prefixes.is_empty()
                    && !allowed_prefixes.iter().any(|e| path.starts_with(e))
                {
                    debug(&format!(
                        "removing directory '{path}' from RPATH because of non-allowed prefix"
                    ));
                    return false;
                }

                let mut keep = false;
                for (lib, lib_found) in needed.iter().zip(found.iter_mut()) {
                    if *lib_found {
                        continue;
                    }
                    let lib_path = Path::new(path).join(lib);
                    if !lib_path.exists() {
                        continue;
                    }
                    let lib_ident = lief::elf::parse(&lib_path).map(|elf| elf_ident(&elf));
                    if lib_ident == Some(ident) {
                        *lib_found = true;
                        keep = true;
                    } else {
                        debug(&format!(
                            "ignoring library '{}' because its ELF class or machine differs",
                            lib_path.display()
                        ));
                    }
                }
                if !keep {
                    debug(&format!("removing directory '{path}' from RPATH"));
                }
                keep
            })
            .collect();

        new_rpath.join(":")
    }

    fn update_rpath(&mut self) -> Result<()> {
        let mut rpath = None;
        let mut runpath = None;
        let mut needed = Vec::new();
        for entry in self.elf.dynamic_entries() {
            match entry {
                dynamic::Entries::Rpath(e) => rpath = Some(e.rpath()),
                dynamic::Entries::RunPath(e) => runpath = Some(e.runpath()),
                dynamic::Entries::Library(lib) => needed.push(lib.name()),
                _ => {}
            }
        }
        let has_rpath = rpath.is_some();
        let has_runpath = runpath.is_some();

        let current = runpath.or(rpath);

        let shrink = self.options.get_flag("shrink-rpath");

        if self.options.get_flag("remove-rpath") && !shrink {
            if current.is_none() {
                debug("no RPATH to delete");
                return Ok(());
            }
            self.elf.remove_dynamic_entries_by_tag(dynamic::Tag::RPATH);
            self.elf
                .remove_dynamic_entries_by_tag(dynamic::Tag::RUNPATH);
            self.modified = true;

            return Ok(());
        }

        let requested = if let Some(value) = self.options.get_one::<String>("set-rpath") {
            Some(value.clone())
        } else if let Some(paths) = self.options.get_many::<String>("add-rpath") {
            let mut dirs: Vec<&str> = current
                .as_deref()
                .into_iter()
                .filter(|s| !s.is_empty())
                .flat_map(|s| split_colon(s))
                .collect();

            for dir in paths.flat_map(|path| split_colon(path)) {
                if !dirs.contains(&dir) {
                    dirs.push(dir);
                }
            }
            Some(dirs.join(":"))
        } else {
            None
        };

        let new_rpath = if shrink {
            let Some(rpath) = requested.as_ref().or(current.as_ref()) else {
                debug("no RPATH to shrink");
                return Ok(());
            };
            self.shrink_rpath(rpath, &needed)
        } else if let Some(rpath) = requested {
            rpath
        } else {
            return Ok(());
        };

        let (use_rpath, use_runpath) = if self.options.get_flag("force-rpath") {
            (true, false)
        } else {
            (has_rpath && has_runpath, true)
        };

        if current.as_deref() == Some(new_rpath.as_str())
            && use_rpath == has_rpath
            && use_runpath == has_runpath
        {
            debug("RPATH is unchanged");
            return Ok(());
        }

        debug(&format!("new rpath is '{new_rpath}'"));
        self.modified = true;
        self.elf.dynamic_entries().for_each(|entry| match entry {
            dynamic::Entries::Rpath(mut e) if use_rpath => e.set_rpath(&new_rpath),
            dynamic::Entries::RunPath(mut e) if use_runpath => e.set_runpath(&new_rpath),
            _ => {}
        });

        if !use_rpath {
            self.elf.remove_dynamic_entries_by_tag(dynamic::Tag::RPATH);
        } else if !has_rpath {
            self.elf.add_dynamic_entry(&dynamic::Rpath::new(&new_rpath));
        }

        if !use_runpath {
            self.elf
                .remove_dynamic_entries_by_tag(dynamic::Tag::RUNPATH);
        } else if !has_runpath {
            self.elf
                .add_dynamic_entry(&dynamic::RunPath::new(&new_rpath));
        }

        Ok(())
    }

    fn needed_libraries(&self) -> Vec<String> {
        self.elf
            .dynamic_entries()
            .filter_map(|e| match e {
                dynamic::Entries::Library(lib) => Some(lib.name()),
                _ => None,
            })
            .collect()
    }

    fn update_needed(&mut self) -> Result<()> {
        // Process --remove-needed, --replace-needed and --add-needed (in this
        // order, like patchelf)
        if let Some(libs) = self.options.get_many::<String>("remove-needed") {
            let libs: HashSet<String> = libs.cloned().collect();

            let removed = self.elf.remove_dynamic_entry_if(
                |e| matches!(e, dynamic::Entries::Library(lib) if libs.contains(&lib.name())),
            );

            if removed > 0 {
                self.modified = true;
                // Remove the version requirements if the library is no longer tied to the binary
                for lib in &libs {
                    if !self.elf.has_library(lib) {
                        self.elf.remove_version_requirement(lib);
                    }
                }
            }
        }

        if let Some(values) = self.options.get_many::<String>("replace-needed") {
            let values: Vec<&String> = values.collect();

            let replacements: HashMap<&str, &str> = values
                .chunks(2)
                .map(|e| (e[0].as_str(), e[1].as_str()))
                .collect();

            for entry in self.elf.dynamic_entries() {
                if let dynamic::Entries::Library(mut lib) = entry {
                    let name = lib.name();
                    match replacements.get(name.as_str()) {
                        Some(new) if *new != name => {
                            debug(&format!("replacing DT_NEEDED entry '{name}' with '{new}'"));
                            lib.set_name(new);
                            self.modified = true;
                        }
                        _ => {}
                    }
                }
            }

            for mut req in self.elf.symbols_version_requirement() {
                let name = req.name();
                match replacements.get(name.as_str()) {
                    Some(new) if *new != name => {
                        debug(&format!(
                            "replacing .gnu.version_r entry '{name}' with '{new}'"
                        ));
                        req.set_name(new);
                        self.modified = true;
                    }
                    _ => {}
                }
            }
        }

        if let Some(libs) = self.options.get_many::<String>("add-needed") {
            let mut new_libs: Vec<String> = Vec::new();
            for lib in libs {
                if !new_libs.contains(lib) {
                    new_libs.push(lib.clone());
                }
            }

            // Like patchelf, the new libraries are loaded first and a library which
            // is already needed is moved instead of being duplicated.
            let current = self.needed_libraries();
            let mut expected = new_libs.clone();
            expected.extend(current.iter().filter(|e| !new_libs.contains(e)).cloned());

            if expected != current {
                self.elf.remove_dynamic_entry_if(
                    |e| matches!(e, dynamic::Entries::Library(lib) if new_libs.contains(&lib.name())),
                );

                for (idx, lib) in new_libs.iter().enumerate() {
                    self.elf.add_library_at(lib, idx);
                }

                self.modified = true;
            }
        }

        Ok(())
    }

    fn update_symbol_version(&mut self) -> Result<()> {
        if let Some(names) = self.options.get_many::<String>("clear-symbol-version") {
            let names: HashSet<String> = names.cloned().collect();
            let mut cleared = HashSet::new();

            for sym in self.elf.dynamic_symbols() {
                let name = sym.name();
                if !names.contains(&name) {
                    continue;
                }

                if let Some(mut version) = sym.symbol_version() {
                    if version.value() != 1 {
                        debug(&format!("clearing symbol version for {name}"));
                        cleared.insert(version.version());
                        version.as_global();
                        self.modified = true;
                    }
                }
            }
            self.remove_unused_version_requirements(&cleared);
        }

        if let Some(values) = self.options.get_many::<String>("remove-needed-version") {
            let values: Vec<&String> = values.collect();
            for (libname, version) in values.chunks(2).map(|c| (c[0], c[1])) {
                let Some(mut req) = self.elf.find_version_requirement(libname) else {
                    warn(&format!("{libname} has no version requirement"));
                    continue;
                };

                let Some(index) = req.find_aux(version).map(|aux| aux.other()) else {
                    warn(&format!("{libname} does not require the version {version}"));
                    continue;
                };

                for sym in self.elf.dynamic_symbols() {
                    if let Some(mut sym_version) = sym.symbol_version() {
                        if sym_version.version() == index {
                            sym_version.as_global();
                        }
                    }
                }
                req.remove_aux_requirement_by_name(version);
                self.modified = true;
            }
        }
        Ok(())
    }

    fn remove_unused_version_requirements(&mut self, indices: &HashSet<u16>) {
        let used: HashSet<u16> = self
            .elf
            .dynamic_symbols()
            .filter_map(|sym| sym.symbol_version().map(|version| version.version()))
            .collect();

        let mut unused = Vec::new();

        for req in self.elf.symbols_version_requirement() {
            for aux in req.auxiliary_symbols() {
                let index = aux.index();
                if indices.contains(&index) && !used.contains(&index) {
                    unused.push((req.name(), aux.name()));
                }
            }
        }
        for (libname, version) in unused {
            debug(&format!(
                "removing the unused version {version} required from {libname}"
            ));
            if let Some(mut req) = self.elf.find_version_requirement(&libname) {
                req.remove_aux_requirement_by_name(&version);
            }
        }
    }

    fn update_defaultlibs(&mut self) -> Result<()> {
        if !self.options.get_flag("no-default-lib") {
            return Ok(());
        }
        if let Some(dynamic::Entries::Flags(mut flags)) =
            self.elf.dynamic_entry_by_tag(dynamic::Tag::FLAGS_1)
        {
            if flags.flags().contains(dynamic::DtFlags::NODEFLIB) {
                return Ok(());
            }
            flags.add_flag(dynamic::DtFlags::NODEFLIB);
        } else {
            self.elf
                .add_dynamic_entry(&dynamic::Flags::create(dynamic::DtFlags::NODEFLIB));
        }
        self.modified = true;
        Ok(())
    }

    fn update_execstack(&mut self) -> Result<()> {
        // Follow patchelf precedence: --print-execstack takes precedence over
        // --clear-execstack which takes precedence over --set-execstack
        if self.options.get_flag("print-execstack") {
            return Ok(());
        }
        let clear = self.options.get_flag("clear-execstack");
        if !clear && !self.options.get_flag("set-execstack") {
            return Ok(());
        }

        if let Some(mut seg) = self.elf.segment_by_type(segment::Type::GNU_STACK) {
            let flags = segment::Flags::from_value(seg.flags());
            let new_flags = if clear {
                flags - segment::Flags::X
            } else {
                flags | segment::Flags::X
            };

            if new_flags != flags {
                seg.set_flags(new_flags);
                self.modified = true;
            }
            return Ok(());
        }

        let mut flags = segment::Flags::R | segment::Flags::W;
        if !clear {
            flags |= segment::Flags::X;
        }
        let mut gnu_stack = Segment::new();
        gnu_stack.set_type(segment::Type::GNU_STACK);
        gnu_stack.set_flags(flags);
        gnu_stack.set_alignment(1);

        self.elf
            .add_segment(&gnu_stack)
            .context("can't add a PT_GNU_STACK segment")?;
        self.modified = true;
        Ok(())
    }

    fn rename_dynamic_symbols(&mut self) -> Result<()> {
        let Some(map_file) = self.options.get_one::<PathBuf>("rename-dynamic-symbols") else {
            return Ok(());
        };

        let content = fs::read_to_string(map_file)
            .with_context(|| format!("can't read the map file {map_file:?}"))?;

        let mut renames: HashMap<&str, &str> = HashMap::new();

        for (idx, line) in content.lines().enumerate() {
            let lineno = idx + 1;
            let mut names = line.split_whitespace();
            let Some(from) = names.next() else {
                continue;
            };
            let error = |msg: String| {
                Err(PatchElfError::Other(format!("{}:{lineno}: {msg}", map_file.display())).into())
            };
            let Some(to) = names.next() else {
                return error("Map file line is missing the second element".to_string());
            };
            if renames.contains_key(from) {
                return error(format!("Name '{from}' appears twice in the map file"));
            }
            if from.contains('@') || to.contains('@') {
                return error(format!("Name pair contains version tag: {from} {to}"));
            }
            renames.insert(from, to);
        }

        for mut sym in self.elf.dynamic_symbols() {
            let name = sym.name();
            if let Some(new_name) = renames.get(name.as_str()) {
                debug(&format!("renaming dynamic symbol {name} to {new_name}"));
                sym.set_name(new_name);
                self.modified = true;
            }
        }
        Ok(())
    }
}

/// Follow the patchelf behavior: an existing file is truncated while a new one is created with `0o777`
fn write_file(path: &Path, content: &[u8]) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o777);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("can't open {path:?} for writing"))?;
    file.write_all(content)
        .with_context(|| format!("can't write {path:?}"))?;
    Ok(())
}

#[rustfmt::skip]
const OS_ABIS: &[(u32, &str, &[&str])] = &[
    (0,  "System V", &["system v", "system-v", "sysv"]),
    (1,  "HP-UX",    &["hp-ux"]),
    (2,  "NetBSD",   &["netbsd"]),
    (3,  "Linux",    &["linux", "gnu"]),
    (4,  "GNU Hurd", &["gnu hurd", "gnu-hurd", "hurd"]),
    (6,  "Solaris",  &["solaris"]),
    (7,  "AIX",      &["aix"]),
    (8,  "IRIX",     &["irix"]),
    (9,  "FreeBSD",  &["freebsd"]),
    (10, "Tru64",   &["tru64"]),
    (12, "OpenBSD", &["openbsd"]),
    (13, "OpenVMS", &["openvms"]),
];

fn split_colon(value: &str) -> Vec<&str> {
    let mut parts: Vec<&str> = value.split(':').collect();
    if parts.last() == Some(&"") {
        parts.pop();
    }
    parts
}

fn elf_ident(elf: &lief::elf::Binary) -> (header::Class, header::ElfData, header::Arch) {
    let header = elf.header();
    (
        header.identity_class(),
        header.identity_data(),
        header.machine_type(),
    )
}

fn print_completions<G: Generator>(generator: G, cmd: &mut Command) {
    generate(
        generator,
        cmd,
        cmd.get_name().to_string(),
        &mut io::stdout(),
    );
}

fn parse_page_size(value: &str) -> Result<u64, String> {
    value
        .parse::<u64>()
        .ok()
        .filter(|size| size.is_power_of_two())
        .ok_or_else(|| "the page size must be a power of two".to_string())
}

fn resolve_args(arg: &str) -> Result<String, String> {
    match arg.strip_prefix('@') {
        Some(path) => {
            fs::read_to_string(path).map_err(|e| format!("getting info about '{path}': {e}"))
        }
        None => Result::Ok(arg.to_string()),
    }
}

fn build_cli() -> Command {
    Command::new("lief-patchelf")
        .about("Patchelf based on LIEF")
        .arg_required_else_help(true)
        .version(get_lief_version())
        .group(ArgGroup::new(DYNAMIC_PRINTERS).multiple(true))
        .group(ArgGroup::new(DYNAMIC_MODIFIERS).multiple(true))
        .arg(
            Arg::new("interpreter")
                .long("set-interpreter")
                .alias("interpreter")
                .help("Change the interpreter")
                .value_parser(resolve_args)
                .value_name("INTERPRETER")
                .help("Change the dynamic loader ('ELF interpreter') of executable given to INTERPRETER.")
                .action(ArgAction::Set),
        )
        .arg(
            Arg::new("page-size")
                .long("page-size")
                .action(ArgAction::Set)
                .value_name("SIZE")
                .help("Uses the given page size instead of the default")
                .value_parser(parse_page_size),
        )
        .arg(
            Arg::new("print-interpreter")
                .long("print-interpreter")
                .help("Prints the ELF interpreter of the executable. (e.g. `/lib64/ld-linux-x86-64.so.2`)")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("print-os-abi")
                .long("print-os-abi")
                .help("Prints the OS ABI of the executable (`EI_OSABI` field of an ELF file).")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("set-os-abi")
                .long("set-os-abi")
                .help("Changes the OS ABI of the executable (`EI_OSABI` field of an ELF file).")
                .long_help(indoc! {r#"
                Changes the OS ABI of the executable (EI_OSABI field of an ELF file).

                The ABI parameter is pretty flexible. For example, you can specify it
                as a "Linux", "linux", or even "lInUx" - all those names will set `EI_OSABI`
                field of the ELF header to the value "3", which corresponds to Linux OS ABI.
                The same applies to other ABI names - System V, FreeBSD, Solaris, etc.
                "#})
                .value_parser(resolve_args)
                .action(ArgAction::Set),
        )
        .arg(
            Arg::new("print-soname")
                .long("print-soname")
                .help("Prints DT_SONAME entry of .dynamic section or nothing if it is missing.")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("set-soname")
                .long("set-soname")
                .group(DYNAMIC_MODIFIERS)
                .help("Sets DT_SONAME entry of a library to SONAME.")
                .value_parser(resolve_args)
                .value_name("SONAME")
                .action(ArgAction::Set),
        )
        .arg(
            Arg::new("print-rpath")
                .long("print-rpath")
                .group(DYNAMIC_PRINTERS)
                .help("Prints the DT_RUNPATH or DT_RPATH for an executable or library.")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("set-rpath")
                .long("set-rpath")
                .group(DYNAMIC_MODIFIERS)
                .conflicts_with("add-rpath")
                .value_parser(resolve_args)
                .help("Change the `DT_RUNPATH` of the executable or library to RUNPATH.")
                .value_name("RUNPATH")
                .action(ArgAction::Set),
        )
        .arg(
            Arg::new("add-rpath")
                .long("add-rpath")
                .group(DYNAMIC_MODIFIERS)
                .value_parser(resolve_args)
                .value_name("RUNPATH")
                .help("Add RUNPATH to the existing DT_RUNPATH of the executable or library.")
                .action(ArgAction::Append),
        )
        .arg(
            Arg::new("shrink-rpath")
                .long("shrink-rpath")
                .group(DYNAMIC_MODIFIERS)
                .help(indoc! {"
                Remove from the DT_RUNPATH or DT_RPATH all directories that do not contain a
                library referenced by DT_NEEDED fields of the executable or library.
                "})
                .long_help(indoc! {"
                Remove from the DT_RUNPATH or DT_RPATH all directories that do not contain a
                library referenced by DT_NEEDED fields of the executable or library.

                For instance, if an executable references one library libfoo.so, has
                an RPATH `/lib:/usr/lib:/foo/lib`, and `libfoo.so` can only be found
                in `/foo/lib`, then the new RPATH will be `/foo/lib`.
                "})
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("remove-rpath")
                .long("remove-rpath")
                .group(DYNAMIC_MODIFIERS)
                .help("Removes the DT_RPATH or DT_RUNPATH entry of the executable or library.")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("allowed-rpath-prefixes")
                .long("allowed-rpath-prefixes")
                .value_parser(resolve_args)
                .value_name("PREFIXES")
                .long_help(indoc! {"
                Combined with the `--shrink-rpath` option, this can be used for
                further rpath tuning. For instance, if an executable has an RPATH
                `/tmp/build-foo/.libs:/foo/lib`, it is probably desirable to keep
                the `/foo/lib` reference instead of the `/tmp` entry.
                "})
                .action(ArgAction::Append),
        )
        .arg(
            Arg::new("force-rpath")
                .long("force-rpath")
                .help("Forces the use of the obsolete DT_RPATH in the file instead of DT_RUNPATH \
                      By default DT_RPATH is converted to DT_RUNPATH.")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("print-needed")
                .long("print-needed")
                .group(DYNAMIC_PRINTERS)
                .help("Prints all DT_NEEDED entries of the executable.")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("add-needed")
                .long("add-needed")
                .group(DYNAMIC_MODIFIERS)
                .help("Adds a declared dependency on a dynamic library (DT_NEEDED). \
                      This option can be given multiple times.")
                .value_parser(resolve_args)
                .value_name("LIBRARY")
                .action(ArgAction::Append),
        )
        .arg(
            Arg::new("remove-needed")
                .long("remove-needed")
                .group(DYNAMIC_MODIFIERS)
                .help("Removes a declared dependency on LIBRARY (DT_NEEDED entry). This option can \
                      be given multiple times.")
                .value_parser(resolve_args)
                .value_name("LIBRARY")
                .action(ArgAction::Append),
        )
        .arg(
            Arg::new("replace-needed")
                .long("replace-needed")
                .group(DYNAMIC_MODIFIERS)
                .value_parser(resolve_args)
                .action(ArgAction::Append)
                .value_names(vec!["LIB_ORIG", "LIB_NEW"])
                .help("Replaces a declared dependency on a dynamic library with another one (DT_NEEDED).\
                      This option can be given multiple times.")
                .num_args(2),
        )
        .arg(
            Arg::new("clear-symbol-version")
                .long("clear-symbol-version")
                .group(DYNAMIC_MODIFIERS)
                .value_parser(resolve_args)
                .help(indoc! {"
                Clear the symbol version requirement for the given symbol name. This option can be
                given multiple times.
                "})
                .action(ArgAction::Append),
        )
        .arg(
            Arg::new("remove-needed-version")
                .long("remove-needed-version")
                .group(DYNAMIC_MODIFIERS)
                .value_parser(resolve_args)
                .help(indoc! {"
                Removes VERSION_SYMBOL from LIBRARY in .gnu.version_r and resets entries referenced
                the version in .gnu.version, could be used to remove symbol versioning. LIBRARY and
                VERSION_SYMBOL can be retrieved from the output of `readelf -V`.
                "})
                .num_args(2)
                .value_names(vec!["LIBRARY", "VERSION_SYMBOL"])
                .action(ArgAction::Append),
        )
        .arg(
            Arg::new("print-execstack")
                .long("print-execstack")
                .help("Prints the state of the executable flag of the GNU_STACK program header, if present.")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("clear-execstack")
                .long("clear-execstack")
                .help("Clears the executable flag of the GNU_STACK program header, or adds a new header.")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("set-execstack")
                .long("set-execstack")
                .help("Sets the executable flag of the GNU_STACK program header, or adds a new header.")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("output")
                .short('o')
                .long("output")
                .action(ArgAction::Set)
                .value_parser(clap::value_parser!(std::path::PathBuf)),
        )
        .arg(
            Arg::new("no-sort")
                .long("no-sort")
                .long_help(indoc! {"
                Do not sort program headers or section headers. This is useful when debugging
                patchelf, because it makes it easier to read diffs of the output of `readelf -a`.
                "})
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("debug")
                .long("debug")
                .help("Prints details of the changes made to the input file.")
                .action(ArgAction::SetTrue))
        .arg(
            Arg::new("no-default-lib")
                .long("no-default-lib")
                .group(DYNAMIC_MODIFIERS)
                .help("Marks the object so that the search for dependencies of this object will \
                      ignore any default library search paths.")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("no-clobber-old-sections")
                .long("no-clobber-old-sections")
                .long_help(indoc! {"
                Do not clobber old section values.

                patchelf defaults to overwriting replaced header sections with garbage to ensure they are not
                used accidentally. This option allows to opt out of that behavior, so that binaries that attempt
                to read their own headers from a fixed offset (e.g. Firefox) continue working.

                Use sparingly and with caution.
                "})
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("add-debug-tag")
                .long("add-debug-tag")
                .group(DYNAMIC_MODIFIERS)
                .help("Adds DT_DEBUG tag to the `.dynamic` section")
                .long_help(indoc! {"
                Adds DT_DEBUG tag to the `.dynamic` section if not yet present in an ELF
                object. A shared library (-shared) by default does not receive DT_DEBUG tag.
                This means that when a shared library has an entry point (so that it
                can be run as an executable), the debugger does not connect to it correctly and
                symbols are not resolved.
                "})
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("rename-dynamic-symbols")
                .long("rename-dynamic-symbols")
                .group(DYNAMIC_MODIFIERS)
                .action(ArgAction::Set)
                .help("Renames dynamic symbols")
                .long_help(indoc! {"
                Renames dynamic symbols. The name map file should contain lines
                with the old and the new name separated by spaces like this:

                old_name new_name

                Symbol names do not contain version specifier that are also shown in the output of
                the nm -D command from binutils.
                So instead of the name `write@GLIBC_2.2.5` it is just `write`.
                "})
                .value_parser(clap::value_parser!(std::path::PathBuf)),
        )
        .arg(
            Arg::new("generator")
                .long("generate")
                .hide(true)
                .action(ArgAction::Set)
                .value_parser(value_parser!(Shell)),
        )
        .arg(
            Arg::new("generate-manpage")
                .long("generate-manpage")
                .hide(true)
                .action(ArgAction::Set)
                .value_parser(clap::value_parser!(std::path::PathBuf)),
        )
        .arg(
            Arg::new("filenames")
                .action(ArgAction::Set)
                .num_args(1..)
                .value_parser(clap::value_parser!(std::path::PathBuf)),
        )
}

#[derive(Error, Debug)]
pub enum PatchElfError {
    #[error("{0}")]
    Other(String),
}

fn main() -> Result<()> {
    let matches = build_cli().get_matches();

    if let Some(generator) = matches.get_one::<Shell>("generator").copied() {
        let mut cmd = build_cli();
        print_completions(generator, &mut cmd);
        return Ok(());
    }

    if let Some(man_path) = matches.get_one::<PathBuf>("generate-manpage") {
        let cmd = build_cli();
        let man = clap_mangen::Man::new(cmd);
        let mut buffer: Vec<u8> = Default::default();
        man.render(&mut buffer)?;

        std::fs::write(man_path, buffer)?;
        return Ok(());
    }

    let filenames = matches
        .get_many::<std::path::PathBuf>("filenames")
        .ok_or_else(|| PatchElfError::Other("Filenames error".to_string()))?;

    let filenames = filenames.collect::<Vec<_>>();

    lief::logging::set_level(lief::logging::Level::Warn);

    if matches.get_flag("debug") || std::env::var_os("PATCHELF_DEBUG").is_some() {
        DEBUG.store(true, Ordering::Relaxed);
        lief::logging::set_level(lief::logging::Level::Debug);
    }

    let opt_output = matches.get_one::<std::path::PathBuf>("output");
    if opt_output.is_some() && filenames.len() > 1 {
        return Err(PatchElfError::Other(
            "--output option only allowed with single input file".to_string(),
        )
        .into());
    }

    for filename in filenames {
        let output = {
            if let Some(out) = opt_output {
                out
            } else {
                filename
            }
        };
        let mut ctx = PatchContext::new(filename, &matches, output)?;
        ctx.process()?;
    }

    Ok(())
}
