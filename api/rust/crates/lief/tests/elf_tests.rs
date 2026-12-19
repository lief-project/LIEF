#![allow(warnings)]
mod utils;
use lief::Binary;
use lief::elf::Notes;
use lief::elf::builder::Config;
use lief::elf::dynamic;
use lief::elf::dynamic::DynamicEntry;
use lief::elf::note::NoteBase;
use lief::elf::relocation;
use lief::elf::segment;
use lief::generic::Binary as GenericBinary;
use lief::generic::Section;
use lief::generic::Symbol;
use lief::logging;
use std::env;

fn explore_elf(name: &str, elf: &lief::elf::Binary) {
    format!("{elf:?}");
    format!("{} {} {}", elf.entrypoint(), elf.imagebase(), elf.is_pie());
    format!(
        "{} {} {}",
        elf.has_nx(),
        elf.original_size(),
        elf.virtual_size()
    );
    format!("{}", elf.interpreter());

    for func in elf.functions() {
        format!("{func:?}");
    }

    if let Some(sysv) = elf.sysv_hash() {
        format!("{sysv:?}");
    }

    if let Some(text) = elf.section_by_name(".text") {
        format!("{text:?}");
    }

    if let Some(gnu) = elf.gnu_hash() {
        format!("{gnu:?}");
    }

    for section in elf.sections() {
        format!("Section: {section:?}: {section}");
        format!("Name: {}", section.name());
        format!("{}", section.content().len());
        format!("{size}", size = section.size());
        format!(
            "{virtual_address}",
            virtual_address = section.virtual_address()
        );
        format!("{offset}", offset = section.offset());
        if section.name() == ".text" && section.size() > 0 {
            assert!(!section.content().is_empty())
        }
    }

    for segment in elf.segments() {
        format!("{segment:?}: {segment}");
        if segment.p_type() == segment::Type::PHDR {
            assert!(!segment.content().is_empty())
        }
    }

    for sym in elf.exported_symbols() {
        format!("{sym:?}");
    }

    for sym in elf.imported_symbols() {
        format!("{sym:?}");
    }

    for sym in elf.symtab_symbols() {
        format!("{sym:?}");
    }

    for version in elf.symbols_version() {
        format!("{version:?}");
    }

    for note in elf.notes() {
        format!("{note:?}");
        #[allow(irrefutable_let_patterns)]
        if let Notes::Generic(generic) = note {
            assert!(!generic.description().is_empty());
            assert!(!generic.original_type() != 0);
        }
    }

    for reloc in elf.pltgot_relocations() {
        format!("{reloc:?}");
    }

    for reloc in elf.dynamic_relocations() {
        if reloc.encoding() == relocation::Encoding::REL {
            assert!(reloc.is_rel());
        }

        if reloc.encoding() == relocation::Encoding::RELA {
            assert!(reloc.is_rela());
        }
        format!("{reloc:?}");
    }

    for reloc in elf.object_relocations() {
        format!("{reloc:?}");
    }

    for reloc in elf.relocations() {
        format!("{reloc:?}");
    }

    for sym in elf.dynamic_symbols() {
        format!("{sym:?}: {sym}");
        format!("{}: {} ({})", sym.name(), sym.value(), sym.size());
        format!("{}", sym.demangled_name());
    }

    for sym_ver in elf.symbols_version() {
        format!("{sym_ver:?}");
    }

    for sym_def in elf.symbols_version_definition() {
        format!("{sym_def:?}");
        for aux in sym_def.auxiliary_symbols() {
            println!("{aux:?}");
        }
    }

    for sym_req in elf.symbols_version_requirement() {
        format!("{sym_req:?}");
        for aux in sym_req.auxiliary_symbols() {
            println!("{aux:?}");
        }
    }

    for entry in elf.dynamic_entries() {
        format!("{entry:?}");

        match entry {
            dynamic::Entries::Generic(generic) => {
                format!("{:?}: {}", generic.tag(), generic.value());
            }
            dynamic::Entries::Library(lib) => {
                format!("{:?}: {} {}", lib.tag(), lib.value(), lib.name());
            }
            dynamic::Entries::Array(array) => {
                format!("{:?}: {} {:?}", array.tag(), array.value(), array.array());
            }
            dynamic::Entries::Rpath(rpath) => {
                format!("{:?}: {}", rpath.tag(), rpath.rpath());
            }
            dynamic::Entries::RunPath(runpath) => {
                format!("{:?}: {}", runpath.tag(), runpath.runpath());
            }
            dynamic::Entries::SharedObject(shared) => {
                format!("{:?}: {}", shared.tag(), shared.name());
            }
            dynamic::Entries::Auxiliary(aux) => {
                format!("{:?}: {}", aux.tag(), aux.name());
            }
            dynamic::Entries::Filter(filter) => {
                format!("{:?}: {}", filter.tag(), filter.name());
            }
            dynamic::Entries::Flags(flags) => {
                format!("{:?}: {:?}", flags.tag(), flags.flags());
            }
        }
    }

    elf.get_relocated_dynamic_array(dynamic::Tag::INIT_ARRAY);
    elf.get_relocated_dynamic_array(dynamic::Tag::FINI_ARRAY);
    elf.get_relocated_dynamic_array(dynamic::Tag::PREINIT_ARRAY);

    if name == "ELF64_x86-64_library_libfreebl3.so" {
        assert!(elf.relocation_by_addr(0x1234).is_none());
        assert!(elf.relocation_by_addr(0x003369c01df0).is_some());

        assert!(elf.relocation_for_symbol("tooto").is_none());
        assert!(elf.relocation_for_symbol("_Jv_RegisterClasses").is_some());

        assert!(elf.dynamic_symbol_by_name("_Jv_RegisterClasses").is_some());
    }
    if name == "simple-gcc-c.bin" {
        assert!(elf.symtab_symbol_by_name("test.c").is_some());
        assert!(elf.get_library("libc.so.6").is_some());
        assert!(elf.get_library("libtoto.so").is_none());
        assert!(elf.virtual_address_to_offset(0x100000000).is_err());
        assert!(elf.virtual_address_to_offset(0x401000).is_ok());

        assert!(elf.segment_from_virtual_address(0x401000).is_some());
        assert!(elf.segment_from_virtual_address(0x100000000).is_none());

        assert!(elf.segment_from_offset(0).is_some());
        assert!(elf.segment_from_offset(0x100000000).is_none());

        assert!(
            elf.section_from_offset(0x318, /*skip_nobits*/ true)
                .is_some()
        );
        assert!(
            elf.section_from_offset(0x100000000, /*skip_nobits*/ true)
                .is_none()
        );

        assert!(
            elf.section_from_virtual_address(0x400318, /*skip_nobits*/ true)
                .is_some()
        );
        assert!(
            elf.section_from_virtual_address(0x100000000, /*skip_nobits*/ true)
                .is_none()
        );
        assert!(!elf.content_from_virtual_address(0x400318, 0x10).is_empty());

        assert!(
            elf.get_int_from_virtual_address::<i8>(0x401126)
                .expect("Read error")
                != 0
        );
        assert!(
            elf.get_int_from_virtual_address::<i16>(0x401126)
                .expect("Read error")
                != 0
        );
        assert!(
            elf.get_int_from_virtual_address::<u32>(0x401126)
                .expect("Read error")
                != 0
        );
        assert!(
            elf.get_int_from_virtual_address::<i64>(0x401126)
                .expect("Read error")
                != 0
        );
    }
}

fn test_with(bin_name: &str) {
    let path = utils::get_elf_sample(bin_name).unwrap();
    let path_str = path.to_str();
    if let Some(Binary::ELF(bin)) = Binary::parse(path_str.unwrap()) {
        explore_elf(bin_name, &bin);
    }

    // Test Read + Seek interface
    let mut file = std::fs::File::open(path).expect("Can't open the file");
    let binary = Binary::from(&mut file);
    assert!(matches!(binary, Some(Binary::ELF(_))));
}

#[test]
fn test_api() {
    let mut dir = env::temp_dir();
    dir.push("lief_elf_test.log");
    logging::set_path(dir.as_path());

    test_with("elf_reader.mips.elf");
    test_with("issue_975_aarch64.o");
    test_with("ELF_Core_issue_808.core");
    test_with("ELF64_x86-64_library_libfreebl3.so");
    test_with("ELF64_x86-64_binary_etterlog.bin");
    test_with("ELF64_x86-64_binary_systemd-resolve.bin");
    test_with("art_reader.loongarch");
    test_with("simple-gcc-c.bin");
    test_with("libdt_auxiliary_filter.so");
    test_with("libdt_auxiliary.so");
}

#[test]
fn test_mut_api() {
    let path = utils::get_elf_sample("elf_reader.mips.elf").unwrap();
    let Binary::ELF(mut bin) = Binary::parse(path.to_str().unwrap()).unwrap() else {
        panic!("Expecting an ELF");
    };
    bin.add_library("this_is_a_test.so");
    let tmpfile = tempfile::NamedTempFile::new().unwrap();
    bin.write(tmpfile.path());

    let path = utils::get_elf_sample("ELF_Core_issue_808.core").unwrap();
    let Binary::ELF(mut bin) = Binary::parse(path.to_str().unwrap()).unwrap() else {
        panic!("Expecting an ELF");
    };
    let tmpfile = tempfile::NamedTempFile::new().unwrap();
    bin.write_with_config(tmpfile.path(), Config::default());
}

#[test]
fn test_symbol_version() {
    let path = utils::get_elf_sample("ELF32_x86_binary_all.bin").unwrap();
    let Binary::ELF(bin) = Binary::parse(path.to_str().unwrap()).unwrap() else {
        panic!("Expecting an ELF");
    };

    assert_eq!(bin.required_glibc_version(), (2, 1));
    let mut version = bin
        .symbols_version()
        .find(|version| version.value() == 0x8002)
        .unwrap();
    assert_eq!(version.version(), 2);
    assert!(version.is_hidden());
    assert!(!version.is_local());
    assert!(!version.is_global());

    version.set_hidden(false);
    assert_eq!(version.value(), 2);
    assert!(!version.is_hidden());

    version.set_hidden(true);
    assert_eq!(version.value(), 0x8002);
    assert!(version.is_hidden());

    version.as_global();
    assert_eq!(version.value(), 1);
    assert!(version.is_global());
    assert!(!version.is_hidden());

    version.set_hidden(true);
    assert!(version.is_global());
    assert!(version.is_hidden());

    version.as_local();
    assert_eq!(version.value(), 0);
    assert!(version.is_local());
    assert!(!version.is_hidden());
}

#[test]
fn test_symbol_version_aux_requirement_index() {
    let path = utils::get_elf_sample("ELF32_x86_binary_all.bin").unwrap();
    let Binary::ELF(bin) = Binary::parse(path.to_str().unwrap()).unwrap() else {
        panic!("Expecting an ELF");
    };

    let requirement = bin.find_version_requirement("libc.so.6").unwrap();
    let indices: Vec<(String, u16)> = requirement
        .auxiliary_symbols()
        .map(|aux| (aux.name(), aux.index()))
        .collect();

    assert_eq!(
        indices,
        [("GLIBC_2.1.3".to_string(), 4), ("GLIBC_2.0".to_string(), 3)]
    );

    let glibc_versions: Vec<(String, u16)> = bin
        .symbols_version()
        .filter_map(|version| {
            let aux = version.symbol_version_auxiliary()?;
            Some((aux.name(), version.version()))
        })
        .filter(|(name, _)| name.starts_with("GLIBC_"))
        .collect();
    assert_eq!(glibc_versions.len(), 4);
    for version in &glibc_versions {
        assert!(indices.contains(version), "{version:?}");
    }
}

#[test]
fn test_mips_n64() {
    let path = utils::get_elf_sample("libtest_mips64el_n64.bin").unwrap();
    let Binary::ELF(bin) = Binary::parse(path.to_str().unwrap()).unwrap() else {
        panic!("Expecting an ELF");
    };

    assert!(bin.header().is_mips_n64());
    let reloc = bin
        .dynamic_relocations()
        .find(|reloc| reloc.get_type() == relocation::Type::MIPS_REL32)
        .unwrap();
    assert_eq!(
        reloc.resolve_with_base_address(0x1000_0000_0000).unwrap(),
        0x1000_0000_07b8
    );

    let path = utils::get_elf_sample("elf_reader.mips.elf").unwrap();
    let Binary::ELF(bin) = Binary::parse(path.to_str().unwrap()).unwrap() else {
        panic!("Expecting an ELF");
    };
    assert!(!bin.header().is_mips_n64());
}

#[test]
fn test_header_identity() {
    use lief::elf::header::{Class, ElfData, OsAbi, Version};

    let path = utils::get_elf_sample("libtest_mips64el_n64.bin").unwrap();
    let Binary::ELF(bin) = Binary::parse(path.to_str().unwrap()).unwrap() else {
        panic!("Expecting an ELF");
    };
    let header = bin.header();
    assert_eq!(
        header.identity(),
        &[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 5, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(header.identity_abi_version(), 5);
    assert_eq!(header.identity_class(), Class::ELF64);
    assert_eq!(header.identity_data(), ElfData::LSB);
    assert_eq!(header.identity_version(), Version::CURRENT);
    assert_eq!(header.identity_os_abi(), OsAbi::SYSTEMV);

    let path = utils::get_elf_sample("elf_reader.mips.elf").unwrap();
    let Binary::ELF(bin) = Binary::parse(path.to_str().unwrap()).unwrap() else {
        panic!("Expecting an ELF");
    };
    let header = bin.header();
    assert_eq!(
        header.identity(),
        &[0x7f, b'E', b'L', b'F', 1, 2, 1, 3, 1, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(header.identity_abi_version(), 1);
    assert_eq!(header.identity_class(), Class::ELF32);
    assert_eq!(header.identity_data(), ElfData::MSB);
    assert_eq!(header.identity_os_abi(), OsAbi::LINUX);
    assert!(format!("{header:?}").contains("identity_abi_version: 1"));
}

#[test]
fn test_section_segment_setters() {
    use lief::elf::section;

    let mut sec = lief::elf::Section::new_with_name(".note.lief");
    sec.set_type(section::Type::NOTE);
    sec.set_flags(section::Flags::ALLOC);
    sec.set_alignment(4);
    assert_eq!(sec.get_type(), section::Type::NOTE);
    assert_eq!(sec.flags(), section::Flags::ALLOC);
    assert_eq!(sec.alignment(), 4);

    let mut seg = lief::elf::Segment::new();
    seg.set_physical_size(0x10);
    assert_eq!(seg.physical_size(), 0x10);
}

#[test]
fn test_dynamic_flags_create() {
    use dynamic::DtFlags;

    let flags = dynamic::Flags::create(DtFlags::ORIGIN | DtFlags::BIND_NOW);
    assert_eq!(flags.tag(), dynamic::Tag::FLAGS);
    assert_eq!(flags.value(), 0x9);
    assert_eq!(flags.flags(), DtFlags::ORIGIN | DtFlags::BIND_NOW);

    let flags_1 = dynamic::Flags::create(DtFlags::NOW | DtFlags::NODEFLIB);
    assert_eq!(flags_1.tag(), dynamic::Tag::FLAGS_1);
    assert_eq!(flags_1.value(), 0x801);
    assert_eq!(flags_1.flags(), DtFlags::NOW | DtFlags::NODEFLIB);
}

#[test]
fn test_remove_segment_section_if() {
    let path = utils::get_elf_sample("ELF64_x86-64_binary_hello-c.bin").unwrap();
    let mut elf = lief::elf::Binary::parse(path).unwrap();

    let is_note = |segment: &lief::elf::Segment| segment.p_type() == segment::Type::NOTE;

    let nb_segments = elf.segments().count();
    let nb_notes = elf.segments().filter(is_note).count();

    assert!(nb_notes > 0);
    assert_eq!(elf.remove_segment_if(is_note, true), nb_notes);
    assert_eq!(elf.segments().count(), nb_segments - nb_notes);

    assert_eq!(elf.remove_segment_if(is_note, true), 0);

    let nb_sections = elf.sections().count();
    assert_eq!(elf.remove_section_if(|s| s.name() == ".comment", false), 1);
    assert_eq!(elf.sections().count(), nb_sections - 1);
    assert!(elf.section_by_name(".comment").is_none());
}

#[test]
fn test_layout_strategies() {
    use lief::elf::{PhdrReloc, SecInsertPos};

    let path = utils::get_elf_sample("ELF64_x86-64_binary_hello-c.bin").unwrap();
    let mut elf = lief::elf::Binary::parse(path).unwrap();
    let phdr_offset = elf.header().program_headers_offset();

    let new_offset = elf.relocate_phdr_table(PhdrReloc::EXEC_BACKWARD);
    assert_eq!(new_offset, phdr_offset);

    let section = lief::elf::Section::new_with_name(".lief");
    let added = elf.add_section(&section, true, SecInsertPos::AUTO);
    assert!(added.is_some());
}

#[test]
fn test_contains_sections() {
    let path = utils::get_elf_sample("ELF64_x86-64_binary_ls.bin").unwrap();
    let elf = lief::elf::Binary::parse(path).unwrap();

    let text = elf.section_by_name(".text").unwrap();
    assert!(elf.contains_sections(text.file_offset(), text.file_offset() + 1));
    assert!(!elf.contains_sections(text.file_offset(), text.file_offset()));

    let shdr = elf.header().section_headers_offset();
    assert!(elf.contains_sections(shdr, shdr + 1));

    // The ELF header is not wrapped by any section
    assert!(!elf.contains_sections(0, 1));
}

#[cfg(unix)]
#[test]
fn test_parse_path_not_utf8() {
    use std::os::unix::ffi::OsStrExt;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(std::ffi::OsStr::from_bytes(b"ls-\xff"));

    if cfg!(target_os = "macos") {
        assert!(lief::elf::Binary::parse(&path).is_none());
        assert!(lief::Binary::parse(&path).is_none());
        return;
    }

    std::fs::copy(
        utils::get_elf_sample("ELF64_x86-64_binary_ls.bin").unwrap(),
        &path,
    )
    .unwrap();

    assert!(lief::elf::Binary::parse(&path).is_some());
    assert!(matches!(lief::Binary::parse(&path), Some(Binary::ELF(_))));
}

#[test]
fn test_executable_or_shared_library() {
    let kind = |name: &str| {
        let elf = lief::elf::Binary::parse(utils::get_elf_sample(name).unwrap()).unwrap();
        (elf.is_executable(), elf.is_shared_library())
    };

    assert_eq!(kind("ELF64_x86-64_binary_ls.bin"), (true, false));
    assert_eq!(kind("elf64_static_pie.bin"), (true, false));
    assert_eq!(kind("ELF32_ARM_binary_ls.bin"), (true, false));
    assert_eq!(kind("s390x-linux-gnu-libc.so"), (false, true));
    assert_eq!(kind("ELF64_x86-64_object_builder.o"), (false, false));
}

#[test]
fn test_add_library_at_before() {
    let needed = |elf: &lief::elf::Binary| -> Vec<String> {
        elf.dynamic_entries()
            .filter_map(|entry| match entry {
                dynamic::Entries::Library(lib) => Some(lib.name()),
                _ => None,
            })
            .collect()
    };

    let path = utils::get_elf_sample("ELF64_x86-64_binary_etterlog.bin").unwrap();
    let mut elf = lief::elf::Binary::parse(path).unwrap();
    let original = needed(&elf);

    assert_eq!(elf.add_library_at("libfirst.so", 0).name(), "libfirst.so");
    assert_eq!(
        elf.add_library_at("liblast.so", usize::MAX).name(),
        "liblast.so"
    );
    assert_eq!(
        elf.add_library_before("libbefore.so", "libc.so.6").name(),
        "libbefore.so"
    );
    elf.add_library_before("libmissing.so", "libnotfound.so");

    let mut expected = vec!["libfirst.so".to_string()];
    expected.extend(original.iter().filter(|lib| *lib != "libc.so.6").cloned());
    expected.extend(["libbefore.so", "libc.so.6", "liblast.so", "libmissing.so"].map(String::from));
    assert_eq!(needed(&elf), expected);
}
