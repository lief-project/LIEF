#![allow(warnings)]
mod utils;
use lief::Binary;
use lief::generic::Binary as GenericBinary;
use lief::generic::Symbol;
use lief::logging;
use lief::macho::MachOSection;
use lief::macho::Relocation;
use lief::macho::binding_info::{self, AsGeneric};
use lief::macho::builder::Config;
use lief::macho::commands::{Command, Commands};
use lief::macho::header::CpuType;
use std::env;
use std::path::Path;

fn print_binding(binding: &binding_info::BindingInfo) {
    format!("{:?}", binding);
    match binding {
        binding_info::BindingInfo::Generic(generic) => {
            format!("{:?}", generic.symbol());
            format!("{:?}", generic.library());
            format!("{:?}", generic.segment());
        }

        binding_info::BindingInfo::Dyld(dyld) => {
            format!("{:?}", dyld.symbol());
            format!("{:?}", dyld.library());
            format!("{:?}", dyld.segment());
        }

        binding_info::BindingInfo::Chained(chained) => {
            format!("{:?}", chained.symbol());
            format!("{:?}", chained.library());
            format!("{:?}", chained.segment());
        }
        binding_info::BindingInfo::Indirect(indirect) => {
            format!("{:?}", indirect.symbol());
        }
    }
}

fn explore_macho(_: &str, macho: &lief::macho::Binary) {
    format!("{macho:?}");
    format!("{}", macho.entrypoint());
    format!("{:?}", macho.header());
    assert_eq!(
        macho.has_nx_heap(),
        macho
            .header()
            .flags()
            .contains(lief::macho::header::Flags::NO_HEAP_EXECUTION)
    );
    format!("{}{}", macho.header().is_32bit(), macho.header().is_64bit());
    println!(
        "{:?}:{}:{}",
        macho.platform(),
        macho.is_ios(),
        macho.is_macos()
    );

    for func in macho.functions() {
        format!("{func:?}");
    }

    for note in macho.notes() {
        format!("{note:?}");
    }

    for info in macho.lazy_load_dylib_infos() {
        format!("{info:?}");
        format!("{}", info.load_path());
        for fixup in info.fixups() {
            format!("{fixup:?} {fixup}");
            format!(
                "{:#x} {} {} {}",
                fixup.address(),
                fixup.ordinal(),
                fixup.symbol(),
                fixup.is_auth()
            );
        }
    }

    for section in macho.sections() {
        format!("{section:?}");
        format!("{:?}", section.segment());
        for relocation in section.relocations() {
            format!("{relocation:?}");
        }
    }

    for binding in macho.bindings() {
        format!("{:?}", binding);
    }

    for stub in macho.symbol_stubs() {
        format!("{stub:?}");
        format!("{}", stub.raw().len());
    }

    for command in macho.commands() {
        format!("{command:?}");
        match command {
            Commands::Generic(generic) => {
                println!("TYPE: {:?}", generic.command_type());
            }
            Commands::DyldChainedFixups(cmd) => {
                format!("{}", cmd.payload().len());
                for binding in cmd.bindings() {
                    format!("{:?}", binding);
                }
            }
            Commands::DataInCode(cmd) => {
                format!("{}", cmd.content().len());
                for entry in cmd.entries() {
                    format!("{:?}", entry);
                }
            }
            Commands::SymbolCommand(cmd) => {
                format!("{}", cmd.symbol_table().len());
                format!("{}", cmd.string_table().len());
                format!("{}", cmd.original_str_size());
                format!("{}", cmd.original_nb_symbols());
            }
            Commands::FunctionStarts(cmd) => {
                format!("{}", cmd.content().len());
                for entry in cmd.functions() {
                    format!("{:?}", entry);
                }
            }
            Commands::DyldExportsTrie(cmd) => {
                format!("{}", cmd.content().len());
                for export in cmd.exports() {
                    format!("{:?}", export);
                    format!("{:?}", export.symbol());
                    format!("{:?}", export.alias());
                    format!("{:?}", export.alias_library());
                }
            }
            Commands::ThreadCommand(cmd) => {
                format!("{}", cmd.state().len());
            }
            Commands::CodeSignature(cmd) => {
                format!("{}", cmd.content().len());
            }
            Commands::CodeSignatureDir(cmd) => {
                format!("{}", cmd.content().len());
            }
            Commands::LinkerOptHint(cmd) => {
                format!("{}", cmd.content().len());
            }
            Commands::TwoLevelHints(cmd) => {
                format!("{}", cmd.original_nb_hints());
                format!("{}", cmd.content().len());
            }
            Commands::SegmentSplitInfo(cmd) => {
                format!("{}", cmd.content().len());
            }
            Commands::DyldInfo(cmd) => {
                format!("{}", cmd.rebase_opcodes().len());
                format!("{}", cmd.bind_opcodes().len());
                format!("{}", cmd.weak_bind_opcodes().len());
                format!("{}", cmd.lazy_bind_opcodes().len());
                format!("{}", cmd.export_trie().len());
                for binding in cmd.bindings() {
                    format!("{:?}", binding);
                    print_binding(&binding);
                }
                for export in cmd.exports() {
                    format!("{:?}", export);
                }
            }

            Commands::Note(note) => {
                println!("Note {note:?}");
            }

            Commands::FunctionVariants(func) => {
                println!("{func:?}");
                for runtime_table in func.runtime_table() {
                    println!("{runtime_table:?} {runtime_table}");
                    for entry in runtime_table.entries() {
                        println!("{entry:?} {entry}")
                    }
                }
            }

            Commands::FunctionVariantFixups(func) => {
                println!("{func:?}");
                for fixup in func.fixups() {
                    println!("{fixup:?} {fixup}");
                    if let Some(segment) = fixup.segment() {
                        println!("  segment: {}", segment.name());
                    }
                }
            }

            Commands::LazyLoadDylibInfo(info) => {
                println!("{info:?}");
                println!("load_path={}", info.load_path());
                println!(
                    "flags={:#x} may_be_missing={}",
                    info.flags(),
                    info.may_be_missing()
                );
                println!("pointer_format={:#x}", info.pointer_format());
                println!("flag_image_offset={:#x}", info.flag_image_offset());
                println!(
                    "chain_start_image_offset={:#x}",
                    info.chain_start_image_offset()
                );
                println!(
                    "data_offset={:#x} data_size={:#x}",
                    info.data_offset(),
                    info.data_size()
                );
                let _ = info.content();
                for sym in info.symbols() {
                    println!("  symbol: {sym}");
                }
            }

            Commands::Fileset(fileset) => {
                println!("{fileset:?}");
            }

            Commands::Unknown(ukn) => {
                println!("Original: {:?}", ukn.original_command());
            }
            _ => {}
        }
    }

    for bin in macho.filesets() {
        format!("{} - {}", bin.fileset_name(), bin.fileset_addr());
    }

    for segment in macho.segments() {
        format!("{segment:?}");
        for section in segment.sections() {
            format!("{section:?}");
        }

        for relocation in segment.relocations() {
            format!("{relocation:?}");
        }

        format!("len: {}", segment.content().len());
    }

    for lib in macho.libraries() {
        format!("{lib:?}");
    }

    for reloc in macho.relocations() {
        format!("{reloc:?}");

        match reloc {
            Relocation::Dyld(_) => {}
            Relocation::Fixup(fixup) => {
                format!("{}", fixup.next());
            }
            Relocation::Object(_) => {}
            Relocation::Generic(_) => {}
        }
    }

    for sym in macho.symbols() {
        format!("{sym:?}");
        format!("{}", sym.demangled_name());
    }

    if let Some(info) = macho.dyld_info() {
        format!("{info:?}");
    }

    if let Some(uuid) = macho.uuid() {
        format!("{uuid:?}");
    }

    if let Some(main) = macho.main_command() {
        format!("{main:?}");
    }

    if let Some(linker) = macho.dylinker() {
        format!("{linker:?}");
    }

    if let Some(starts) = macho.function_starts() {
        format!("{starts:?}");
    }

    if let Some(version) = macho.source_version() {
        format!("{version:?}");
    }

    if let Some(cmd) = macho.thread_command() {
        format!("{cmd:?}");
    }

    if let Some(rpath) = macho.rpath() {
        format!("{rpath:?}");
    }

    if let Some(routine) = macho.routine() {
        format!("{routine:?}");
    }

    if let Some(symbol_command) = macho.symbol_command() {
        format!("{symbol_command:?}");
    }

    if let Some(dynamic_symbol) = macho.dynamic_symbol() {
        format!("{dynamic_symbol:?}");
        for sym in dynamic_symbol.indirect_symbols() {
            format!("{}", sym.name());
        }
    }

    if let Some(code_signature) = macho.code_signature() {
        format!("{code_signature:?}");
    }

    if let Some(code_signature_dir) = macho.code_signature_dir() {
        format!("{code_signature_dir:?}");
    }

    if let Some(data_in_code) = macho.data_in_code() {
        format!("{data_in_code:?}");
    }

    if let Some(segment_split_info) = macho.segment_split_info() {
        format!("{segment_split_info:?}");
    }

    if let Some(encryption_info) = macho.encryption_info() {
        format!("{encryption_info:?}");
    }

    if let Some(sub_framework) = macho.sub_framework() {
        format!("{sub_framework:?}");
    }

    for sc in macho.subclients() {
        format!("{sc:?}");
    }

    if let Some(dyld_environment) = macho.dyld_environment() {
        format!("{dyld_environment:?}");
    }

    if let Some(build_version) = macho.build_version() {
        format!("{build_version:?}");
    }

    if let Some(dyld_chained_fixups) = macho.dyld_chained_fixups() {
        format!("{dyld_chained_fixups:?}");
    }

    if let Some(dyld_exports_trie) = macho.dyld_exports_trie() {
        format!("{dyld_exports_trie:?}");
    }

    if let Some(two_level_hints) = macho.two_level_hints() {
        format!("{two_level_hints:?}");
    }

    if let Some(linker_opt_hint) = macho.linker_opt_hint() {
        format!("{linker_opt_hint:?}");
    }

    if let Some(version_min) = macho.version_min() {
        format!("{version_min:?}");
    }
}

fn test_with(bin_name: &str) {
    let path = utils::get_macho_sample(bin_name).unwrap();
    let path_str = path.to_str();
    if let Some(Binary::MachO(fat)) = Binary::parse(path_str.unwrap()) {
        for bin in fat.iter() {
            explore_macho(bin_name, &bin);
        }
        fat.with_cpu(CpuType::ARM64);
        fat.with_cpu(CpuType::HPPA);
    }

    // Test Read + Seek interface
    let mut file = std::fs::File::open(path).expect("Can't open the file");
    let binary = Binary::from(&mut file);
    assert!(matches!(binary, Some(Binary::MachO(_))));
}

fn test_with_str(name: &str, path_str: &str) {
    if let Some(lief::Binary::MachO(fat)) = lief::Binary::parse(path_str) {
        for bin in fat.iter() {
            explore_macho(name, &bin);
        }
    }
}

fn test_with_fullpath(name: &str, suffix: &str) {
    let path = utils::get_sample(Path::new(suffix)).unwrap();
    let path_str = path.to_str().unwrap();
    test_with_str(name, path_str);
}

#[test]
fn test_api() {
    let mut dir = env::temp_dir();
    dir.push("lief_macho_test.log");
    logging::set_path(dir.as_path());

    test_with("alivcffmpeg_armv7.dylib");
    test_with(
        "9edfb04c55289c6c682a25211a4b30b927a86fe50b014610d04d6055bd4ac23d_crypt_and_hash.macho",
    );
    test_with("MachO64_x86-64_binary_safaridriver.bin");
    test_with("FAT_MachO_x86_x86-64_library_libdyld.dylib");
    test_with("ios1-expr.bin");
    test_with("json_api.cpp_1.o");
    test_with("python3_issue_476.bin");
    test_with("FAT_MachO_x86_x86-64_library_libc++abi.dylib");
    test_with("libadd_unknown_cmd.so");
    test_with("StocksAnalytics");
    test_with("liblog_srp.dylib");
    test_with("binary.metallib");
    test_with("variants_alt.dylib");
    test_with_fullpath("CoreFoundation", "private/MachO/CoreFoundation");
    test_with_fullpath("xpcproxy", "private/MachO/xpcproxy");
    test_with_fullpath(
        "kernelcache.release.iPhone17.5",
        "private/MachO/kernelcache.release.iPhone17.5",
    );
    test_with_fullpath(
        "lief-dwarf-plugin",
        "MachO/lief-dwarf-plugin-darwin-arm64.dylib",
    );
}

#[test]
fn test_build_version() {
    let path = utils::get_macho_sample("MachO64_AArch64_binary_all.bin").unwrap();
    let fat = lief::macho::FatBinary::parse(path).unwrap();
    let macho = fat.iter().next().unwrap();
    let version = macho.build_version().unwrap();
    assert_eq!(version.minos(), (11, 0, 0));
    assert_eq!(version.sdk(), (11, 1, 0));
}

#[test]
fn test_thread_local_variables() {
    use lief::generic::Section as GenericSection;
    use lief::macho::section::Type;
    use lief::macho::{MachOSection, Section, ThreadLocalVariables};

    let path = utils::get_macho_sample("lief-dwarf-plugin-darwin-arm64.dylib").unwrap();
    let Binary::MachO(fat) = Binary::parse(path.to_str().unwrap()).unwrap() else {
        panic!("Expecting a MachO");
    };
    let macho = fat.iter().next().unwrap();

    let thread_vars = macho
        .sections()
        .find(|s| s.section_type() == Type::THREAD_LOCAL_VARIABLES);
    assert!(thread_vars.is_some());

    let section = thread_vars.unwrap();
    assert_eq!(section.name(), "__thread_vars");
    assert_eq!(section.segment_name(), "__DATA");
    assert_eq!(section.section_type(), Type::THREAD_LOCAL_VARIABLES);
    format!("{section:?}");

    let Section::ThreadLocalVariables(ref tlv) = section else {
        panic!("Expected Section::ThreadLocalVariables variant");
    };

    assert_eq!(tlv.nb_thunks(), 2);

    let thunks: Vec<_> = tlv.thunks().collect();
    assert_eq!(thunks.len(), 2);
    assert_eq!(thunks[0].offset(), 0);
    assert_eq!(thunks[1].offset(), 0x18);
    format!("{:?}", thunks[0]);
    format!("{:?}", thunks[1]);
}

#[test]
fn test_mut_api() {
    let path = utils::get_macho_sample("FAT_MachO_x86_x86-64_library_libc++abi.dylib").unwrap();
    let Binary::MachO(fat) = Binary::parse(path.to_str().unwrap()).unwrap() else {
        panic!("Expecting an ELF");
    };
    for mut bin in fat.iter() {
        bin.add_library("this_is_a_dylib.dylib");
        let tmpfile = tempfile::NamedTempFile::new().unwrap();
        bin.write(tmpfile.path());
    }

    let path = utils::get_macho_sample("json_api.cpp_1.o").unwrap();
    let Binary::MachO(fat) = Binary::parse(path.to_str().unwrap()).unwrap() else {
        panic!("Expecting an ELF");
    };
    for mut bin in fat.iter() {
        let tmpfile = tempfile::NamedTempFile::new().unwrap();
        bin.write_with_config(tmpfile.path(), Config::default());
    }
}

#[test]
fn test_lazy_load_dylib_info_mut() {
    let path = utils::get_sample(Path::new("private/MachO/xpcproxy")).unwrap();
    let Binary::MachO(fat) = Binary::parse(path.to_str().unwrap()).unwrap() else {
        panic!("Expecting a MachO");
    };

    let tmpfile = tempfile::NamedTempFile::new().unwrap();
    let mut cryptex_path_before = String::new();
    let mut cryptex_content_before: Vec<u8> = Vec::new();
    for mut bin in fat.iter() {
        for (idx, info) in bin.lazy_load_dylib_infos().enumerate() {
            if idx == 1 {
                cryptex_path_before = info.load_path();
                cryptex_content_before = info.content().to_vec();
            }
        }

        for (idx, mut info) in bin.lazy_load_dylib_infos().enumerate() {
            if idx == 0 {
                info.set_load_path("/usr/lib/rust_relocated.dylib");
                info.set_flags(0x2);
                info.set_may_be_missing(true); // -> flags 0x3
                info.set_pointer_format(2);
                info.set_flag_image_offset(0x4242);
                info.set_chain_start_image_offset(0); // disables the chain walk
                info.set_symbols(&["_rust_sym_a", "_rust_sym_b"]);
                info.add_symbol("_rust_sym_c");
            }
        }
        bin.write(tmpfile.path());
    }

    let Binary::MachO(fat) = Binary::parse(tmpfile.path().to_str().unwrap()).unwrap() else {
        panic!("Expecting a MachO");
    };
    for bin in fat.iter() {
        let infos: Vec<_> = bin.lazy_load_dylib_infos().collect();
        assert_eq!(infos.len(), 2);

        let first = &infos[0];
        assert_eq!(first.load_path(), "/usr/lib/rust_relocated.dylib");
        assert_eq!(first.flags(), 0x3);
        assert!(first.may_be_missing());
        assert_eq!(first.pointer_format(), 2);
        assert_eq!(first.flag_image_offset(), 0x4242);
        assert_eq!(first.chain_start_image_offset(), 0);
        assert_eq!(first.fixups().count(), 0);
        assert_eq!(
            first.symbols(),
            vec![
                "_rust_sym_a".to_string(),
                "_rust_sym_b".to_string(),
                "_rust_sym_c".to_string(),
            ]
        );

        let second = &infos[1];
        assert_eq!(second.load_path(), cryptex_path_before);
        assert_eq!(second.content(), cryptex_content_before.as_slice());
    }
}

#[test]
fn test_parse_fileset_macho_config() {
    let Some(path) = utils::get_sample(Path::new("private/MachO/issue_1412_fileset.macho")) else {
        return;
    };
    if !path.is_file() {
        return;
    }

    let config = lief::macho::ParserConfig {
        parse_fileset_macho: false,
        ..lief::macho::ParserConfig::default()
    };
    let fat = lief::macho::parse_with_config(&path, &config).unwrap();
    let macho = fat.iter().next().unwrap();
    assert_eq!(macho.filesets().count(), 0);
    let fileset_cmds = macho
        .commands()
        .filter(|cmd| matches!(cmd, Commands::Fileset(_)))
        .count();
    assert_eq!(fileset_cmds, 4);
}
