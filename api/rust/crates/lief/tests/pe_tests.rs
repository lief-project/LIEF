#![allow(warnings)]
mod utils;
use lief::Binary;
use lief::generic::Binary as GenericBinary;
use lief::generic::Section as GenericSection;
use lief::generic::Symbol;
use lief::logging;
use lief::pe::ParserConfig;
use lief::pe::debug::Entries as DebugEntries;
use lief::pe::load_configuration::LoadConfiguration;
use lief::pe::resources::{Node, NodeBase};
use lief::pe::signature::Signature;
use lief::pe::signature::attributes::Attribute;
use lief::pe::signature::content_info::{Content, ContentTrait, PKCS9TSTInfo};
use lief::pe::{Algorithms, LayoutMode, check_layout_with_mode, data_directory, signature};
use std::env;
use std::fmt::format;
use std::io::Cursor;

fn get_leaf<'a>(node: &'a Node) -> Option<&'a Node<'a>> {
    match node {
        Node::Data(_) => {
            return Some(node);
        }

        Node::Directory(dir) => {
            for child in dir.children() {
                if let Some(Node::Data(data)) = get_leaf(&child) {
                    format!("{}", data.content().len());
                    format!("{data:?}");
                }
            }
        }
    }
    None
}

fn explore_tstinfo(info: &PKCS9TSTInfo) {
    format!("{info:?}");
    format!("{}", info.content_type());
    format!("{}", info.message_imprint().len());
    format!("{}", info.encoded_content().len());
}

fn explore_sig_attribute(attr: &Attribute) {
    match attr {
        Attribute::ContentType(item) => {
            format!("{item:?}");
        }
        Attribute::GenericType(item) => {
            format!("{item:?}");
        }
        Attribute::MsSpcNestedSignature(item) => {
            format!("{item:?}");
            explore_signature(&item.signature());
        }
        Attribute::MsSpcStatementType(item) => {
            format!("{item:?}");
        }
        Attribute::PKCS9AtSequenceNumber(item) => {
            format!("{item:?}");
        }
        Attribute::PKCS9CounterSignature(item) => {
            format!("{item:?}");
            let signer = item.signer();
            println!("{}", signer.raw_auth_data().len());
            for attr in signer.authenticated_attributes() {
                explore_sig_attribute(&attr);
            }

            for attr in signer.unauthenticated_attributes() {
                explore_sig_attribute(&attr);
            }
        }
        Attribute::PKCS9MessageDigest(item) => {
            format!("{item:?}");
            format!("{}", item.digest().len());
        }
        Attribute::PKCS9SigningTime(item) => {
            format!("{item:?}");
        }
        Attribute::SpcSpOpusInfo(item) => {
            format!("{item:?}");
        }
        Attribute::MsManifestBinaryID(item) => {
            format!("{}", item.manifest_id());
        }
        Attribute::MsCounterSign(item) => {
            let content_info = item.content_info();
            format!("{content_info:?}");
            if let Some(Content::PKCS9TSTInfo(tstinfo)) = content_info.value() {
                explore_tstinfo(&tstinfo);
            }
            for crt in item.certificates() {
                format!("{crt:?}");
                format!("{}", crt.serial_number().len());
                format!("{}", crt.raw().len());
                format!("{}", crt.signature().len());

                if let Some(rsa_info) = crt.rsa_info() {
                    format!("{rsa_info:?}");
                    format!("{}", rsa_info.N().bits());
                    format!("{}", rsa_info.E().bits());
                    format!("{}", rsa_info.D().bits());
                    format!("{}", rsa_info.P().bits());
                    format!("{}", rsa_info.Q().bits());
                }
            }
            for signer in item.signers() {
                format!("{signer:?}");
                if let Some(crt) = signer.cert() {
                    format!("{crt:?}");
                }
                format!("{}", signer.encrypted_digest().len());
                format!("{}", signer.serial_number().len());

                for attr in signer.authenticated_attributes() {
                    explore_sig_attribute(&attr);
                }

                for attr in signer.unauthenticated_attributes() {
                    explore_sig_attribute(&attr);
                }
            }
            let info = item.content_info();
            if let Some(value) = info.value() {
                format!("{:?}", value);
                match value {
                    Content::SpcIndirectData(data) => {
                        format!("{:?}", data);
                        format!("{}", data.digest().len());
                    }
                    Content::PKCS9TSTInfo(data) => {
                        explore_tstinfo(&data);
                    }
                    Content::Generic(generic) => {
                        println!("{}", generic.oid());
                        format!("{}", generic.raw().len());
                    }
                }
            }
        }
        Attribute::SigningCertificateV2(item) => {
            println!("SigningCertificateV2");
        }
        Attribute::SpcRelaxedPeMarkerCheck(item) => {
            println!("SpcRelaxedPeMarkerCheck");
        }
    }
}

fn explore_signature(signature: &Signature) {
    format!("{signature:?}");
    let content_info = signature.content_info();
    format!("{content_info:?}");
    for crt in signature.certificates() {
        format!("{crt:?}");
        format!("{}", crt.serial_number().len());
        format!("{}", crt.raw().len());
        format!("{}", crt.signature().len());

        if let Some(rsa_info) = crt.rsa_info() {
            format!("{rsa_info:?}");
            format!("{}", rsa_info.N().bits());
            format!("{}", rsa_info.E().bits());
            format!("{}", rsa_info.D().bits());
            format!("{}", rsa_info.P().bits());
            format!("{}", rsa_info.Q().bits());
        }
    }
    for signer in signature.signers() {
        format!("{signer:?}");
        if let Some(crt) = signer.cert() {
            format!("{crt:?}");
        }
        format!("{}", signer.encrypted_digest().len());
        format!("{}", signer.serial_number().len());

        for attr in signer.authenticated_attributes() {
            explore_sig_attribute(&attr);
        }

        for attr in signer.unauthenticated_attributes() {
            explore_sig_attribute(&attr);
        }
    }

    let info = signature.content_info();
    if let Some(value) = info.value() {
        format!("{:?}", value);
        match value {
            Content::SpcIndirectData(data) => {
                format!("{:?}", data);
                format!("{}", data.digest().len());
            }
            Content::PKCS9TSTInfo(data) => {
                explore_tstinfo(&data);
            }
            Content::Generic(generic) => {
                println!("{}", generic.oid());
                format!("{}", generic.raw().len());
            }
        }
    }
}

fn explore_pe(bin_name: &str, pe: &lief::pe::Binary) {
    format!("{pe:?}");

    let dos_header = pe.dos_header();
    format!("{dos_header:?}");

    let optional_header = pe.optional_header();
    format!("{optional_header:?}");
    format!(
        "checksum: {}, computed: {}",
        optional_header.checksum(),
        pe.compute_checksum()
    );

    let header = pe.header();
    format!("{header:?}");

    format!("{} {}", pe.virtual_size(), pe.sizeof_headers());

    if let Some(dir) = pe.data_directory_by_type(data_directory::Type::RESOURCE_TABLE) {
        if !dir.content().is_empty() {
            let tree = lief::pe::ResourceNode::from_slice(dir.content(), dir.rva() as u64);
            assert!(tree.is_some());
        }
    }

    if let Some(tls) = pe.tls() {
        format!("{tls:?}");
        format!("{}", tls.data_template().len());
        format!("{:?}", tls.addressof_raw_data());
    }

    if let Some(export) = pe.export() {
        format!("{export:?}");
        for entry in export.entries() {
            format!("{entry:?}");
            if lief::is_extended() {
                format!("{}", entry.demangled_name());
            }
        }
    }

    if let Some(resources) = pe.resources() {
        format!("{resources:?}");
        match resources {
            Node::Data(_) => {}

            Node::Directory(dir) => {
                for child in dir.children() {
                    format!("{}", dir.depth());
                    format!("{child:?}");
                }
            }
        }
    }

    if let Some(resources) = pe.resources() {
        if let Some(leaf) = get_leaf(&resources) {
            format!("{leaf:?}");
        }
    }

    for coff_str in pe.coff_string_table() {
        format!("{}:{}", coff_str.str(), coff_str.offset());
    }

    if let Some(config) = pe.load_configuration() {
        format!("{config:?}");

        if let Some(enclave_config) = config.enclave_config() {
            format!("{enclave_config:?} {enclave_config}");
            for entry in enclave_config.imports() {
                format!("{entry:?} {entry}");
            }
        }

        if let Some(volatile) = config.volatile_metadata() {
            format!("{volatile:?} {volatile}");
            for range in volatile.info_ranges() {
                format!("{range:?}");
            }
        }
    }

    if let Some(header) = pe.rich_header() {
        format!("{header:?}");
        for entry in header.entries() {
            format!("{entry:?}");
        }
    }

    if let Some(manager) = pe.resources_manager() {
        format!("{:?}\n{}", manager.types(), manager.print_tree());
        for icon in manager.icons() {
            format!("{icon:?}");
        }
        for accelerator in manager.accelerator() {
            format!("{accelerator:?}");
        }
    }

    for imp in pe.imports() {
        format!("{imp:?}");
        for entry in imp.entries() {
            format!("{entry:?}");
            if lief::is_extended() {
                format!("{}", entry.demangled_name());
            }
        }
    }

    for dir in pe.data_directories() {
        format!("{dir:?}");
    }

    for sym in pe.symbols() {
        format!("{sym:?}");
        for aux in sym.auxiliary_symbols() {
            format!("{aux:?}");
        }
    }

    for section in pe.sections() {
        format!("{section:?}");
        format!("{}", section.padding().len());
        if let Some(coff_str) = section.coff_string() {
            format!("{}", coff_str.str());
        }
    }

    for relocation in pe.relocations() {
        format!("{relocation:?}");
        for entry in relocation.entries() {
            format!("{entry:?}");
        }
    }

    for delay_import in pe.delay_imports() {
        format!("{delay_import:?}");
        for entry in delay_import.entries() {
            format!("{entry:?}");
            if lief::is_extended() {
                format!("{}", entry.demangled_name());
            }
        }
    }

    for signature in pe.signatures() {
        explore_signature(&signature);
    }

    for debug in pe.debug() {
        format!("{debug:?}");
        match debug {
            DebugEntries::Pogo(pogo) => {
                for entry in pogo.entries() {
                    format!("{entry:?}");
                }
            }
            DebugEntries::Repro(repro) => {
                assert!(!repro.hash().is_empty());
            }
            _ => {}
        }
    }

    for func in pe.functions() {
        format!("{func:?}");
    }

    for exception in pe.exceptions() {
        format!("{exception:?}");
    }

    if let Some(nested) = pe.nested_pe_binary() {
        explore_pe(bin_name, &nested);
    }

    format!(
        "overlay: {}, len: {}",
        pe.overlay_offset(),
        pe.overlay().len()
    );

    assert!(pe.entrypoint() > 0);

    assert!(!pe.dos_stub().is_empty());
    assert!(!pe.authentihash(Algorithms::SHA_256).is_empty());

    if bin_name == "ntoskrnl.exe" {
        assert_eq!(pe.rva_to_offset(0xA85000), 0x9f3000);
        assert_eq!(pe.va_to_offset(0x140000000 + 0xA85000), 0x9f3000);
        assert!(pe.section_from_offset(0x9f3000).is_some());
        assert!(pe.section_from_offset(0x10009f3000).is_none());

        assert!(pe.section_from_rva(0xA85000).is_some());
        assert!(pe.section_from_rva(0x100A85000).is_none());

        assert!(
            !pe.content_from_virtual_address(0x140000000 + 0xA85000, 0x10)
                .is_empty()
        );
        assert!(!pe.content_from_virtual_address(0xA85000, 0x10).is_empty());
        assert!(
            pe.content_from_virtual_address(0xaaaaaaaaaaaa, 0x10)
                .is_empty()
        );

        assert!(pe.section_by_name(".data").is_some());
        assert!(pe.section_by_name(".xdata").is_none());

        assert!(
            pe.data_directory_by_type(data_directory::Type::IMPORT_TABLE)
                .is_some()
        );

        assert!(pe.import_by_name("BOOTVID.dll").is_some());
        assert!(pe.import_by_name("foo.dll").is_none());
    }

    if bin_name == "PE32_x86-64_binary_avast-free-antivirus-setup-online.exe" {
        assert_eq!(
            pe.verify_signature(signature::VerificationChecks::DEFAULT),
            signature::VerificationFlags::OK
        );
        let signature = pe.signatures().last().expect("Error");
        let raw_sig = signature.raw_der();
        let mut cursor = Cursor::new(raw_sig);

        let detached = Signature::from(&mut cursor).expect("Error");
        assert_eq!(
            pe.verify_with_signature(&detached, signature::VerificationChecks::DEFAULT),
            signature::VerificationFlags::OK
        );
    }

    if bin_name == "PE64_x86-64_binary_cmd.exe" {
        assert!(pe.delay_import_by_name("foo.dll").is_none());
        assert!(
            pe.delay_import_by_name("SHELL32.dll")
                .is_some_and(|imp| imp.is_rva_based())
        );
    }
}

fn test_with(bin_name: &str) {
    let path = utils::get_pe_sample(bin_name).unwrap();
    let path_str = path.to_str();
    if let Some(pe) =
        lief::pe::Binary::parse_with_config(path_str.unwrap(), &ParserConfig::with_all_options())
    {
        explore_pe(bin_name, &pe);
    }

    // Test Read + Seek interface
    let mut file = std::fs::File::open(path).expect("Can't open the file");
    let binary = Binary::from(&mut file);
    assert!(matches!(binary, Some(Binary::PE(_))));
}

fn test_signature(name: &str) {
    let path = utils::get_pkcs7_sample(name).unwrap();
    let path_str = path.to_str();
    if let Some(sig) = Signature::from_file(path_str.unwrap()) {
        explore_signature(&sig);
    }
}

#[test]
fn test_api() {
    let mut dir = env::temp_dir();
    dir.push("lief_pe_test.log");
    logging::set_path(dir.as_path());

    test_with("ntoskrnl.exe");
    test_with("steam.exe");
    test_with("test.debug.repro.exe");
    test_with("PE64_x86-64_library_libLIEF.dll");
    test_with("PE32_x86-64_binary_avast-free-antivirus-setup-online.exe");
    test_with("PE32_x86-64_binary_self-signed.exe");
    test_with("PE64_x86-64_binary_winhello64-mingw.exe");
    test_with("PE64_x86-64_binary_cmd.exe");
    test_with("steam.exe");
    test_with("SFAPE.dll");
    test_with("LIEF-win64.dll");
    test_with("win11_arm64x_Windows.Media.Protection.PlayReady.dll");

    test_signature("cert0.p7b");
    test_signature("cert3.p7b");
    test_signature("cert11.p7b");
    test_signature("cert9.p7b");
    test_signature("cert10.p7b");
}

#[test]
fn test_pkcs9_tstinfo() {
    use signature::AttributeType;

    let to_hex = |data: &[u8]| data.iter().map(|b| format!("{b:02x}")).collect::<String>();

    // Expected values decoded with `openssl asn1parse`
    let cases = [
        (
            // genTime: 20230222103834.185Z
            "AppVClient.exe",
            "f2b3b7fa142109006425a054c674ab10a8c9acced6e55ca07b137b9899690cf2",
            [2023, 2, 22, 10, 38, 34],
            true,
            324,
            // SHA-256 of the DER-encoded TSTInfo
            "c48cf48abd158d1b12569fcc06d17e174efd598a3317b18c408de87c07eee671",
        ),
        (
            // genTime: 20201129100755Z
            "PE32_x86-64_binary_avast-free-antivirus-setup-online.exe",
            "ff696999460b15ce579287a922d3568840dab9002d2d3759d3f3129116fe7373",
            [2020, 11, 29, 10, 7, 55],
            false,
            103,
            "acde80db40d7777bddc4f903ab081fea6fb6c7e6a67c8cdb49045abc7dbb6b88",
        ),
    ];

    for (name, imprint, gen_time, has_fraction, content_size, content_digest) in cases {
        let path = utils::get_pe_sample(name).unwrap();
        let pe = lief::pe::Binary::parse(path).unwrap();
        let sig = pe.signatures().next().unwrap();
        let signer = sig.signers().next().unwrap();

        let Some(Attribute::MsCounterSign(counter_sig)) =
            signer.get_unauth_attribute(AttributeType::MS_COUNTER_SIGN)
        else {
            panic!("{name}: missing MsCounterSign");
        };

        let content_info = counter_sig.content_info();
        let Some(Content::PKCS9TSTInfo(tstinfo)) = content_info.value() else {
            panic!("{name}: expecting a PKCS9TSTInfo");
        };

        assert_eq!(tstinfo.content_type(), "1.2.840.113549.1.9.16.1.4");
        assert_eq!(tstinfo.version(), 1);
        assert_eq!(tstinfo.imprint_algorithm(), Algorithms::SHA_256);
        assert_eq!(to_hex(tstinfo.message_imprint()), imprint);
        assert_eq!(tstinfo.generation_time(), gen_time);
        assert_eq!(tstinfo.has_fractional_seconds(), has_fraction);

        let encoded = tstinfo.encoded_content();
        assert_eq!(encoded.len(), content_size);
        assert_eq!(encoded[0], 0x30); // SEQUENCE

        // The TSA signer authenticates the DER encoding of TSTInfo
        let tsa_signer = counter_sig.signers().next().unwrap();
        let Some(Attribute::PKCS9MessageDigest(message_digest)) =
            tsa_signer.get_auth_attribute(AttributeType::PKCS9_MESSAGE_DIGEST)
        else {
            panic!("{name}: missing PKCS9MessageDigest");
        };
        assert_eq!(to_hex(message_digest.digest()), content_digest);
    }
}

#[test]
fn test_concurrent_signature_parsing() {
    const THREADS: usize = 4;
    let path = utils::get_pe_sample("PE32_x86-64_binary_self-signed.exe").unwrap();
    let start = std::sync::Barrier::new(THREADS);
    std::thread::scope(|scope| {
        for _ in 0..THREADS {
            scope.spawn(|| {
                start.wait();
                for _ in 0..32 {
                    let pe = lief::pe::Binary::parse(&path).unwrap();
                    let sig = pe.signatures().next().unwrap();
                    assert_eq!(sig.certificates().count(), 2);
                }
            });
        }
    });
}

#[test]
fn test_x509_is_trusted_by() {
    use signature::CertVerificationFlags as Flags;

    let path = utils::get_pe_sample("PE32_x86-64_binary_self-signed.exe").unwrap();
    let pe = lief::pe::Binary::parse(path).unwrap();
    let sig = pe.signatures().next().unwrap();
    let mut certs = sig.certificates();
    let ca = certs.next().unwrap();
    let signer = certs.next().unwrap();

    let path = utils::get_pkcs7_sample("avast.p7b").unwrap();
    let other = Signature::from_file(path.to_str().unwrap()).unwrap();
    let authorities = [other.certificates().next().unwrap(), ca];
    assert_eq!(signer.is_trusted_by(&[]), Flags::BADCERT_MISSING);
    assert_eq!(
        signer.is_trusted_by(&authorities[..1]),
        Flags::BADCERT_NOT_TRUSTED
    );
    assert_eq!(signer.is_trusted_by(&authorities), Flags::OK);
}

#[test]
fn test_authenticode_page_hashes() {
    let path = utils::get_pe_sample("user32.dll").unwrap();
    let binary = lief::pe::Binary::parse(&path).unwrap();
    let signature = binary.signatures().next().unwrap();
    let content = signature.content_info();
    let Some(Content::SpcIndirectData(indirect)) = content.value() else {
        panic!("expected Authenticode indirect data");
    };

    assert_eq!(indirect.page_hash_algorithm(), Algorithms::SHA_256);
    let mut entries = indirect.page_hashes();
    assert_eq!(entries.len(), 425);
    assert_eq!(entries.next().unwrap().offset, 0);
    let section_offset = entries.next().unwrap().offset as usize;
    assert!(entries.last().unwrap().digest.iter().all(|&byte| byte == 0));
    assert!(indirect.verify_page_hashes(&binary));

    let mut image = std::fs::read(&path).unwrap();
    image[section_offset] ^= 1;
    let Some(Binary::PE(modified)) = Binary::from(&mut Cursor::new(image)) else {
        panic!("expected a PE binary");
    };
    assert!(!indirect.verify_page_hashes(&modified));
}

#[test]
fn test_offset_to_rva() {
    let path = utils::get_pe_sample("pe_reader.exe").unwrap();
    let pe = match Binary::parse(path.to_str().unwrap()) {
        Some(Binary::PE(pe)) => pe,
        _ => panic!("Expected PE binary"),
    };

    let section_text = pe.section_by_name(".text").expect("Error");
    let offset = section_text.offset() + 0x100;
    let rva = pe.offset_to_rva(offset);
    let expected_rva = section_text.virtual_address() + 0x100;

    assert_eq!(rva, expected_rva);
}

#[test]
fn test_offset_to_va() {
    let path = utils::get_pe_sample("pe_reader.exe").unwrap();
    let pe = match Binary::parse(path.to_str().unwrap()) {
        Some(Binary::PE(pe)) => pe,
        _ => panic!("Expected PE binary"),
    };

    let section_text = pe.section_by_name(".text").expect("Error");
    let offset = section_text.offset() + 0x100;
    let va = pe.offset_to_virtual_address(offset, 0).expect("Error");
    let expected_va = pe.optional_header().imagebase() + section_text.virtual_address() + 0x100;

    assert_eq!(va, expected_va);

    // Test with slide
    let slide = 0x10000000;
    let va_slide = pe.offset_to_virtual_address(offset, slide).expect("Error");
    let expected_va_slide = slide + section_text.virtual_address() + 0x100;

    assert_eq!(va_slide, expected_va_slide);
}

#[test]
fn test_resources_manager() {
    let path = utils::get_pe_sample("PE64_x86-64_binary_mfc-application.exe").unwrap();
    let pe = lief::pe::Binary::parse(path).expect("Can't parse the PE binary");
    let manager = pe.resources_manager().expect("Missing resources");

    assert!(
        manager
            .types()
            .contains(&lief::pe::resources::Types::ACCELERATOR)
    );
    assert!(manager.manifest().contains("requestedExecutionLevel"));
    assert_eq!(manager.icons().len(), 34);
    assert_eq!(manager.accelerator().len(), 14);
    assert_eq!(manager.version().len(), 1);
    assert_eq!(manager.string_table().len(), 84);
}

#[test]
fn test_resources_manager_collected_items() {
    let path = utils::get_pe_sample("PE64_x86-64_binary_mfc-application.exe").unwrap();
    let pe = lief::pe::Binary::parse(path).expect("Can't parse the PE binary");
    let manager = pe.resources_manager().expect("Missing resources");

    let accelerators: Vec<_> = manager.accelerator().collect();
    assert_eq!(accelerators.len(), 14);
    assert_eq!(
        (
            accelerators[0].id(),
            accelerators[0].flags(),
            accelerators[0].ansi()
        ),
        (57600, 9, 78)
    );
    assert_eq!(accelerators[13].id(), 57681);

    let icons: Vec<_> = manager.icons().collect();
    assert_eq!(icons.len(), 34);
    assert_eq!(
        (icons[0].id(), icons[0].width(), icons[0].height()),
        (1, 48, 48)
    );
    assert_eq!(icons[0].pixels().len(), 1640);
    assert!(icons[0].pixels().starts_with(&[40, 0, 0, 0]));
}

fn parse_pe_without_signature(name: &str) -> lief::pe::Binary {
    let path = utils::get_pe_sample(name).unwrap();
    let config = ParserConfig {
        parse_signature: false,
        ..ParserConfig::default()
    };
    lief::pe::Binary::parse_with_config(path, &config).expect("Can't parse the PE binary")
}

#[test]
fn test_is_kernel_driver() {
    for (sample, expected) in [
        ("PE64_x86-64_atapi.sys", true),
        ("netio.sys", true),
        ("ntoskrnl.exe", true),
        ("PE64_x86-64_binary_HelloWorld.exe", false),
        ("SFAPE.dll", false),
    ] {
        let pe = parse_pe_without_signature(sample);
        assert_eq!(pe.is_kernel_driver(), expected, "{sample}");
    }
}

#[test]
fn test_check_layout_mode() {
    let atapi = parse_pe_without_signature("PE64_x86-64_atapi.sys");
    assert!(atapi.is_kernel_driver());
    assert_eq!(lief::pe::check_layout(&atapi), Ok(()));
    for mode in [LayoutMode::AUTO, LayoutMode::USER, LayoutMode::KERNEL] {
        assert_eq!(check_layout_with_mode(&atapi, mode, true), Ok(()));
        assert_eq!(check_layout_with_mode(&atapi, mode, false), Ok(()));
    }

    // This packed executable has no IAT directory, which only the rules of the
    // user-mode loader require
    let upx = parse_pe_without_signature("PE32_x86_binary_cmd-upx.exe");
    assert!(!upx.is_kernel_driver());
    let error = Err("IAT directory is not set".to_string());
    assert_eq!(lief::pe::check_layout(&upx), error);
    assert_eq!(check_layout_with_mode(&upx, LayoutMode::USER, true), error);
    assert_eq!(
        check_layout_with_mode(&upx, LayoutMode::KERNEL, true),
        Ok(())
    );
}
