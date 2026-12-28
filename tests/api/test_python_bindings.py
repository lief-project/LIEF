import io
import os
import sys
from pathlib import Path

import lief
import pytest

from utils import (
    get_sample,
    is_linux,
    parse_coff,
    parse_elf,
    parse_macho,
    parse_oat,
    parse_pe,
)


def _avast() -> lief.PE.Binary:
    return parse_pe("PE/PE32_x86-64_binary_avast-free-antivirus-setup-online.exe")


def _console() -> lief.PE.Binary:
    return parse_pe("PE/PE64_x86-64_binary_ConsoleApplication1.exe")


def _ls() -> lief.MachO.FatBinary:
    return parse_macho("MachO/FatMachO64_x86-64_arm64_binary_ls.bin")


def _kik() -> lief.DEX.File | None:
    return lief.DEX.parse(get_sample("DEX/DEX35_kik.android.12.8.0.dex"))


def _build_pe(builder: lief.PE.Builder) -> bytes:
    builder.build()
    return builder.raw_bytes()


def _build_elf(builder: lief.ELF.Builder) -> list[int]:
    builder.build()
    return builder.get_build()


def _signature() -> lief.PE.Signature:
    pe = parse_pe("PE/PE32_x86-64_binary_avast-free-antivirus-setup-online.exe")
    signature = lief.PE.Signature.parse(list(pe.signatures[0].raw_der))
    assert isinstance(signature, lief.PE.Signature)
    return signature


def _save_dex(path: str | Path) -> None:
    dex = _kik()
    assert dex is not None
    dex.save(path)


def test_one_liner():
    _parsed = lief.parse(get_sample("MachO/issue_853_classes_15.bin"))
    assert isinstance(_parsed, lief.MachO.Binary)
    assert len(_parsed.sections[0].name) > 0


def test_abstract_concrete():
    filepath = get_sample("PE/PE32_x86_binary_cmd.exe")
    _b1 = lief.parse(filepath)
    assert isinstance(_b1, lief.PE.Binary)
    assert isinstance(_b1.abstract, lief.Binary)
    _b2 = lief.parse(filepath)
    assert isinstance(_b2, lief.PE.Binary)
    assert isinstance(_b2.abstract.concrete, lief.PE.Binary)
    _b3 = lief.parse(filepath)
    assert isinstance(_b3, lief.PE.Binary)
    assert isinstance(_b3.concrete.abstract, lief.Binary)  # type: ignore
    _b4 = lief.parse(filepath)
    assert isinstance(_b4, lief.PE.Binary)
    assert isinstance(_b4.concrete.abstract.concrete, lief.PE.Binary)  # type: ignore


@pytest.mark.parametrize(
    "owner_of",
    [
        pytest.param(lambda pe: pe.sections[0], id="Section.content"),
        pytest.param(lambda pe: pe.signatures[0], id="Signature.raw_der"),
    ],
)
def test_memoryview_lifetime(owner_of):
    """
    A memoryview refers to the memory of a C++ object: this object must
    outlive the view and the views derived from it
    """
    sample = get_sample("PE/PE32_x86-64_binary_avast-free-antivirus-setup-online.exe")

    pe = parse_pe(sample)
    owner = owner_of(pe)

    def view_of(obj) -> memoryview:
        return obj.content if isinstance(obj, lief.PE.Section) else obj.raw_der

    references = sys.getrefcount(owner)
    view = view_of(owner)
    assert sys.getrefcount(owner) == references + 1

    part = view[4:8]
    del view
    assert sys.getrefcount(owner) == references + 1

    del part
    assert sys.getrefcount(owner) == references

    expected = bytes(view_of(owner))
    assert bytes(view_of(owner_of(lief.PE.parse(sample)))) == expected
    assert bytes(view_of(owner_of(lief.PE.parse(sample)))[4:8]) == expected[4:8]


@pytest.mark.parametrize(
    "iterable_of",
    [
        pytest.param(
            lambda: parse_pe("PE/PE32_x86_binary_winhello-mingw.exe").sections,
            id="PE.Binary.sections",
        ),
        pytest.param(
            lambda: parse_macho("MachO/FatMachO64_x86-64_arm64_binary_ls.bin"),
            id="MachO.FatBinary",
        ),
        pytest.param(
            lambda: parse_oat("OAT/OAT_124_x86-64_CallDeviceId.oat").header.key_values,
            id="OAT.Header.key_values",
        ),
    ],
)
def test_iter_lifetime(iterable_of):
    iterable = iterable_of()

    references = sys.getrefcount(iterable)
    iterator = iter(iterable)
    assert sys.getrefcount(iterable) == references + 1

    del iterator
    assert sys.getrefcount(iterable) == references


def test_iterate_temporary():
    sample = "PE/PE32_x86-64_binary_avast-free-antivirus-setup-online.exe"

    def contents_of(binary: lief.PE.Binary) -> list[memoryview]:
        return [section.content for section in binary.sections]

    pe = parse_pe(sample)
    names = [section.name for section in pe.sections]
    contents = [bytes(section.content) for section in pe.sections]

    assert [section.name for section in parse_pe(sample).sections] == names
    assert [bytes(content) for content in contents_of(parse_pe(sample))] == contents

    fat = "MachO/FatMachO64_x86-64_arm64_binary_ls.bin"
    cpus = [macho.header.cpu_type for macho in parse_macho(fat)]
    assert cpus == [
        lief.MachO.Header.CPU_TYPE.X86_64,
        lief.MachO.Header.CPU_TYPE.ARM64,
    ]


@pytest.mark.parametrize(
    "binary_of, owner_of, iterator_of",
    [
        pytest.param(_avast, lambda pe: pe, lambda pe: pe.debug, id="PE.Binary.debug"),
        pytest.param(
            lambda: parse_pe("PE/BrowserCore.exe"),
            lambda pe: pe,
            lambda pe: pe.delay_imports,
            id="PE.Binary.delay_imports",
        ),
        pytest.param(
            _avast,
            lambda pe: pe.rich_header,
            lambda rich_header: rich_header.entries,
            id="PE.RichHeader.entries",
        ),
        pytest.param(
            _avast,
            lambda pe: pe.imports[0],
            lambda imported: imported.entries,
            id="PE.Import.entries",
        ),
        pytest.param(
            _avast,
            lambda pe: pe.relocations[0],
            lambda relocation: relocation.entries,
            id="PE.Relocation.entries",
        ),
        pytest.param(
            lambda: parse_pe("PE/ntdll-arm64.dll"),
            lambda pe: pe.get_export(),
            lambda export: export.entries,
            id="PE.Export.entries",
        ),
        pytest.param(
            _avast,
            lambda pe: pe.resources_manager.version[0].string_file_info,
            lambda info: info.children,
            id="PE.ResourceStringFileInfo.children",
        ),
        pytest.param(
            _avast,
            lambda pe: pe.resources_manager.version[0].string_file_info.children[0],
            lambda table: table.entries,
            id="PE.ResourceStringTable.entries",
        ),
        pytest.param(
            _avast,
            lambda pe: pe.resources_manager.version[0].var_file_info,
            lambda info: info.vars,
            id="PE.ResourceVarFileInfo.vars",
        ),
        pytest.param(
            lambda: parse_pe("PE/LIEF-win32.dll"),
            lambda pe: pe.load_configuration.volatile_metadata,
            lambda metadata: metadata.info_ranges,
            id="PE.VolatileMetadata.info_ranges",
        ),
        pytest.param(
            _avast,
            lambda pe: pe.load_configuration,
            lambda config: config.guard_address_taken_iat_entries,
            id="PE.LoadConfiguration.guard_address_taken_iat_entries",
        ),
        pytest.param(
            _avast,
            lambda pe: pe.load_configuration,
            lambda config: config.guard_long_jump_targets,
            id="PE.LoadConfiguration.guard_long_jump_targets",
        ),
        pytest.param(
            _avast,
            lambda pe: pe.load_configuration,
            lambda config: config.guard_eh_continuation_functions,
            id="PE.LoadConfiguration.guard_eh_continuation_functions",
        ),
        pytest.param(
            lambda: parse_coff("COFF/comdata_tls_msvc.obj"),
            lambda coff: coff.symbols[3],
            lambda symbol: symbol.auxiliary_symbols,
            id="COFF.Symbol.auxiliary_symbols",
        ),
        pytest.param(
            lambda: parse_elf("ELF/lib_symbol_versions.so"),
            lambda elf: elf.symbols_version_definition[0],
            lambda definition: definition.auxiliary_symbols,
            id="ELF.SymbolVersionDefinition.auxiliary_symbols",
        ),
        pytest.param(
            lambda: parse_elf("ELF/lib_symbol_versions.so"),
            lambda elf: elf.symbols_version_requirement[0],
            lambda requirement: requirement.get_auxiliary_symbols(),
            id="ELF.SymbolVersionRequirement.get_auxiliary_symbols",
        ),
        pytest.param(
            _ls,
            lambda fat: fat.at(0),
            lambda macho: macho.filesets,
            id="MachO.Binary.filesets",
        ),
        pytest.param(
            lambda: parse_macho("MachO/AArch64PAuth.cpp.o"),
            lambda fat: fat.at(0).sections[0],
            lambda section: section.relocations,
            id="MachO.Section.relocations",
        ),
        pytest.param(
            _ls,
            lambda fat: fat.at(0).dyld_info,
            lambda dyld_info: dyld_info.bindings,
            id="MachO.DyldInfo.bindings",
        ),
        pytest.param(
            _ls,
            lambda fat: fat.at(0).dyld_info,
            lambda dyld_info: dyld_info.exports,
            id="MachO.DyldInfo.exports",
        ),
        pytest.param(
            lambda: parse_macho(
                "MachO/42d4f6b799d5d3ff88c50d4c6966773d269d19793226724b5e893212091bf737_dyld.macho"
            ),
            lambda fat: fat.at(0).dyld_exports_trie,
            lambda trie: trie.exports,
            id="MachO.DyldExportsTrie.exports",
        ),
        pytest.param(
            _ls,
            lambda fat: fat.at(0).data_in_code,
            lambda data_in_code: data_in_code.entries,
            id="MachO.DataInCode.entries",
        ),
        pytest.param(
            lambda: parse_macho("MachO/IOKit"),
            lambda fat: fat.at(0).two_level_hints,
            lambda two_level_hints: two_level_hints.hints,
            id="MachO.TwoLevelHints.hints",
        ),
        pytest.param(
            lambda: lief.OAT.parse(
                get_sample("OAT/OAT_124_x86-64_CallDeviceId.oat"),
                get_sample("VDEX/VDEX_06_x86-64_CallDeviceId.vdex"),
            ),
            lambda oat: oat.classes[0],
            lambda cls: cls.methods,
            id="OAT.Class.methods",
        ),
        pytest.param(
            _kik,
            lambda dex: dex.get_class("android.databinding.BaseObservable"),
            lambda cls: cls.methods,
            id="DEX.Class.methods",
        ),
        pytest.param(
            _kik,
            lambda dex: dex.get_class("android.databinding.BaseObservable"),
            lambda cls: cls.get_method("addOnPropertyChangedCallback"),
            id="DEX.Class.get_method",
        ),
        pytest.param(
            _kik,
            lambda dex: dex.get_class("android.databinding.BaseObservable"),
            lambda cls: cls.fields,
            id="DEX.Class.fields",
        ),
        pytest.param(
            _kik,
            lambda dex: dex.get_class("android.databinding.BaseObservable"),
            lambda cls: cls.get_field("mCallbacks"),
            id="DEX.Class.get_field",
        ),
        pytest.param(
            _kik,
            lambda dex: dex.prototypes[1],
            lambda prototype: prototype.parameters_type,
            id="DEX.Prototype.parameters_type",
        ),
        pytest.param(
            _kik,
            lambda dex: dex.map,
            lambda map_list: map_list.items,
            id="DEX.MapList.items",
        ),
    ],
)
def test_iterator_lifetime(binary_of, owner_of, iterator_of):
    owner = owner_of(binary_of())

    references = sys.getrefcount(owner)
    iterator = iterator_of(owner)
    assert sys.getrefcount(owner) == references + 1

    del iterator
    assert sys.getrefcount(owner) == references

    count = len(iterator_of(owner))
    assert len(list(iterator_of(owner_of(binary_of())))) == count


def test_resources_manager_lifetime():
    pe = parse_pe("PE/special_import_forwarder_tls.exe.bin")

    references = sys.getrefcount(pe)
    assert isinstance(pe.resources_manager, lief.lief_errors)
    assert sys.getrefcount(pe) == references

    manager = _console().resources_manager
    assert isinstance(manager, lief.PE.ResourcesManager)

    assert sys.getrefcount(manager.accelerator) == sys.getrefcount(manager.icons)


@pytest.mark.parametrize(
    "argument_of, create, value_of",
    [
        pytest.param(
            _console,
            lambda pe: lief.PE.Builder(pe, lief.PE.Builder.config_t()),
            _build_pe,
            id="PE.Builder",
        ),
        pytest.param(
            lambda: _console().resources,
            lief.PE.ResourcesManager,
            lambda manager: manager.manifest,
            id="PE.ResourcesManager",
        ),
        pytest.param(
            lambda: _console().imports[0],
            lief.PE.resolve_ordinals,
            lambda imp: imp.directory.rva,
            id="PE.resolve_ordinals",
        ),
        pytest.param(
            lambda: parse_elf("ELF/ELF64_x86-64_library_libadd.so"),
            lief.ELF.Builder,
            _build_elf,
            id="ELF.Builder",
        ),
        pytest.param(
            lambda: parse_elf("ELF/ELF64_x86-64_library_libadd.so"),
            lambda elf: lief.ELF.Builder(elf, lief.ELF.Builder.config_t()),
            _build_elf,
            id="ELF.Builder.config_t",
        ),
    ],
)
def test_argument_lifetime(argument_of, create, value_of):
    argument = argument_of()
    expected = value_of(create(argument))

    argument = argument_of()
    references = sys.getrefcount(argument)
    created = create(argument)
    assert sys.getrefcount(argument) == references + 1

    del argument
    assert value_of(created) == expected


def test_stream_slice_lifetime():
    content = bytes(range(256))
    stream = lief.VectorStream.from_bytes(content)
    assert stream is not None

    references = sys.getrefcount(stream)
    part = stream.slice(16, 32)
    assert sys.getrefcount(stream) == references + 1
    tail = stream.slice(16)
    assert sys.getrefcount(stream) == references + 2
    assert isinstance(part, lief.SpanStream)
    assert isinstance(tail, lief.SpanStream)

    del tail
    assert sys.getrefcount(stream) == references + 1

    references = sys.getrefcount(part)
    nested = part.slice(8, 16)
    assert sys.getrefcount(part) == references + 1
    nested_tail = part.slice(8)
    assert sys.getrefcount(part) == references + 2
    assert isinstance(nested, lief.SpanStream)
    assert isinstance(nested_tail, lief.SpanStream)

    del stream, part
    assert nested.content == content[24:40]
    assert nested_tail.content == content[24:48]


def test_stream_slice_out_of_bound():
    stream = lief.VectorStream.from_bytes(bytes(range(256)))
    assert stream is not None
    part = stream.slice(16, 32)
    assert isinstance(part, lief.SpanStream)

    references = sys.getrefcount(stream)
    assert stream.slice(16, 4096) is None
    assert stream.slice(4096) is None
    assert sys.getrefcount(stream) == references

    references = sys.getrefcount(part)
    assert part.slice(8, 4096) == lief.lief_errors.read_out_of_bound
    assert part.slice(4096) == lief.lief_errors.read_out_of_bound
    assert sys.getrefcount(part) == references


@pytest.mark.parametrize("stream", [lief.FileStream, lief.VectorStream])
def test_path_references(stream):
    path = get_sample("ELF/ELF64_x86-64_binary_ls.bin")
    references = sys.getrefcount(path)
    for _ in range(10):
        stream.from_file(path)
    assert sys.getrefcount(path) == references


def test_read_too_much():
    """
    read() returns more bytes than requested
    """

    class Greedy(io.IOBase):
        def __init__(self, content: bytes):
            super().__init__()
            self.content = content
            self.position = 0

        def seek(self, offset: int, whence: int = 0) -> int:
            self.position = offset + (len(self.content) if whence == 2 else 0)
            return self.position

        def tell(self) -> int:
            return self.position

        def read(self, _size: int = -1) -> bytes:
            return self.content + bytes(0x100000)

    content = Path(get_sample("ELF/ELF64_x86-64_binary_ls.bin")).read_bytes()
    elf = lief.ELF.parse(Greedy(content))
    assert elf is not None

    assert elf.original_size == len(content)


def test_comdat_info_lifetime():
    coff = parse_coff("COFF/comdata_tls_msvc.obj")
    section = coff.sections[164]
    assert section.comdat_info is not None
    expected = section.comdat_info.symbol.name

    references = sys.getrefcount(section)
    info = section.comdat_info
    assert sys.getrefcount(section) == references + 1

    del coff, section
    assert info is not None
    assert info.symbol.name == expected


@pytest.mark.parametrize(
    "find",
    [
        pytest.param(lambda s, x: s.find_crt_subject(x.subject), id="subject"),
        pytest.param(
            lambda s, x: s.find_crt_subject(x.subject, list(x.serial_number)),
            id="subject-serial_number",
        ),
        pytest.param(lambda s, x: s.find_crt_issuer(x.issuer), id="issuer"),
        pytest.param(
            lambda s, x: s.find_crt_issuer(x.issuer, list(x.serial_number)),
            id="issuer-serial_number",
        ),
    ],
)
def test_found_certificate_lifetime(find):
    expected = _signature().certificates[0]
    signature = _signature()

    references = sys.getrefcount(signature)
    certificate = find(signature, expected)
    assert sys.getrefcount(signature) == references + 1

    del signature
    assert certificate.subject == expected.subject


@pytest.mark.parametrize("path_type", [str, Path])
@pytest.mark.parametrize(
    "use",
    [
        pytest.param(lief.FileStream.from_file, id="FileStream"),
        pytest.param(lief.VectorStream.from_file, id="VectorStream"),
        pytest.param(lief.is_elf, id="is_elf"),
        pytest.param(lambda path: _console().write(path), id="write"),
        pytest.param(
            lambda path: lief.PE.Builder(_console(), lief.PE.Builder.config_t()).write(
                path
            ),
            id="PE.Builder",
        ),
        pytest.param(
            lambda path: lief.ELF.Builder(
                parse_elf("ELF/ELF64_x86-64_binary_ls.bin")
            ).write(path),
            id="ELF.Builder",
        ),
        pytest.param(
            lambda path: lief.MachO.Builder.write(_ls(), path), id="MachO.Builder"
        ),
        pytest.param(_save_dex, id="DEX.File.save"),
    ],
)
def test_path_null_byte(use, path_type, tmp_path: Path):
    with pytest.raises(ValueError):
        use(path_type(tmp_path / "library.dll\0.txt"))
    assert list(tmp_path.iterdir()) == []


@pytest.mark.skipif(not is_linux(), reason="Not a valid name on this system")
def test_path_not_utf8(tmp_path: Path):
    path = os.fsdecode(os.fsencode(tmp_path) + b"/\xe9.exe")
    _console().write(path)

    assert os.listdir(os.fsencode(tmp_path)) == [b"\xe9.exe"]
    assert lief.is_pe(path)
    assert not isinstance(lief.FileStream.from_file(path), lief.lief_errors)

    dex = _kik()
    assert dex is not None
    assert dex.save(path) == path


def test_readinto_buffer_lifetime():
    class Recorder(io.RawIOBase):
        def __init__(self, content: bytes):
            super().__init__()
            self.content = io.BytesIO(content)
            self.buffers = []

        def seek(self, offset: int, whence: int = 0) -> int:
            return self.content.seek(offset, whence)

        def tell(self) -> int:
            return self.content.tell()

        def readinto(self, buffer) -> int:
            self.buffers.append(buffer)
            return self.content.readinto(buffer)

    sample = "PE/PE32_x86-64_binary_avast-free-antivirus-setup-online.exe"
    content = Path(get_sample(sample)).read_bytes()
    recorder = Recorder(content)

    pe = lief.PE.parse(recorder)
    assert pe is not None
    assert [section.name for section in pe.sections] == [
        section.name for section in parse_pe(sample).sections
    ]

    (buffer,) = recorder.buffers
    assert memoryview(buffer).obj is not None
    assert bytes(buffer) == content


def test_error_of_success():
    core = parse_elf("ELF/ELF32_ARM_core_hello.core")

    note = next(n for n in core.notes if isinstance(n, lief.ELF.CorePrStatus))
    registers = lief.ELF.CorePrStatus.Registers

    success = note.set(registers.ARM.R0, 1)
    assert isinstance(success, lief.ok_error_t)

    assert success.is_value
    assert isinstance(success.value, lief.ok_t)

    with pytest.raises(RuntimeError):
        _ = success.error

    error = note.set(registers.AARCH64.X0, 1)
    assert isinstance(error, lief.ok_error_t)

    assert error.is_error
    assert error.error == lief.lief_errors.not_found

    with pytest.raises(RuntimeError):
        _ = error.value


def test_invalid_enum():
    """From: issues/1128"""
    with pytest.raises(ValueError):
        lief.ELF.Header.VERSION.from_value(2)

    assert lief.ELF.Header.VERSION.from_value(0) == lief.ELF.Header.VERSION.NONE

    with pytest.raises(ValueError):
        lief.ELF.Segment.FLAGS(7000000000000000)
