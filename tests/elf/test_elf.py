import itertools
import os
import random
import stat
import subprocess
from pathlib import Path
from subprocess import Popen

import lief
import pytest

from utils import get_sample, has_recent_glibc, is_linux, is_x86_64, parse_elf

is_updated_linux = is_linux() and is_x86_64() and has_recent_glibc()


def _needed_libraries(elf: lief.ELF.Binary) -> list[str | bytes]:
    return [
        entry.name
        for entry in elf.dynamic_entries
        if isinstance(entry, lief.ELF.DynamicEntryLibrary)
    ]


def _dynamic_tags(elf: lief.ELF.Binary) -> list[lief.ELF.DynamicEntry.TAG]:
    return [entry.tag for entry in elf.dynamic_entries]


def test_rpath():
    etterlog = parse_elf("ELF/ELF64_x86-64_binary_etterlog.bin")

    dynamic_entries = etterlog.dynamic_entries

    rpath = [e for e in dynamic_entries if e.tag == lief.ELF.DynamicEntry.TAG.RPATH]

    assert len(rpath) == 1
    last = rpath.pop()
    assert isinstance(last, lief.ELF.DynamicEntryRpath)
    assert last.rpath == "/usr/lib"
    assert last.paths == ["/usr/lib"]
    output = str(last)
    assert "/usr/lib" in output
    assert hash(last) != 0


def test_runpath():
    etterlog = parse_elf("ELF/ELF64_x86-64_binary_systemd-resolve.bin")

    dynamic_entries = etterlog.dynamic_entries

    runpath = [e for e in dynamic_entries if e.tag == lief.ELF.DynamicEntry.TAG.RUNPATH]

    assert len(runpath) == 1
    last = runpath.pop()
    assert isinstance(last, lief.ELF.DynamicEntryRunPath)
    assert last.runpath == "/usr/lib/systemd"
    output = str(last)
    assert "/usr/lib/systemd" in output
    assert hash(last) != 0


def test_gnuhash():
    ls = parse_elf("ELF/ELF64_x86-64_binary_ls.bin")
    gnu_hash = ls.gnu_hash
    assert gnu_hash is not None

    assert gnu_hash.nb_buckets == 33
    assert gnu_hash.symbol_index == 109
    assert gnu_hash.shift2 == 7

    bloom_filters = gnu_hash.bloom_filters

    assert len(bloom_filters) == 2
    assert 0x3FAE01120C48A1A6 in bloom_filters
    assert 0x900004A81310D428 in bloom_filters

    buckets = gnu_hash.buckets
    assert len(buckets) == 33

    buckets_test = [
        109,
        110,
        0,
        0,
        0,
        0,
        0,
        111,
        113,
        114,
        0,
        0,
        0,
        115,
        0,
        116,
        0,
        0,
        117,
        118,
        119,
        0,
        120,
        0,
        0,
        121,
        123,
        124,
        126,
        128,
        129,
        130,
        0,
    ]
    assert buckets_test == buckets

    hash_values = gnu_hash.hash_values
    hash_values_test = [
        0x60E0C78D,
        0xF54162E5,
        0x7FFD8E4E,
        0x1C8BF239,
        0x0EEFD3EB,
        0x1C8C1D29,
        0x1C5871D9,
        0x5B7F3E03,
        0x759A6A7F,
        0x0EF18DB9,
        0x0BA53E4D,
        0x9789A097,
        0x9E7650BC,
        0x0D39AD3D,
        0x12F7C433,
        0xEB01FAB6,
        0xECD54543,
        0xAD3C9892,
        0x72632CCF,
        0x12F7A2B3,
        0x7C92E3BB,
        0x7C96F087,
    ]
    assert hash_values == hash_values_test

    # for s in list(ls.dynamic_symbols)[gnu_hash.symbol_index:]:
    #    print(gnu_hash.check(s.name), s.name)
    assert all(
        gnu_hash.check(x.name)  # type: ignore
        for x in list(ls.dynamic_symbols)[gnu_hash.symbol_index :]
    )

    assert not gnu_hash.check("foofdsfdsfds")
    assert not gnu_hash.check("fazertrvkdfsrezklqpfjeopqdi")

    output = str(gnu_hash)
    assert len(output) > 0
    assert hash(gnu_hash) != 0


@pytest.mark.parametrize("sample", ["ELF/ELF64_x86-64_binary_ls.bin"])
def test_permutation(tmp_path: Path, sample: str):

    binary = lief.ELF.parse(get_sample(sample))
    assert binary is not None
    dynamic_symbols = binary.dynamic_symbols

    permutation = list(range(1, len(dynamic_symbols)))
    random.shuffle(permutation)
    permutation = [0] + permutation
    binary.permute_dynamic_symbols(permutation)

    output = tmp_path / "out.permutated"
    lief.logging.info(f"Output: {output}")
    binary.write(output)

    if not is_updated_linux:
        return

    st = os.stat(output)
    os.chmod(output, st.st_mode | stat.S_IEXEC)

    with Popen(
        [output, "--help"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    ) as P:
        assert P.stdout is not None
        stdout = P.stdout.read().decode("utf8")
        lief.logging.info(stdout)
        P.communicate()
        assert P.returncode == 0


def test_notes():
    systemd_resolve = parse_elf("ELF/ELF64_x86-64_binary_systemd-resolve.bin")
    notes = systemd_resolve.notes
    assert len(notes) == 3

    n1 = notes[0]
    n2 = notes[1]
    n3 = notes[2]

    assert n1.name == "GNU"
    assert n2.name == "GNU"
    assert n3.name == "GNU"

    assert n1.type == lief.ELF.Note.TYPE.GNU_ABI_TAG
    assert n2.type == lief.ELF.Note.TYPE.GNU_BUILD_ID
    assert n3.type == lief.ELF.Note.TYPE.GNU_GOLD_VERSION

    assert isinstance(n1, lief.ELF.NoteAbi)

    assert n1.abi == lief.ELF.NoteAbi.ABI.LINUX
    assert n1.version == [2, 6, 32]

    assert list(n2.description) == [
        0x7E,
        0x68,
        0x6C,
        0x7D,
        0x79,
        0x9B,
        0xA4,
        0xCD,
        0x32,
        0xA2,
        0x34,
        0xE8,
        0x4F,
        0xD7,
        0x45,
        0x98,
        0x21,
        0x32,
        0x9D,
        0xC8,
    ]

    assert "".join(map(chr, n3.description)) == "gold 1.12"


def test_symbols_access():
    hello = parse_elf("ELF/ELF64_x86-64_binary_hello-gdb.bin")

    symbols = hello.symbols
    dynamic_symbols = hello.dynamic_symbols
    symtab_symbols = hello.symtab_symbols

    assert all(s in symbols for s in dynamic_symbols)
    assert all(s in symbols for s in symtab_symbols)


def test_strings():
    hello = parse_elf("ELF/ELF64_x86-64_binary_all.bin")

    assert len(hello.strings) > 0
    assert "add_1" in hello.strings


def test_relocation_size():
    aarch64_toybox = parse_elf("ELF/ELF64_AARCH64_piebinary_toybox.pie")
    arm_ls = parse_elf("ELF/ELF32_ARM_binary_ls.bin")
    x86_ls = parse_elf("ELF/ELF32_x86_binary_ls.bin")
    x86_64_ls = parse_elf("ELF/ELF64_x86-64_binary_ld.bin")

    for r in itertools.chain(
        aarch64_toybox.dynamic_relocations, aarch64_toybox.pltgot_relocations
    ):
        if r.type == lief.ELF.Relocation.TYPE.AARCH64_RELATIVE:
            assert r.size == 64

        if r.type == lief.ELF.Relocation.TYPE.AARCH64_GLOB_DAT:
            assert r.size == 64

        if r.type == lief.ELF.Relocation.TYPE.AARCH64_JUMP_SLOT:
            assert r.size == 64

    for r in itertools.chain(arm_ls.dynamic_relocations, arm_ls.pltgot_relocations):
        if r.type == lief.ELF.Relocation.TYPE.ARM_RELATIVE:
            assert r.size == 32

        if r.type == lief.ELF.Relocation.TYPE.ARM_GLOB_DAT:
            assert r.size == 32

        if r.type == lief.ELF.Relocation.TYPE.ARM_ABS32:
            assert r.size == 32

        if r.type == lief.ELF.Relocation.TYPE.ARM_JUMP_SLOT:
            assert r.size == 32

    for r in itertools.chain(x86_ls.dynamic_relocations, x86_ls.pltgot_relocations):
        if r.type == lief.ELF.Relocation.TYPE.X86_GLOB_DAT:
            assert r.size == 32

        if r.type == lief.ELF.Relocation.TYPE.X86_COPY:
            assert r.size == 32

        if r.type == lief.ELF.Relocation.TYPE.X86_JUMP_SLOT:
            assert r.size == 32

    for r in itertools.chain(
        x86_64_ls.dynamic_relocations, x86_64_ls.pltgot_relocations
    ):
        if r.type == lief.ELF.Relocation.TYPE.X86_64_GLOB_DAT:
            assert r.size == 64

        if r.type == lief.ELF.Relocation.TYPE.X86_64_COPY:
            assert r.size == 32

        if r.type == lief.ELF.Relocation.TYPE.X86_64_JUMP_SLOT:
            assert r.size == 64


def test_sectionless():
    sample = "ELF/ELF64_x86-64_binary_rvs.bin"
    rvs = lief.ELF.parse(get_sample(sample))
    assert rvs is not None
    dynsym = list(rvs.dynamic_symbols)
    assert len(dynsym) == 10


def test_dynamic_flags():
    sample = "ELF/ELF32_ARM_binary_ls.bin"
    ls = lief.ELF.parse(get_sample(sample))
    assert ls is not None
    d_flags = ls.get(lief.ELF.DynamicEntry.TAG.FLAGS)
    d_flags_1 = ls.get(lief.ELF.DynamicEntry.TAG.FLAGS_1)

    assert isinstance(d_flags, lief.ELF.DynamicEntryFlags)
    assert isinstance(d_flags_1, lief.ELF.DynamicEntryFlags)

    assert lief.ELF.DynamicEntryFlags.FLAG.BIND_NOW in d_flags
    assert lief.ELF.DynamicEntryFlags.FLAG.NOW in d_flags_1

    # Test str() and hash() on DynamicEntryFlags
    output = str(d_flags)
    assert len(output) > 0
    output_1 = str(d_flags_1)
    assert len(output_1) > 0
    assert hash(d_flags) != 0

    # Test flags list
    flags_list = d_flags.flags
    assert len(flags_list) > 0
    flags_list_1 = d_flags_1.flags
    assert len(flags_list_1) > 0

    # Test add/remove on FLAGS
    d_flags.add(lief.ELF.DynamicEntryFlags.FLAG.STATIC_TLS)
    assert d_flags.has(lief.ELF.DynamicEntryFlags.FLAG.STATIC_TLS)
    d_flags.remove(lief.ELF.DynamicEntryFlags.FLAG.STATIC_TLS)
    assert not d_flags.has(lief.ELF.DynamicEntryFlags.FLAG.STATIC_TLS)

    # Test add/remove on FLAGS_1
    d_flags_1.add(lief.ELF.DynamicEntryFlags.FLAG.NODELETE)
    assert d_flags_1.has(lief.ELF.DynamicEntryFlags.FLAG.NODELETE)
    d_flags_1.remove(lief.ELF.DynamicEntryFlags.FLAG.NODELETE)
    assert not d_flags_1.has(lief.ELF.DynamicEntryFlags.FLAG.NODELETE)

    # Cross-type checks: FLAGS entry should not accept FLAGS_1 values and vice versa
    assert not d_flags.has(lief.ELF.DynamicEntryFlags.FLAG.NOW)
    assert not d_flags_1.has(lief.ELF.DynamicEntryFlags.FLAG.BIND_NOW)
    d_flags.add(lief.ELF.DynamicEntryFlags.FLAG.NOW)  # should be no-op
    d_flags_1.add(lief.ELF.DynamicEntryFlags.FLAG.BIND_NOW)  # should be no-op
    d_flags.remove(lief.ELF.DynamicEntryFlags.FLAG.NOW)  # should be no-op
    d_flags_1.remove(lief.ELF.DynamicEntryFlags.FLAG.BIND_NOW)  # should be no-op


def test_dynamic_flags_several():
    ls = parse_elf("ELF/ELF32_ARM_binary_ls.bin")

    FLAG = lief.ELF.DynamicEntryFlags.FLAG

    d_flags = ls.get(lief.ELF.DynamicEntry.TAG.FLAGS)
    d_flags_1 = ls.get(lief.ELF.DynamicEntry.TAG.FLAGS_1)

    assert isinstance(d_flags, lief.ELF.DynamicEntryFlags)
    assert isinstance(d_flags_1, lief.ELF.DynamicEntryFlags)

    for entry in (d_flags, d_flags_1):
        for f in entry.flags:
            entry.remove(f)
        assert entry.value == 0

    d_flags.add(FLAG.ORIGIN)
    d_flags.add(FLAG.BIND_NOW)
    assert d_flags.value == 0x9
    assert d_flags.flags == [FLAG.ORIGIN, FLAG.BIND_NOW]

    d_flags_1.add(FLAG.NODEFLIB)
    d_flags_1.add(FLAG.PIE)
    assert d_flags_1.value == 0x8000800
    assert d_flags_1.flags == [FLAG.NODEFLIB, FLAG.PIE]


def test_unwind_arm():
    sample = "ELF/ELF32_ARM_binary_ls.bin"
    ls = lief.ELF.parse(get_sample(sample))
    assert ls is not None

    assert ls.original_size == Path(get_sample(sample)).stat().st_size

    functions = sorted(ls.functions, key=lambda f: f.address)

    assert len(functions) == 265

    assert functions[0].address == 19684
    assert functions[0].size == 0
    assert functions[0].name == "open"

    assert functions[-1].address == 102372
    assert functions[-1].size == 0
    assert functions[-1].name == ""


def test_unwind_x86():
    sample = "ELF/ELF64_x86-64_binary_ld.bin"
    ld = lief.ELF.parse(get_sample(sample))
    assert ld is not None

    functions = sorted(ld.functions, key=lambda f: f.address)

    assert len(functions) == 503

    assert functions[0].address == 4209304
    assert functions[0].size == 0
    assert functions[0].name == "_init"

    assert functions[10].size == 174
    assert functions[10].name == ""

    assert functions[-1].address == 4409396
    assert functions[-1].size == 0
    assert functions[-1].name == "_fini"


def test_misc():
    sample = "ELF/ELF64_x86-64_binary_ld.bin"
    ld = lief.ELF.parse(get_sample(sample))
    assert ld is not None

    text = ld.get_section(".text")
    assert text is not None

    assert not ld.has_section_with_offset(0)
    assert not ld.has_section_with_va(0xFFFFFFFF)

    assert ld.has_section_with_offset(text.offset + 10)
    assert ld.has_section_with_va(text.virtual_address + 10)

    assert lief.ELF.Segment.from_raw(b"") == lief.lief_errors.corrupted

    raw = """
    06 00 00 00 04 00 00 00 40 00 00 00 00 00 00 00
    40 00 00 00 00 00 00 00 40 00 00 00 00 00 00 00
    d8 02 00 00 00 00 00 00 d8 02 00 00 00 00 00 00
    08 00 00 00 00 00 00 00
    """
    raw = raw.replace("\n", "").replace("  ", " ").replace("  ", " ").strip()
    hexdigits = raw.split(" ")
    raw_bytes = bytes(int(c, 16) for c in hexdigits)

    assert isinstance(lief.ELF.Segment.from_raw(raw_bytes), lief.ELF.Segment)


@pytest.mark.private
def test_issue_1241():
    elf = parse_elf("private/ELF/issue_1241.bin")
    assert elf.gnu_hash is not None
    assert len(elf.gnu_hash.bloom_filters) == 16384


def test_dynamic_entry_array():
    elf = parse_elf("ELF/ELF64_x86-64_binary_ls.bin")
    assert elf is not None

    init_array = elf.get(lief.ELF.DynamicEntry.TAG.INIT_ARRAY)
    assert init_array is not None
    assert isinstance(init_array, lief.ELF.DynamicEntryArray)

    output = str(init_array)
    assert len(output) > 0
    assert hash(init_array) != 0

    arr = init_array.array
    assert len(arr) > 0

    # Test indexing
    assert init_array[0] == arr[0]


def test_symbol_version_str():
    elf = parse_elf("ELF/ELF64_x86-64_binary_ls.bin")
    assert elf is not None

    # Test SymbolVersionRequirement
    svr_list = elf.symbols_version_requirement
    assert len(svr_list) > 0
    output = str(svr_list[0])
    assert len(output) > 0
    assert hash(svr_list[0]) != 0

    symbol = elf.get_dynamic_symbol("getenv")
    assert symbol is not None
    version = symbol.symbol_version
    assert version is not None
    assert str(version) == "GLIBC_2.2.5(3)"
    aux = version.symbol_version_auxiliary
    assert isinstance(aux, lief.ELF.SymbolVersionAuxRequirement)

    assert str(lief.ELF.SymbolVersion.local) == "* Local *"
    assert str(lief.ELF.SymbolVersion.global_) == "* Global *"

    unresolved = lief.ELF.SymbolVersion(7)
    assert str(unresolved) == "* ERROR (7) *"
    unresolved.symbol_version_auxiliary = aux
    assert unresolved.value == aux.other
    assert str(unresolved) == str(version)


def test_header_str():
    elf = parse_elf("ELF/ELF64_x86-64_binary_ls.bin")
    assert elf is not None

    header = elf.header
    output = str(header)
    assert "Class" in output
    assert hash(header) != 0


def test_symbol_str():
    elf = parse_elf("ELF/ELF64_x86-64_binary_ls.bin")
    assert elf is not None

    for sym in elf.dynamic_symbols:
        output = str(sym)
        assert len(output) > 0
        break


def test_symtab_symbol_str():
    elf = parse_elf("ELF/ELF64_x86-64_binary_all.bin")
    assert elf is not None
    for sym in elf.symtab_symbols:
        output = str(sym)
        assert len(output) > 0
        break


def test_note_str():
    elf = parse_elf("ELF/ELF64_x86-64_binary_systemd-resolve.bin")
    assert elf is not None
    for note in elf.notes:
        output = str(note)
        assert len(output) > 0
        assert hash(note) != 0


def test_dynamic_entries_str():
    elf = parse_elf("ELF/ELF64_x86-64_binary_ls.bin")
    assert elf is not None
    for entry in elf.dynamic_entries:
        output = str(entry)
        assert len(output) > 0


def test_section_str():
    elf = parse_elf("ELF/ELF64_x86-64_binary_ls.bin")
    assert elf is not None
    for section in elf.sections:
        output = str(section)
        assert len(output) > 0
        break


def test_segment_str():
    elf = parse_elf("ELF/ELF64_x86-64_binary_ls.bin")
    assert elf is not None
    for segment in elf.segments:
        output = str(segment)
        assert len(output) > 0
        break


def test_header_setters():
    """Exercise setter methods on ELF Header to cover inline setters."""
    elf = parse_elf("ELF/ELF64_x86-64_binary_ls.bin")
    assert elf is not None

    hdr = elf.header
    hdr.file_type = hdr.file_type
    hdr.machine_type = hdr.machine_type
    hdr.object_file_version = hdr.object_file_version
    hdr.entrypoint = hdr.entrypoint
    hdr.program_header_offset = hdr.program_header_offset
    hdr.section_header_offset = hdr.section_header_offset
    hdr.processor_flag = hdr.processor_flag
    hdr.header_size = hdr.header_size
    hdr.program_header_size = hdr.program_header_size
    hdr.numberof_segments = hdr.numberof_segments
    hdr.section_header_size = hdr.section_header_size
    hdr.numberof_sections = hdr.numberof_sections
    hdr.section_name_table_idx = hdr.section_name_table_idx


def test_contains_sections():
    elf = parse_elf("ELF/ELF64_x86-64_binary_ls.bin")

    text = elf.get_section(".text")
    assert text is not None

    assert elf.contains_sections(text.file_offset, text.file_offset + 1)
    assert elf.contains_sections(text.file_offset - 1, text.file_offset + text.size + 1)
    assert not elf.contains_sections(text.file_offset, text.file_offset)

    shdr = elf.header.section_header_offset
    assert elf.contains_sections(shdr, shdr + 1)

    # The ELF header is not wrapped by any section
    assert not elf.contains_sections(0, 1)


def test_add_library_at(tmp_path: Path):
    elf = parse_elf("ELF/ELF64_x86-64_binary_etterlog.bin")
    first, *others = _needed_libraries(elf)

    assert elf.add_library_at("libfirst.so", 0).name == "libfirst.so"
    assert elf.add_library_at("libsecond.so", 2).name == "libsecond.so"
    assert elf.add_library_at("liblast.so", 1000).name == "liblast.so"

    expected = ["libfirst.so", first, "libsecond.so", *others, "liblast.so"]
    assert _needed_libraries(elf) == expected

    tags = _dynamic_tags(elf)
    nb_libraries = len(expected)
    assert tags[:nb_libraries] == [lief.ELF.DynamicEntry.TAG.NEEDED] * nb_libraries
    assert tags[nb_libraries] == lief.ELF.DynamicEntry.TAG.RPATH

    output = tmp_path / "etterlog.bin"
    elf.write(output)

    new = parse_elf(output)
    assert _needed_libraries(new) == expected


def test_add_library_at_without_library():
    elf = parse_elf("ELF/ld-linux-x86-64.so.2")
    assert _needed_libraries(elf) == []

    elf.add_library_at("libfoo.so", 3)

    assert _needed_libraries(elf) == ["libfoo.so"]
    assert _dynamic_tags(elf)[-1] == lief.ELF.DynamicEntry.TAG.NULL


def test_add_library_before(tmp_path: Path):
    elf = parse_elf("ELF/ELF64_x86-64_binary_etterlog.bin")
    original = _needed_libraries(elf)

    lib = elf.add_library_before("libfoo.so", "libc.so.6")
    lib.name = "libbar.so"

    expected = [*original[:-1], "libbar.so", "libc.so.6"]
    assert _needed_libraries(elf) == expected

    output = tmp_path / "etterlog.bin"
    elf.write(output)

    new = parse_elf(output)

    assert _needed_libraries(new) == expected


def test_add_library_before_missing_reference():
    elf = parse_elf("ELF/ELF64_x86-64_binary_etterlog.bin")
    original = _needed_libraries(elf)

    elf.add_library_before("libfoo.so", "libmissing.so")

    assert _needed_libraries(elf) == [*original, "libfoo.so"]
    assert _dynamic_tags(elf)[len(original) + 1] == lief.ELF.DynamicEntry.TAG.RPATH


@pytest.mark.parametrize(
    "sample",
    [
        # ET_EXEC
        "ELF/ELF64_x86-64_binary_ls.bin",
        # ET_DYN with DF_1_PIE and PT_INTERP
        "ELF/batch-x86-64/test.go.pie.bin",
        # ET_DYN with DF_1_PIE and no PT_INTERP: a static PIE
        "ELF/elf64_static_pie.bin",
        # ET_DYN with PT_INTERP, no DF_1_PIE and no DT_SONAME: an older linker
        "ELF/ELF32_ARM_binary_ls.bin",
    ],
)
def test_executable(sample: str):
    elf = parse_elf(get_sample(sample))

    assert elf.is_executable
    assert not elf.is_shared_library


@pytest.mark.parametrize(
    "sample",
    [
        "ELF/ELF32_x86_library_libshellx.so",
        "ELF/ld-linux-x86-64.so.2",
        "ELF/s390x-linux-gnu-libc.so",
    ],
)
def test_shared_library(sample: str):
    elf = parse_elf(get_sample(sample))
    assert elf.is_shared_library
    assert not elf.is_executable


@pytest.mark.parametrize(
    "sample",
    [
        "ELF/ELF64_x86-64_object_builder.o",
        "ELF/ELF64_x86-64_core_hello.core",
    ],
)
def test_neither(sample: str):
    elf = parse_elf(get_sample(sample))

    assert not elf.is_executable
    assert not elf.is_shared_library
