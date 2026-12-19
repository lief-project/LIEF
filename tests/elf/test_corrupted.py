import struct
import subprocess
import sys
from pathlib import Path
from textwrap import dedent

import lief
import pytest

from utils import address_space_limiter, get_sample, needs_linux, parse_elf

CWD = Path(__file__).parent


def test_symbols():
    target = parse_elf("ELF/ELF32_x86_library_libshellx.so")
    symbols = [
        sym
        for idx, sym in enumerate(target.dynamic_symbols)
        if idx == 0 or len(sym.name) > 0
    ]
    assert len(symbols) == 48

    assert symbols[2].name == "__cxa_atexit"


def test_relocations():
    target = parse_elf("ELF/ELF32_x86_library_libshellx.so")
    relocations = target.relocations
    assert len(relocations) == 47

    assert relocations[10].symbol is not None
    assert relocations[10].symbol.name == "strlen"


@needs_linux
@pytest.mark.private
def test_section_overflow():
    sample = Path(get_sample("private/ELF/section_overflow.elf")).absolute()

    subprocess.check_call(
        [sys.executable, "-c", f'import lief; lief.parse(r"{sample}")'],
        timeout=60.0,
        preexec_fn=address_space_limiter(),
    )


@pytest.mark.private
def test_dynamic_entries_capped():
    sample = get_sample("private/ELF/dynamic_no_null.elf")
    elf = lief.ELF.parse(sample)
    assert elf is not None
    assert len(elf.dynamic_entries) == 1000


@pytest.mark.private
def test_gnu_hash_zero():
    sample = get_sample("private/ELF/corrupted_gnu_hash.elf")
    if lief.__extended__:
        pytest.skip(reason="TODO(romain): broken on the CI (only)")

    script = dedent(f"""\
        import lief;
        b = lief.ELF.parse(r'{sample}');
        assert b is not None;
        gh = b.gnu_hash;
        assert gh is not None;
        assert gh.nb_buckets == 0 and len(gh.bloom_filters) == 0;
        assert gh.check('foo') is False;
        assert gh.check_bucket(0) is False;
        assert gh.check_bloom_filter(0) is False""")
    subprocess.check_call([sys.executable, "-c", script], timeout=10.0)


def test_section_segment_links():
    elf = lief.ELF.parse(CWD / "hello_lief.bin")
    assert elf is not None
    assert sum(len(section.segments) for section in elf.sections) == 11

    dynamic = elf.get_section(".dynamic")
    assert dynamic is not None
    assert [segment.type for segment in dynamic.segments] == [
        lief.ELF.Segment.TYPE.LOAD,
        lief.ELF.Segment.TYPE.DYNAMIC,
        lief.ELF.Segment.TYPE.GNU_RELRO,
    ]

    pt_load = elf.segments[0]
    assert [section.name for section in pt_load.sections] == [
        ".hash",
        ".dynsym",
        ".dynstr",
        ".text",
        ".rodata",
        ".eh_frame_hdr",
        ".eh_frame",
    ]


@pytest.mark.private
@needs_linux
def test_section_segment_links_capped():
    nb_sections = 0xFFFF
    nb_segments = 10_000

    fixture = Path(get_sample("private/ELF/section_segment_links.elf")).absolute()

    code = dedent(f"""\
    import lief
    import sys
    lief.logging.disable()
    elf = lief.ELF.parse(sys.argv[1])
    assert elf is not None
    assert len(elf.sections) == {nb_sections}
    assert len(elf.segments) == {nb_segments}
    nb_links = sum(len(segment.sections) for segment in elf.segments)
    assert nb_links == 1_000_000, nb_links
    assert nb_links == sum(len(section.segments) for section in elf.sections)
    """)

    subprocess.check_call(
        [sys.executable, "-c", code, str(fixture)],
        timeout=60.0,
        preexec_fn=address_space_limiter(),
    )


def test_relocate_shstrtab_name(tmp_path: Path):
    """GHSA-jrqq-qr56-xgcv"""
    elf = parse_elf(CWD / "hello_lief.bin")
    names = [section.name for section in elf.sections]

    new_name = ".shstrtab.lief.non.regression.with.a.long.name"
    shstrtab = elf.get_section(".shstrtab")
    assert shstrtab is not None
    shstrtab.name = new_name

    output = tmp_path / "hello_lief.bin"
    elf.write(output)

    new = lief.ELF.parse(output)
    assert new is not None
    assert new.sections[new.header.section_name_table_idx].name == new_name
    assert sorted(section.name for section in new.sections) == sorted(
        new_name if name == ".shstrtab" else name for name in names
    )


@pytest.mark.private
def test_relocate_shstrtab_after_wrapping_section():
    """GHSA-q536-9r6g-4p3v"""
    elf = parse_elf("private/ELF/ghsa_q536_9r6g_4p3v.elf")
    # The offset and the size of section #0 are 2**64 - 1: the end of the
    # sections wraps around, and the relocated .shstrtab would go there.
    assert elf.sections[0].offset == elf.sections[0].size == 2**64 - 1
    assert elf.last_offset_section == 2**64 - 2

    assert elf.write_to_bytes() == b""


def test_write_unreadable_content():
    def _section(name: int, sh_type: int, offset: int, size: int) -> bytes:
        return struct.pack("<IIQQQQIIQQ", name, sh_type, 0, 0, offset, size, 0, 0, 0, 0)

    shstrtab = b"\0.shstrtab\0.bad\0"
    header = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01",  # Magic + ELFCLASS64, ELFDATA2LSB, EV_CURRENT
        1,                       # e_type: ET_REL
        0x3E,                    # e_machine: x86-64
        1,                       # e_version
        0,                       # e_entry
        0,                       # e_phoff
        64 + len(shstrtab),      # e_shoff
        0,                       # e_flags
        64,                      # e_ehsize
        0,                       # e_phentsize
        0,                       # e_phnum
        64,                      # e_shentsize
        3,                       # e_shnum
        1,                       # e_shstrndx
    )  # fmt: off

    raw = (
        header
        + shstrtab
        + _section(0, 0, 0, 0)
        + _section(1, 3, 64, len(shstrtab))          # .shstrtab: SHT_STRTAB
        + _section(11, 1, 0x1000000000000000, 0x10)  # .bad:      SHT_PROGBITS
        )  # fmt: off

    elf = lief.ELF.parse(raw)
    assert elf is not None

    bad = elf.get_section(".bad")
    assert bad is not None
    assert len(bad.content) == 0

    built = elf.write_to_bytes()
    assert 0 < len(built) < 0x10000


def test_write_unreadable_segment():
    """GHSA-fg6v-7w69-xjxm"""
    elf = parse_elf("ELF/ELF64_x86-64_binary_ls.bin")
    names = [section.name for section in elf.sections]
    offset = elf.header.section_header_offset

    # Stretch the last PT_LOAD over the section table and past the end of the
    # file, so that its content can't be read
    segment = elf.segments[3]
    assert segment.type == lief.ELF.Segment.TYPE.LOAD
    segment.physical_size = 0x1000
    assert segment.file_offset < offset < segment.file_offset + segment.physical_size
    assert len(segment.content) == 0

    new = lief.ELF.parse(elf.write_to_bytes())
    assert new is not None
    assert [section.name for section in new.sections] == names


@needs_linux
@pytest.mark.private
def test_corrupted_section_offset(tmp_path: Path):
    testcase = Path(get_sample("private/ELF/corrupted_section_offset.elf")).absolute()

    code = dedent("""\
    import lief
    import sys
    lief.logging.disable()
    elf = lief.ELF.parse(sys.argv[1])
    assert elf is not None
    elf.add(lief.ELF.DynamicEntry(lief.ELF.DynamicEntry.TAG.DEBUG_TAG, 0))
    elf.write(sys.argv[2])
    """)

    subprocess.check_call(
        [sys.executable, "-c", code, str(testcase), str(tmp_path / "out.elf")],
        timeout=60.0,
        preexec_fn=address_space_limiter(),
    )
