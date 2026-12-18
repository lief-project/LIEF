from functools import lru_cache
from pathlib import Path

import lief
import pytest

from utils import check_layout, parse_elf


@lru_cache(maxsize=1)
def _get_target() -> lief.ELF.Binary:
    config = lief.ELF.ParserConfig()
    config.count_mtd = lief.ELF.ParserConfig.DYNSYM_COUNT.HASH
    return parse_elf("ELF/ELF64_x86-64_binary_rvs.bin", config)


def _make_sectionless(sample: str, tmp_path: Path) -> lief.ELF.Binary:
    elf = parse_elf(sample)
    elf.header.numberof_sections = 0
    elf.header.section_header_offset = 0
    out = tmp_path / f"{Path(sample).name}.sectionless"
    elf.write(out)
    sectionless = parse_elf(out)
    assert sectionless.header.section_header_offset == 0
    assert sectionless.header.numberof_sections == 0
    return sectionless


def _dummy_load_segment() -> lief.ELF.Segment:
    segment = lief.ELF.Segment()
    segment.type = lief.ELF.Segment.TYPE.LOAD
    segment.add(lief.ELF.Segment.FLAGS.R)
    segment.content = [0xCC] * 0x100
    return segment


def test_symbols():
    symbols = _get_target().dynamic_symbols
    assert len(symbols) == 10

    assert symbols[2].name == "_IO_putc"


def test_relocations():
    relocations = _get_target().relocations
    assert len(relocations) == 10

    assert relocations[0].symbol is not None
    assert relocations[0].symbol.name == "__gmon_start__"


@pytest.mark.parametrize(
    ("sample", "strategy", "validate_layout"),
    [
        ("ELF/lib_symbol_versions.so", lief.ELF.Binary.PHDR_RELOC.PIE_SHIFT, True),
        ("ELF/lib_symbol_versions.so", lief.ELF.Binary.PHDR_RELOC.BSS_END, False),
        ("ELF/lib_symbol_versions.so", lief.ELF.Binary.PHDR_RELOC.FILE_END, True),
        (
            "ELF/ELF64_x86-64_binary_rvs.bin",
            lief.ELF.Binary.PHDR_RELOC.EXEC_BACKWARD,
            True,
        ),
    ],
)
def test_relocate_phdr_table_preserves_zero_section_header_offset(
    tmp_path: Path,
    sample: str,
    strategy: lief.ELF.Binary.PHDR_RELOC,
    validate_layout: bool,
):
    elf = (
        parse_elf(sample)
        if sample.endswith("rvs.bin")
        else _make_sectionless(sample, tmp_path)
    )
    assert elf.header.section_header_offset == 0
    assert elf.relocate_phdr_table(strategy) > 0
    assert elf.header.section_header_offset == 0

    filename = f"{Path(sample).name}.{strategy.name}"
    out = tmp_path / filename
    elf.write(out)

    new = parse_elf(out)
    assert new.header.section_header_offset == 0

    if validate_layout:
        check_layout(new)


@pytest.mark.parametrize(
    "sample",
    [
        "ELF/ELF64_x86-64_binary_rvs.bin",
        "ELF/lib_symbol_versions.so",
    ],
)
def test_add_segment_preserves_zero_section_header_offset(tmp_path: Path, sample: str):
    elf = (
        parse_elf(sample)
        if sample.endswith("rvs.bin")
        else _make_sectionless(sample, tmp_path)
    )

    assert elf.header.section_header_offset == 0
    assert elf.add(_dummy_load_segment()) is not None
    assert elf.header.section_header_offset == 0

    filename = f"{Path(sample).name}.added"
    out = tmp_path / filename
    elf.write(out)

    new = parse_elf(out)
    assert new.header.section_header_offset == 0
    check_layout(new)


def test_replace_segment_preserves_zero_section_header_offset(tmp_path: Path):
    elf = parse_elf("ELF/ELF64_x86-64_binary_rvs.bin")
    assert elf.header.section_header_offset == 0

    note = elf.get(lief.ELF.Segment.TYPE.NOTE)
    assert note is not None

    assert elf.replace(_dummy_load_segment(), note) is not None
    assert elf.header.section_header_offset == 0

    out = tmp_path / "rvs.replaced"
    elf.write(out)

    new = parse_elf(out)
    assert new.header.section_header_offset == 0
    check_layout(new)


def test_extend_segment_preserves_zero_section_header_offset(tmp_path: Path):
    elf = parse_elf("ELF/ELF64_x86-64_binary_rvs.bin")
    assert elf.header.section_header_offset == 0

    last_load = [s for s in elf.segments if s.type == lief.ELF.Segment.TYPE.LOAD][-1]
    assert elf.extend(last_load, 0x1000) is not None
    assert elf.header.section_header_offset == 0

    out = tmp_path / "rvs.extended"
    elf.write(out)

    new = parse_elf(out)
    assert new.header.section_header_offset == 0
    check_layout(new)


def test_section_modifications_preserve_zero_section_header_offset():
    elf = parse_elf("ELF/ELF64_x86-64_binary_rvs.bin")
    assert elf.header.section_header_offset == 0

    section = lief.ELF.Section(".lief.test", lief.ELF.Section.TYPE.PROGBITS)
    section.content = [0xAA] * 0x40
    added = elf.add(section, loaded=False)
    assert added is not None
    assert elf.header.section_header_offset == 0

    assert elf.extend(added, 0x40) is not None
    assert elf.header.section_header_offset == 0


def test_object_file_relocate_preserves_zero_section_header_offset(tmp_path: Path):
    elf = parse_elf("ELF/batch-x86-64/test.clang.o")
    symtab = elf.get_section(".symtab")
    assert symtab is not None
    symtab.name = ".foooooootab"
    elf.header.section_header_offset = 0

    config = lief.ELF.Builder.config_t()
    config.force_relocate = True

    out = tmp_path / "test.clang.o"
    elf.write(out, config)

    new = parse_elf(out)
    assert new.header.section_header_offset == 0
