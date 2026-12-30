import struct
from textwrap import dedent

import lief
import pytest

from utils import parse_coff


@pytest.mark.private
def test_relocation_overflow():
    coff = parse_coff("private/COFF/relocations_overflow.obj")

    section = coff.sections[3]

    assert section.has_extended_relocations
    assert section.numberof_relocations == 0xFFFF
    assert len(section.relocations) == 131077
    assert section.relocations[0].address == 131077
    assert (
        str(section.relocations[131076])
        == dedent("""\
    0x000f0022                AMD64_REL32 0x00000016 symbol=?foo@@YAHHH@Z section=.text""")
    )


@pytest.mark.private
def test_sections_overflow():
    coff = parse_coff("private/COFF/big_coff.cpp.obj")
    assert len(coff.sections) == 65541
    assert coff.sections[0].symbols[1].auxiliary_symbols[0].section_idx == 65537  # type: ignore


def test_bigobj_symbol_section_index():
    # The first section index that does not fit in a signed 16-bit field.
    count = 0x8000
    sections = struct.pack("<8s32x", b".data") * (count - 1)
    sections += struct.pack("<8s32x", b".last")
    header = struct.pack(
        "<HHHHI16s16xIII",
        0,
        0xFFFF,
        2,
        0x8664,
        0,
        bytes.fromhex("c7a1bad1eebaa94baf20faf66aa4dcb8"),
        count,
        56 + len(sections),
        1,
    )
    symbol = struct.pack("<8sIiHBB", b"target", 0, count, 0, 2, 0)
    coff = lief.COFF.parse(header + sections + symbol + struct.pack("<I", 4))
    assert coff is not None
    target = coff.symbols[0]
    assert target.section_idx == count
    assert target.section is not None
    assert target.section.name == ".last"
