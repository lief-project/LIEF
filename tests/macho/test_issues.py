import ctypes
import os
import struct
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from textwrap import dedent

import lief
import pytest

from utils import address_space_limiter, get_sample, needs_linux, parse_macho


def _run(code: str, *args: str):
    subprocess.check_call(
        [sys.executable, "-c", dedent(code), *args],
        preexec_fn=address_space_limiter(),
        timeout=60.0,
        env={**os.environ, "MALLOC_PERTURB_": "165"},
    )


def _extend_segment(binary: lief.MachO.Binary, name: str) -> bool:
    segment = binary.get_segment(name)
    assert segment is not None
    return binary.extend_segment(segment, 0x1000)


def test_945():
    target = parse_macho("MachO/python3_issue_476.bin").at(0)
    assert target is not None
    segments = target.segments

    assert all(isinstance(s, lief.MachO.SegmentCommand) for s in segments)
    assert "__LINKEDIT" in {s.name for s in segments}

    for load_command in target.commands:
        if load_command.command in (
            lief.MachO.LoadCommand.TYPE.SEGMENT,
            lief.MachO.LoadCommand.TYPE.SEGMENT_64,
        ):
            assert isinstance(load_command, lief.MachO.SegmentCommand)


def test_993(tmp_path: Path):
    target = parse_macho("MachO/alivcffmpeg_armv7.dylib")
    out = Path(tmp_path) / "issue_993.dylib"
    target.write(out)

    new = lief.MachO.parse(out)
    assert new is not None
    not_err, msg = lief.MachO.check_layout(new)
    assert not_err, msg


def test_1087():
    target = parse_macho("MachO/fbcb7580db7bc04d695c3fd0308bb344_issue_1087").at(0)
    assert target is not None
    assert target.offset_to_virtual_address(0x42DAE) == 0x100042DAE


def test_endianness():
    target = parse_macho("MachO/macho-issue-1110.bin").at(0)
    assert target is not None

    assert len(target.segments) == 3


def test_1130(tmp_path: Path):
    target = parse_macho("MachO/issue_1130.macho").at(0)
    assert target is not None
    target.shift(0x4000)

    output = tmp_path / "new.macho"
    target.write(output)

    fat = lief.MachO.parse(output)
    assert fat is not None
    new = fat.at(0)
    assert new is not None
    assert lief.MachO.check_layout(new)[0]

    data_seg = new.get_segment("__DATA")
    assert data_seg is not None
    assert data_seg.virtual_address == 0x100008000


def test_1132():
    # Check if cache is updated that is used by segment_from_offset
    binary = parse_macho("MachO/FAT_MachO_arm-arm64-binary-helloworld.bin").take(
        lief.MachO.Header.CPU_TYPE.ARM64
    )
    assert binary is not None

    text_segment = binary.get_segment("__TEXT")
    assert text_segment is not None
    binary.extend_segment(text_segment, 0x10000)

    def can_cache_segment(seg):
        return seg.file_offset > 0 or seg.file_size > 0 or seg.name == "__TEXT"

    for seg in binary.segments:
        if can_cache_segment(seg):
            assert binary.segment_from_offset(seg.file_offset) == seg


@pytest.mark.parametrize(
    "cpu", [lief.MachO.Header.CPU_TYPE.ARM, lief.MachO.Header.CPU_TYPE.ARM64]
)
@pytest.mark.parametrize("alignment", [12, 15])
def test_1144(tmp_path: Path, cpu: lief.MachO.Header.CPU_TYPE, alignment: int):
    binary = parse_macho("MachO/FAT_MachO_arm-arm64-binary-helloworld.bin").take(cpu)
    assert binary is not None

    section = lief.MachO.Section.create("__much_aligned")
    assert section is not None
    section.alignment = alignment
    added = binary.add_section(section)
    assert added is not None
    assert added.offset % (1 << alignment) == 0

    text = binary.get_section("__text")
    assert text is not None
    text_offset = text.offset

    assert isinstance(binary.shift(1), lief.ok_t)
    assert text.offset - text_offset == max(binary.page_size, 1 << alignment)
    assert added.offset % (1 << alignment) == 0

    output = tmp_path / f"issue_1144_{cpu.name}_{alignment}.bin"
    binary.write(output)

    new = parse_macho(output).at(0)
    assert new is not None
    checked, err = lief.MachO.check_layout(new)
    assert checked, err

    new_section = new.get_section("__much_aligned")
    assert new_section is not None
    assert new_section.offset % (1 << alignment) == 0


def test_1151_extend_linkedit():
    """
    The extension of __LINKEDIT must be tracked by the original size.
    """
    binary = parse_macho("MachO/MachO64_x86-64_binary_id.bin").at(0)
    assert binary is not None
    assert _extend_segment(binary, "__LINKEDIT")

    linkedit = binary.get_segment("__LINKEDIT")
    assert linkedit is not None
    assert binary.original_size == linkedit.file_offset + linkedit.file_size

    checked, err = lief.MachO.check_layout(binary)
    assert checked or "does not wrap the end of the binary" not in err


@pytest.mark.parametrize(
    "modify",
    [
        pytest.param(
            lambda b: isinstance(b.shift(0x4000), lief.ok_t),
            id="shift",
        ),
        pytest.param(
            lambda b: isinstance(b.shift_linkedit(0x4000), lief.ok_t),
            id="shift_linkedit",
        ),
        pytest.param(
            lambda b: (
                b.add(lief.MachO.SegmentCommand("__LIEF", [0xCC] * 0x100)) is not None
            ),
            id="add_segment",
        ),
        pytest.param(lambda b: _extend_segment(b, "__DATA"), id="extend_data"),
    ],
)
def test_1151(tmp_path: Path, modify: Callable[[lief.MachO.Binary], bool]):
    """
    The operations that move or grow __LINKEDIT must keep the original size in
    sync so that check_layout() accepts the modified binary before it is
    written.
    """
    binary = parse_macho("MachO/MachO64_x86-64_binary_id.bin").at(0)
    assert binary is not None
    assert modify(binary)

    linkedit = binary.get_segment("__LINKEDIT")
    assert linkedit is not None

    assert binary.original_size == linkedit.file_offset + linkedit.file_size

    checked, err = lief.MachO.check_layout(binary)
    assert checked, err

    output = tmp_path / "issue_1151.bin"
    binary.write(output)

    new = parse_macho(output).at(0)
    assert new is not None

    checked, err = lief.MachO.check_layout(new)
    assert checked, err


def test_1151_object_add_segment(tmp_path: Path):
    """
    Without __LINKEDIT, a new segment is placed at the end of the file which
    must be reflected by the original size.
    """
    binary = parse_macho("MachO/MachO64_x86-64_object_HelloWorld64.o").at(0)
    assert binary is not None

    assert binary.get_segment("__LINKEDIT") is None

    added = binary.add(lief.MachO.SegmentCommand("__LIEF", [0xCC] * 0x100))
    assert isinstance(added, lief.MachO.SegmentCommand)

    segment_end = added.file_offset + added.file_size
    assert binary.original_size == segment_end

    output = tmp_path / "issue_1151.o"
    binary.write(output)
    assert output.stat().st_size == segment_end


@pytest.mark.private
def test_issue_ntype(tmp_path: Path):
    macho = parse_macho("private/MachO/amfid.arm64e").at(0)
    assert macho is not None
    output = tmp_path / "amfid_out.arm64e"

    assert macho.symbols[0].raw_type == 60

    macho.write(output)
    fat = lief.MachO.parse(output)
    assert fat is not None
    new = fat.at(0)
    assert new is not None
    assert new.symbols[0].raw_type == 60


def test_huge_recursion():
    """Bug found with Codex 5.3"""
    macho = lief.MachO.parse(get_sample("MachO/deep_exports.bin"))
    assert macho is not None


def test_zero_div():
    """Bug found with Codex 5.3"""
    macho = lief.MachO.parse(get_sample("MachO/stub_div0.bin"))
    assert macho is not None


@pytest.mark.thread_unsafe
@pytest.mark.parametrize(
    "fixture", ["MachO/test_1325_64bit.macho", "MachO/test_1325_32bit.macho"]
)
def test_1325(fixture: str, capsys):
    with lief.logging.level_scope(lief.logging.Level.Warn):
        fat = parse_macho(fixture)

    target = fat.at(0)
    assert target is not None

    symtab = target.symbol_command
    assert symtab is not None

    assert symtab.numberof_symbols == 0
    assert symtab.strings_size == 0
    assert len(target.symbols) == 0

    assert capsys.readouterr().err == ""


def test_1344(tmp_path: Path):
    sample = (
        "MachO/"
        "42d4f6b799d5d3ff88c50d4c6966773d269d19793226724b5e893212091bf737"
        "_dyld.macho"
    )
    target = parse_macho(sample).at(0)
    assert target is not None

    thread = target.thread_command
    assert thread is not None

    commands = target.commands

    out = tmp_path / "issue_1344.macho"
    target.write(out)

    fat = lief.MachO.parse(out)
    assert fat is not None
    new = fat.at(0)
    assert new is not None
    assert [c.command for c in new.commands] == [c.command for c in commands]

    header_size = 28  # sizeof(Header)
    off = header_size
    for cmd in new.commands:
        off += cmd.size
    assert off == new.header.sizeof_cmds + header_size


@pytest.mark.private
def test_large_dyld_rebase_count():
    target = parse_macho("private/MachO/issue_rebase_count.macho").at(0)
    assert target is not None

    dyld_info = target.dyld_info
    assert dyld_info is not None

    relocations = list(target.relocations)
    assert len(relocations) < 0x1000

    # The display walker must stay bounded as well (no multi-GB string).
    opcodes_repr = dyld_info.show_rebases_opcodes
    assert opcodes_repr.count("rebase(") < 0x1000


@pytest.mark.private
def test_negative_relative_offset():
    sample = Path(get_sample("private/MachO/negative_relative_offset.macho")).absolute()

    _run(
        """\
        import lief
        import sys
        fat = lief.MachO.parse(sys.argv[1])
        b = fat.at(0)
        assert b is not None
        [bytes(s.content) for s in b.sections]""",
        str(sample),
    )

    fat = lief.MachO.parse(sample)
    assert fat is not None
    target = fat.at(0)
    assert target is not None
    assert len(target.sections) == 1
    assert bytes(target.sections[0].content) == b""


@pytest.mark.private
def test_dyld_corrupted_indices():
    sample = get_sample("private/MachO/dyld_bad_indices.macho")
    _run(
        """\
        import lief
        import sys
        fat = lief.MachO.parse(sys.argv[1])
        di = fat.at(0).dyld_info
        assert di is not None
        di.show_rebases_opcodes
        di.show_bind_opcodes
        di.show_lazy_bind_opcodes
        di.show_weak_bind_opcodes""",
        sample,
    )

    target = parse_macho(sample).at(0)
    assert target is not None
    di = target.dyld_info
    assert di is not None

    assert "<invalid>" in di.show_rebases_opcodes
    assert "<invalid>" in di.show_bind_opcodes


@pytest.mark.private
def test_symtab_uncapped_alloc():
    sample = get_sample("private/MachO/symtab_uncapped_alloc.macho")
    _run(
        """\
        import lief
        import sys
        fat = lief.MachO.parse(sys.argv[1])
        assert fat is not None
        b = fat.at(0)
        assert b is not None
        assert [s.name for s in b.segments] == ["__TEXT"]
        assert len(b.symbols) == 0""",
        sample,
    )

    target = parse_macho(sample).at(0)
    assert target is not None
    assert [s.name for s in target.segments] == ["__TEXT"]
    assert len(target.symbols) == 0


@pytest.mark.private
def test_build_version_ntools():
    _run(
        """\
        import lief
        import sys
        fat = lief.MachO.parse(sys.argv[1])
        assert fat is not None
        b = fat.at(0)
        assert b is not None
        tools = sum(len(c.tools) for c in b.commands
                    if isinstance(c, lief.MachO.BuildVersion))
        assert tools == 0, tools""",
        get_sample("private/MachO/ntools.macho"),
    )


@pytest.mark.private
def test_twolevel_hints():
    _run(
        """\
        import lief
        import os
        import sys
        fat = lief.MachO.parse(sys.argv[1])
        assert fat is not None
        b = fat.at(0)
        assert b is not None
        hints = sum(len(list(c.hints)) for c in b.commands
                    if isinstance(c, lief.MachO.TwoLevelHints))
        # bounded by file_size / sizeof(twolevel_hint)
        assert hints <= os.path.getsize(sys.argv[1]) // 4, hints""",
        get_sample("private/MachO/nhints.macho"),
    )


@pytest.mark.private
def test_function_variants_overflow():
    _run(
        """\
        import lief
        import sys
        fat = lief.MachO.parse(sys.argv[1])
        assert fat is not None
        b = fat.at(0)
        assert b is not None
        fv = b.function_variants
        assert fv is not None
        entries = sum(len(list(t.entries)) for t in fv.runtime_table)
        assert entries <= 0x10000, entries""",
        get_sample("private/MachO/func_variants.macho"),
    )


@pytest.mark.private
def test_nsects_bound_checks():
    sample = get_sample("private/MachO/nsects_quadratic.macho")
    _run(
        """\
        import lief
        import sys
        fat = lief.MachO.parse(sys.argv[1])
        assert fat is not None
        b = fat.at(0)
        assert b is not None
        # cmdsize leaves no room for sections -> none are parsed.
        assert len(b.sections) < 0x1000, len(b.sections)""",
        sample,
    )

    target = parse_macho(sample).at(0)
    assert target is not None
    assert len(target.sections) < 0x1000


@pytest.mark.private
def test_rebase_uleb_times_uncapped():
    sample = get_sample("private/MachO/rebase_uleb_times.macho")
    _run(
        """\
        import lief
        import sys
        fat = lief.MachO.parse(sys.argv[1])
        assert fat is not None
        b = fat.at(0)
        assert b is not None
        assert len(list(b.relocations)) < 0x1000, len(list(b.relocations))""",
        sample,
    )

    target = parse_macho(sample).at(0)
    assert target is not None
    assert len(list(target.relocations)) < 0x1000


@pytest.mark.private
def test_zero_cmdsize():
    sample = get_sample("private/MachO/zero_cmdsize.macho")
    _run(
        """\
        import lief
        import sys
        fat = lief.MachO.parse(sys.argv[1])
        assert fat is not None
        b = fat.at(0)
        assert b is not None
        assert [s.name for s in b.segments] == ["__TEXT"]
        assert len(b.commands) == 1""",
        sample,
    )

    target = parse_macho(sample).at(0)
    assert target is not None

    assert [s.name for s in target.segments] == ["__TEXT"]
    assert len(target.commands) == 1


@pytest.mark.private
def test_dyld_chained_fixups_underflow():
    sample = get_sample("private/MachO/chained_underflow.macho")
    _run(
        """\
        import lief
        import sys
        cfg = lief.MachO.ParserConfig()
        cfg.from_dyld_shared_cache = True
        fat = lief.MachO.parse(sys.argv[1], cfg)
        assert fat is not None
        b = fat.at(0)
        assert b is not None
        [s.name for s in b.segments]""",
        sample,
    )

    cfg = lief.MachO.ParserConfig()
    cfg.from_dyld_shared_cache = True
    fat = lief.MachO.parse(sample, cfg)
    assert fat is not None
    target = fat.at(0)
    assert target is not None
    assert {s.name for s in target.segments} == {"__TEXT", "__LINKEDIT"}


def test_va_out_of_segment():
    fat = parse_macho(
        "MachO/42d4f6b799d5d3ff88c50d4c6966773d269d19793226724b5e893212091bf737_dyld.macho"
    )
    macho = fat.at(0)
    assert macho is not None

    segment = next(s for s in macho.segments if s.virtual_size > len(s.content) > 0)

    address = segment.virtual_address + len(segment.content) + 0x100
    assert len(macho.get_content_from_virtual_address(address, 16)) == 0

    # a valid address still returns data, truncated to what is available
    valid = segment.virtual_address + len(segment.content) - 4
    assert len(macho.get_content_from_virtual_address(valid, 16)) == 4


@pytest.mark.parametrize("file_size", [0xFFFFFFFFFFFFFFF0, 0x40000000000])
@needs_linux
def test_add_section_corrupted_file_size(tmp_path: Path, file_size: int):
    """See: GHSA-4qm2-44wq-hwxw"""
    macho = parse_macho("MachO/MachO64_x86-64_binary_id.bin").at(0)
    assert macho is not None
    linkedit = macho.get_segment("__LINKEDIT")
    assert linkedit is not None

    raw = bytearray(Path(get_sample("MachO/MachO64_x86-64_binary_id.bin")).read_bytes())

    # Change LC_SEGMENT_64.filesize
    struct.pack_into("<Q", raw, linkedit.command_offset + 48, file_size)

    corrupted = tmp_path / "corrupted.macho"
    corrupted.write_bytes(raw)

    _run(
        f"""\
        import lief
        import sys
        fat = lief.MachO.parse(sys.argv[1])
        linkedit = fat.at(0).get_segment("__LINKEDIT")
        assert linkedit.file_size == {file_size}
        assert len(linkedit.content) == 0
        section = lief.MachO.Section.create("__lief", [0x41] * 16)
        added = linkedit.add_section(section)
        assert added.offset == linkedit.file_offset
        assert linkedit.file_size == 16
        assert bytes(linkedit.content) == b"A" * 16""",
        str(corrupted),
    )


@needs_linux
def test_add_section_out_of_segment():
    """
    By default, the content of a new section is located after the load commands:
    it can't be added in a segment which does not wrap this area
    """
    _run(
        """\
        import lief
        import sys
        lief.logging.disable()
        macho = lief.MachO.parse(sys.argv[1]).at(0)
        data = macho.get_segment("__DATA")
        text = macho.get_segment("__TEXT")
        content = bytes(data.content)
        command_size = data.size

        section = lief.MachO.Section.create("__lief", [0x41] * 0x100)
        assert macho.add_section(data, section) is None
        assert bytes(data.content) == content
        assert data.size == command_size
        assert data.numberof_sections == len(data.sections)

        # The binary is not modified to make room for a section that is refused
        large = lief.MachO.Section.create("__lief", [0x41] * 0x10000)
        offsets = [s.file_offset for s in macho.segments]
        assert macho.add_section(data, large) is None
        assert [s.file_offset for s in macho.segments] == offsets

        section.offset = data.file_offset
        assert macho.add_section(text, section) is None

        section.offset = data.file_offset + 0x10
        assert macho.add_section(data, section) is not None
        assert bytes(data.content[0x10:0x110]) == b"A" * 0x100

        # The space located after the load commands is not in __TEXT
        text.content = list(text.content)[: 32 + macho.header.sizeof_cmds + 1]
        assert macho.add_section(text, large) is None
        assert [s.file_offset for s in macho.segments] == offsets""",
        get_sample("MachO/MachO64_x86-64_binary_id.bin"),
    )


def test_add_section_without_content():
    """
    Any segment can have a section like __bss, which has no content in the file
    """
    macho = parse_macho("MachO/MachO64_x86-64_binary_id.bin").at(0)
    assert macho is not None

    data = macho.get_segment("__DATA")
    assert data is not None

    content = bytes(data.content)
    nb_sections = len(macho.sections)
    end = max(s.virtual_address + s.size for s in data.sections)

    section = lief.MachO.Section.create("__lief")
    assert section is not None

    section.type = lief.MachO.Section.TYPE.ZEROFILL
    section.virtual_address = end
    section.size = 0x20
    assert macho.add_section(data, section) is not None

    assert bytes(data.content) == content

    new = parse_macho(macho.write_to_bytes()).at(0)
    assert new is not None

    checked, msg = lief.MachO.check_layout(new)
    assert checked, msg
    assert len(new.sections) == nb_sections + 1

    added = new.get_section("__lief")
    assert added is not None

    assert added.type == lief.MachO.Section.TYPE.ZEROFILL
    assert added.segment_name == "__DATA"
    assert added.virtual_address == end
    assert added.size == 0x20


@pytest.mark.private
@pytest.mark.parametrize("file_size", [0x100, 0x40000000000])
@needs_linux
def test_add_section_truncated_text(file_size: int):
    """
    The ``__TEXT`` segment of the binary does not wrap its load commands
    """
    sample = get_sample(f"private/MachO/text_file_size_{file_size:#x}.macho")

    macho = parse_macho(sample).at(0)
    assert macho is not None

    text = macho.get_segment("__TEXT")
    assert text is not None
    assert text.file_size == file_size

    _run(
        """\
        import lief
        import sys
        lief.logging.disable()
        macho = lief.MachO.parse(sys.argv[1]).at(0)
        section = lief.MachO.Section.create("__lief", [0x41] * 0x100)
        assert macho.add_section(section) is None""",
        sample,
    )


@pytest.mark.private
@pytest.mark.parametrize(
    "filename, cmdsize",
    [
        ("short_note.macho", 8),
        ("short_encryption_info.macho", 8),
        ("short_encryption_info_16.macho", 16),
        ("short_encryption_info_64.macho", 8),
    ],
)
def test_write_short_command(filename: str, cmdsize: int):
    """GHSA-fffv-j425-2cv8 & GHSA-wg4r-8h56-6w6r"""

    sample = get_sample(f"private/MachO/{filename}")
    raw = Path(sample).read_bytes()

    _run(
        f"""\
        import lief
        import sys
        fat = lief.MachO.parse(sys.argv[1])
        macho = fat.at(0)
        assert macho.commands[0].size == {cmdsize}
        output = macho.write_to_bytes()
        assert output[32:32 + {cmdsize}] == {raw[32 : 32 + cmdsize]!r}""",
        str(sample),
    )


@pytest.mark.private
def test_write_chained_fixups_after_segment(tmp_path: Path):
    """GHSA-j95m-2f67-5r3h"""

    _run(
        """\
        import lief
        import sys
        fat = lief.MachO.parse(sys.argv[1])
        macho = fat.at(0)
        data = macho.get_segment("__DATA")
        assert len(data.content) == 0x10
        assert len(data.relocations) == 5
        macho.write(sys.argv[2])
        assert lief.MachO.parse(sys.argv[2]) is not None""",
        get_sample("private/MachO/chained_fixups_after_segment.macho"),
        str(tmp_path / "output.macho"),
    )


def test_relocations_iterator_lifetime():
    """GHSA-mcxr-6hpf-2w2q"""
    _run(
        """\
        import lief
        import sys
        macho = lief.MachO.parse(sys.argv[1]).at(0)
        expected = [r.address for r in macho.relocations]
        assert len(expected) == 26
        relocations = iter(macho.relocations)
        first = next(relocations)
        # Must not free the relocations referenced by the first iterator
        assert len(macho.relocations) == 26
        addresses = [first.address] + [r.address for r in relocations]
        assert addresses == expected""",
        get_sample("MachO/MachO64_x86-64_binary_id.bin"),
    )


def test_add_linkedit():
    """A segment named __LINKEDIT is not always a LinkEdit object"""
    _run(
        """\
        import lief
        import sys
        lief.logging.disable()
        macho = lief.MachO.parse(sys.argv[1]).at(0)
        assert macho.add(lief.MachO.SegmentCommand("__LINKEDIT")) is not None
        for _ in range(8):
            other = lief.MachO.parse(sys.argv[1]).at(0)
            segment = macho.add(other.get_segment("__LINKEDIT"))
            assert segment is not None
            del other
            # Must not use the commands of the binary that has been destroyed
            segment.content = list(segment.content) + [0] * 0x1000
        del macho""",
        get_sample("MachO/MachO64_x86-64_binary_id.bin"),
    )


def test_linkedit_exports_trie():
    """The exports trie must follow the content of __LINKEDIT"""
    _run(
        """\
        import lief
        import sys
        macho = lief.MachO.parse(sys.argv[1]).at(0)
        exports_trie = macho.dyld_exports_trie
        expected = bytes(exports_trie.content)
        assert len(expected) > 0
        linkedit = macho.get_segment("__LINKEDIT")
        linkedit.content = list(linkedit.content) + [0] * 0x100000
        assert bytes(exports_trie.content) == expected""",
        get_sample("MachO/deep_exports.bin"),
    )


@pytest.mark.parametrize("extra", [0, 0x10, 0x100000])
@pytest.mark.parametrize(
    "sample",
    [
        "MachO/FAT_MachO_x86_x86-64_library_libdyld.dylib",
        "MachO/42d4f6b799d5d3ff88c50d4c6966773d269d19793226724b5e893212091bf737_dyld.macho",
    ],
)
def test_linkedit_modified(tmp_path: Path, sample: str, extra: int):
    """
    The commands must follow the content of __LINKEDIT, whatever its new size is
    """
    macho = parse_macho(sample).at(0)
    assert macho is not None

    linkedit = macho.get_segment("__LINKEDIT")
    assert linkedit is not None

    signature = macho.code_signature
    assert signature is not None

    split_info = macho.segment_split_info
    assert split_info is not None

    data_in_code = macho.data_in_code
    assert data_in_code is not None

    expected_signature = bytearray(signature.content)
    assert len(expected_signature) > 0

    expected_split_info = bytes(split_info.content)
    assert len(expected_split_info) > 0

    expected_code = bytes(data_in_code.content)

    # Patch the last byte of the signature
    expected_signature[-1] ^= 0xFF
    content = bytearray(linkedit.content)
    end = signature.data_offset - linkedit.file_offset + signature.data_size
    content[end - 1] ^= 0xFF
    linkedit.content = list(content) + [0] * extra

    assert bytes(signature.content) == expected_signature
    assert bytes(split_info.content) == expected_split_info
    assert bytes(data_in_code.content) == expected_code

    output = tmp_path / "output.macho"
    macho.write(output)

    new = parse_macho(output).at(0)
    assert new is not None
    assert new.segment_split_info is not None
    assert bytes(new.segment_split_info.content) == expected_split_info

    assert new.code_signature is not None
    assert bytes(new.code_signature.content) == expected_signature


def test_multiple_linkedit():
    """
    Apple toolchain and dyld reject binaries with multiple __LINKEDIT segments
    """
    macho = parse_macho("MachO/MachO64_x86-64_binary_id.bin").at(0)
    assert macho is not None

    data = macho.get_segment("__DATA")
    assert data is not None
    data.name = "__LINKEDIT"

    checked, err = lief.MachO.check_layout(macho)
    assert not checked
    assert "Multiple __LINKEDIT segments" in err

    config = lief.MachO.Builder.config_t()
    config.linkedit = False

    reparsed = lief.MachO.parse(macho.write_to_bytes(config))
    assert reparsed is not None

    new = reparsed.at(0)
    assert new is not None

    checked, err = lief.MachO.check_layout(new)
    assert not checked
    assert "Multiple __LINKEDIT segments" in err


def test_linkedit_insertion():
    """
    The commands must follow their data when the content of __LINKEDIT is shifted. It
    only happens if this segment wraps the load commands
    """
    TYPE = lief.MachO.LoadCommand.TYPE
    TYPES = (
        TYPE.DYLIB_CODE_SIGN_DRS,
        TYPE.ATOM_INFO,
        TYPE.FUNCTION_VARIANTS,
        TYPE.FUNCTION_VARIANT_FIXUPS,
        TYPE.LAZY_LOAD_DYLIB_INFO,
    )
    macho = parse_macho("MachO/MachO64_x86-64_binary_id.bin").at(0)
    assert macho is not None

    orig_linkedit = macho.get_segment("__LINKEDIT")
    assert orig_linkedit is not None

    assert macho.remove(orig_linkedit)

    linkedit = macho.get_segment("__TEXT")
    assert linkedit is not None

    code = linkedit.get_section("__text")
    assert code is not None

    for i, kind in enumerate(TYPES):
        offset = code.offset + i * 16
        command = lief.MachO.LoadCommand()
        command.command = kind
        command.size = 16
        command.data = list(struct.pack("<4I", kind.value, 16, offset, 16))
        assert macho.add(command) is not None

    # The segment starts after the header of the file
    linkedit.name = "__LINKEDIT"
    linkedit.content = list(linkedit.content)[32:]
    linkedit.file_offset = 32
    linkedit.file_size = len(linkedit.content)

    config = lief.MachO.Builder.config_t()
    config.linkedit = False

    fat = lief.MachO.parse(macho.write_to_bytes(config))
    assert fat is not None

    macho = fat.at(0)
    assert macho is not None

    commands = [c for c in macho.commands if c.command in TYPES]
    assert len(commands) == len(TYPES)

    expected = [bytes(c.content) for c in commands]  # type: ignore
    assert all(len(c) == 16 for c in expected)

    macho.shift(0x1000)
    assert [bytes(c.content) for c in commands] == expected  # type: ignore


def test_linkedit_removed_commands():
    """
    __LINKEDIT must not use the commands that are removed, and these commands must not
    use the content of __LINKEDIT if it is removed
    """
    macho = parse_macho("MachO/MachO64_x86-64_binary_id.bin").at(0)
    assert macho is not None

    linkedit = macho.get_segment("__LINKEDIT")
    assert linkedit is not None

    assert macho.remove_signature()
    assert macho.remove(lief.MachO.LoadCommand.TYPE.DATA_IN_CODE)

    linkedit.content = list(linkedit.content) + [0] * 0x1000

    function_starts = macho.function_starts
    assert function_starts is not None

    dyld_info = macho.dyld_info
    assert dyld_info is not None

    assert len(function_starts.content) > 0
    assert len(dyld_info.rebase_opcodes) > 0

    assert macho.remove(linkedit)

    assert len(function_starts.content) == 0
    assert len(dyld_info.rebase_opcodes) == 0


def test_shift_object_file():
    """
    The segment of an object file starts after the load commands, not at the beginning
    of the file
    """
    macho = parse_macho("MachO/MachO64_x86-64_object_HelloWorld64.o").at(0)
    assert macho is not None
    sections = {s.name: bytes(s.content) for s in macho.sections}

    macho.shift(0x1000)
    assert {s.name: bytes(s.content) for s in macho.sections} == sections

    fat = lief.MachO.parse(macho.write_to_bytes())
    assert fat is not None

    new = fat.at(0)
    assert new is not None

    assert {s.name: bytes(s.content) for s in new.sections} == sections


def test_shift_without_space():
    """
    The first section can start right at the end of the commands: what refers to its
    beginning must follow it when it is shifted
    """
    macho = parse_macho("MachO/issue_1130.macho").at(0)
    assert macho is not None

    text = macho.get_section("__text")
    assert text is not None

    main = macho.get_symbol("_main")
    assert main is not None

    assert main.export_info is not None
    assert macho.entrypoint == text.virtual_address == main.value

    # Use all the space
    command = lief.MachO.RPathCommand.create("A" * (macho.available_command_space - 13))
    assert command is not None

    assert macho.add(command) is not None
    assert macho.available_command_space == 0
    assert 32 + macho.header.sizeof_cmds == text.offset

    address = text.virtual_address
    assert macho.add_library("/usr/lib/libnew.dylib") is not None

    fat = lief.MachO.parse(macho.write_to_bytes())
    assert fat is not None

    new = fat.at(0)
    assert new is not None

    for binary in (macho, new):
        text = binary.get_section("__text")
        assert text is not None

        assert text.virtual_address > address
        assert binary.entrypoint == text.virtual_address

        main = binary.get_symbol("_main")
        assert main is not None

        assert main.value == text.virtual_address
        assert main.export_info is not None
        assert binary.imagebase + main.export_info.address == text.virtual_address


def test_add_dyld_info():
    macho = parse_macho("MachO/MachO64_x86-64_binary_id.bin").at(0)
    assert macho is not None

    other = parse_macho("MachO/MachO64_x86-64_binary_id.bin").at(0)
    assert other is not None

    dyld_info = macho.dyld_info
    assert dyld_info is not None

    rebases = bytes(dyld_info.rebase_opcodes)
    assert len(rebases) > 0

    other_dyld_info = other.dyld_info
    assert other_dyld_info is not None

    assert macho.remove(dyld_info)
    assert macho.add(other_dyld_info) is not None

    fat = lief.MachO.parse(macho.write_to_bytes())
    assert fat is not None

    new = fat.at(0)
    assert new is not None

    new_dyld_info = new.dyld_info
    assert new_dyld_info is not None

    assert bytes(new_dyld_info.rebase_opcodes) == rebases


def test_write_uuid_without_data():
    """The UUID must not be written out of the bounds of the data of its command"""
    _run(
        """\
        import lief
        import sys
        lief.logging.disable()
        macho = lief.MachO.parse(sys.argv[1]).at(0)
        macho.uuid.data = []
        macho.uuid.size = 0x80000000
        macho.write_to_bytes()""",
        get_sample("MachO/MachO64_x86-64_binary_id.bin"),
    )


@pytest.mark.private
def test_issue_1412():
    sample = get_sample("private/MachO/issue_1412.macho")
    raw = Path(sample).read_bytes()

    macho = parse_macho(sample).at(0)
    assert macho is not None

    assert len(macho.segments) == 800
    assert all(s.file_offset == 0 and s.file_size == len(raw) for s in macho.segments)

    assert bytes(macho.segments[0].content) == raw
    assert all(len(s.content) == 0 for s in list(macho.segments)[1:])


@pytest.mark.private
def test_issue_1412_overlap():
    """
    The content of a segment is read only if it doesn't overlap the content of
    a segment already read
    """

    ranges = [
        (0x1000, 0x1000, True),
        (0x2000, 0x1000, True),   # right after the first segment
        (0x0000, 0x1000, True),   # right before the first segment
        (0x2FFF, 0x1000, False),  # overlaps the end of the second segment
        (0x0800, 0x2000, False),  # covers the first segment
        (0x1800, 0x0100, False),  # inside the first segment
        (0x3000, 0x1000, True),   # only overlaps segments that are not read
    ]  # fmt: off

    sample = get_sample("private/MachO/issue_1412_overlap.macho")
    raw = Path(sample).read_bytes()

    macho = parse_macho(sample).at(0)
    assert macho is not None

    for segment, (fileoff, filesize, read) in zip(macho.segments, ranges, strict=True):
        assert (segment.file_offset, segment.file_size) == (fileoff, filesize)
        expected = raw[fileoff : fileoff + filesize] if read else b""
        assert bytes(segment.content) == expected, segment.name


@pytest.mark.private
def test_issue_1412_memory():
    """
    In memory, the content of the segments is read at their virtual address:
    the overlaps are checked there
    """

    IMAGEBASE = 0x100000000
    ranges = [
        ("__TEXT", 0x0000, 0x1000, True),
        ("__S1",   0x2000, 0x1000, True),
        ("__S2",   0x1800, 0x1000, False),  # overlaps the start of __S1
        ("__S3",   0x1000, 0x1000, True),   # between __TEXT and __S1
    ]  # fmt: off

    image = bytearray(
        Path(get_sample("private/MachO/issue_1412_memory.macho")).read_bytes()
    )
    buffer = (ctypes.c_uint8 * len(image)).from_buffer(image)
    fat = lief.MachO.parse_from_memory(
        ctypes.addressof(buffer), lief.MachO.ParserConfig.quick
    )
    assert fat is not None
    macho = fat.at(0)
    assert macho is not None

    for segment, (name, offset, size, read) in zip(macho.segments, ranges, strict=True):
        assert segment.name == name
        assert segment.virtual_address == IMAGEBASE + offset
        assert segment.file_size == size
        expected = image[offset : offset + size] if read else b""
        assert bytes(segment.content) == expected, segment.name


@pytest.mark.private
def test_issue_1412_fileset():
    sample = get_sample("private/MachO/issue_1412_fileset.macho")
    raw = Path(sample).read_bytes()

    fileset = parse_macho(sample).at(0)
    assert fileset is not None

    assert len(fileset.filesets) == 4
    for entry in fileset.filesets:
        assert bytes(entry.segments[0].content) == raw


@pytest.mark.private
def test_nested_filesets():
    macho = parse_macho("private/MachO/nested_filesets.macho").at(0)
    assert macho is not None

    depth = 0
    while entry := next(iter(macho.filesets), None):
        depth += 1
        macho = entry
    assert depth == 1

    assert len(macho.commands) == 1
    assert isinstance(macho.commands[0], lief.MachO.FilesetCommand)
    assert macho.commands[0].binary is None

    config = lief.MachO.ParserConfig()
    config.parse_fileset_macho = False
    fileset = parse_macho("private/MachO/issue_1412_fileset.macho", config).at(0)
    assert fileset is not None
    assert len(fileset.filesets) == 0
    fileset_cmds = [
        cmd for cmd in fileset.commands if isinstance(cmd, lief.MachO.FilesetCommand)
    ]
    assert len(fileset_cmds) == 4
    assert all(cmd.binary is None for cmd in fileset_cmds)


def test_add_section_same_segment():
    """
    The section to add can belong to the segment, whose content is resized
    """
    _run(
        """\
        import lief
        import sys
        macho = lief.MachO.parse(sys.argv[1]).at(0)
        text = macho.get_segment("__TEXT")
        section = text.get_section("__text")
        expected = bytes(section.content)
        assert len(expected) > 0
        assert bytes(text.add_section(section).content) == expected""",
        get_sample("MachO/MachO64_x86-64_binary_id.bin"),
    )
