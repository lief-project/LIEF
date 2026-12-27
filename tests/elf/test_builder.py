import os
import shutil
import stat
import struct
import subprocess
import sys
from pathlib import Path
from subprocess import Popen
from textwrap import dedent
from typing import Any

import lief
import pytest

from utils import (
    check_layout,
    ci_runner_arch,
    convert_size,
    get_path_sample,
    get_sample,
    glibc_version,
    is_github_ci,
    is_linux,
    is_server_ci,
    is_windows,
    is_x86_64,
    lief_samples_dir,
    parse_elf,
)

_OUTPUT = """
In ctor
In ctor2
sum: 3
In dtor2
In dtor
LOOKUP_RO[0]: 0
LOOKUP_RO[1]: 11111111
LOOKUP_RW[0]: 0
LOOKUP_RW[1]: 11111111
"""

DYNAMIC_SEGMENT = lief.ELF.Segment.TYPE.DYNAMIC
DYNAMIC_SECTION = lief.ELF.Section.TYPE.DYNAMIC


def _mapped_offset(elf: lief.ELF.Binary, segment: lief.ELF.Segment) -> int:
    """
    File offset from which the loader maps the given segment. When PT_LOAD
    segments overlap, the last one wins.
    """
    address = segment.virtual_address
    wrappers = [
        load
        for load in elf.segments
        if load.type == lief.ELF.Segment.TYPE.LOAD
        and load.virtual_address <= address < load.virtual_address + load.virtual_size
    ]
    assert len(wrappers) > 0
    return wrappers[-1].file_offset + address - wrappers[-1].virtual_address


def _assert_table_is_mapped(elf: lief.ELF.Binary):
    """
    Check that PT_DYNAMIC and the SHT_DYNAMIC section both reference the file
    location from which the loader maps the dynamic table
    """
    segment = elf.get(DYNAMIC_SEGMENT)
    assert segment is not None

    section = elf.get(DYNAMIC_SECTION)
    assert section is not None

    assert segment.file_offset == _mapped_offset(elf, segment)
    assert section.file_offset == segment.file_offset
    assert section.virtual_address == segment.virtual_address
    assert section.size == segment.physical_size
    assert bytes(section.content) == bytes(segment.content)


def _sections_content(elf: lief.ELF.Binary) -> list[bytes]:
    return [
        bytes(section.content)
        for section in elf.sections
        if section.type != lief.ELF.Section.TYPE.DYNAMIC
    ]


def _added_segment() -> lief.ELF.Segment:
    segment = lief.ELF.Segment()
    segment.type = lief.ELF.Segment.TYPE.LOAD
    segment.content = [0xCC] * 0x100
    return segment


def _count_added_segments(elf: lief.ELF.Binary) -> int:
    content = bytes([0xCC] * 0x100)
    return sum(bytes(segment.content[:0x100]) == content for segment in elf.segments)


def _unloaded_sections(elf: lief.ELF.Binary) -> dict[str, bytes]:
    return {
        str(section.name): bytes(section.content)
        for section in elf.sections
        if str(section.name).startswith((".comment", ".debug_"))
    }


def _normalize(instr: str) -> str:
    instr = instr.replace("\n", "").replace(" ", "").strip()
    return instr


def _run(target: Path, output: str | None = None):
    if not is_linux() or glibc_version() < (2, 32):
        return

    env = os.environ
    with Popen(
        target.as_posix(),
        universal_newlines=True,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    ) as proc:
        assert proc.stdout is not None
        stdout = proc.stdout.read()
        proc.poll()
        expected = output or _normalize(_OUTPUT)
        assert expected in _normalize(stdout)


@pytest.mark.slow
def test_force_relocate(tmp_path: Path):
    SKIP_LIST = {
        "test.clang.gold.wronglinker.bin",
        "test.android.bin",
        "test.android.aarch64.bin",
        "test.rust.bin",
        "test.go.pie.bin",
        "test.clang.lld.nolinker.bin",
        "test.dart.bin",
        "test.clang.lld.tbss.tdata.nopie.bin",
        "test.go.static.bin",
    }
    for file in (lief_samples_dir() / "ELF/batch-x86-64").rglob("*.bin"):
        if file.name in SKIP_LIST:
            continue
        lief.logging.info(f"Dealing with {file}")
        if not file.exists():
            lief.logging.warn(f"{file} does not exist. Skipping ...")
            continue
        elf = parse_elf(file)
        fsize = file.stat().st_size

        config = lief.ELF.Builder.config_t()
        config.force_relocate = True

        out_path = tmp_path / file.name

        lief.logging.info(f"File written in {out_path}")
        elf.write(out_path, config)

        check_layout(out_path)
        out_path.chmod(out_path.stat().st_mode | stat.S_IEXEC)
        delta_size = out_path.stat().st_size - fsize
        lief.logging.info(f"delta size: {convert_size(delta_size)}")

        _run(out_path)


def test_symtab(tmp_path: Path):
    """Test `.symtab` manipulation"""
    targets = [
        get_path_sample("ELF/batch-x86-64/test.clang.debug.bin"),
        get_path_sample("ELF/batch-x86-64/test.clang.stripped.bin"),
        get_path_sample("ELF/batch-x86-64/test.gcc.stripped.bin"),
    ]
    nb_symbols = 30
    for target in targets:
        out_path = tmp_path / target.name

        elf = parse_elf(target)

        fsize = target.stat().st_size
        for i in range(nb_symbols):
            sym = lief.ELF.Symbol()
            sym.name = f"test_sym_{i:03}"
            sym.value = 0x1000 + i
            sym.type = lief.ELF.Symbol.TYPE.FUNC
            sym.binding = lief.ELF.Symbol.BINDING.LOCAL
            sym.visibility = lief.ELF.Symbol.VISIBILITY.DEFAULT
            elf.add_symtab_symbol(sym)
        elf.write(out_path)
        check_layout(out_path)

        lief.logging.info(f"File written in {out_path}")
        out_path.chmod(out_path.stat().st_mode | stat.S_IEXEC)
        delta_size = out_path.stat().st_size - fsize
        lief.logging.info(f"delta size: {convert_size(delta_size)}")

        out = lief.ELF.parse(out_path)
        assert out is not None
        sym_names = [s.name for s in out.symtab_symbols]
        assert "test_sym_029" in sym_names

        _run(out_path)


def test_add_interpreter(tmp_path: Path):
    target = lief_samples_dir() / "ELF/batch-x86-64/test.clang.lld.nolinker.bin"
    out_path = tmp_path / target.name

    elf = parse_elf(target)
    fsize = target.stat().st_size

    elf.interpreter = "/lib64/ld-linux-x86-64.so.2"

    elf.write(out_path)
    check_layout(out_path)

    lief.logging.info(f"File written in {out_path}")
    out_path.chmod(out_path.stat().st_mode | stat.S_IEXEC)
    delta_size = out_path.stat().st_size - fsize
    lief.logging.info(f"delta size: {convert_size(delta_size)}")

    _run(out_path)


def test_change_interpreter(tmp_path: Path):
    target = lief_samples_dir() / "ELF/batch-x86-64/test.clang.gold.wronglinker.bin"
    out_path = tmp_path / target.name

    elf = parse_elf(target)
    fsize = target.stat().st_size

    elf.interpreter = "/lib64/ld-linux-x86-64.so.2"

    elf.write(out_path)
    check_layout(out_path)

    lief.logging.info(f"File written in {out_path}")
    out_path.chmod(out_path.stat().st_mode | stat.S_IEXEC)
    delta_size = out_path.stat().st_size - fsize
    lief.logging.info(f"delta size: {convert_size(delta_size)}")

    _run(out_path)


def test_rust_files(tmp_path: Path):
    target = lief_samples_dir() / "ELF/batch-x86-64/test.rust.bin"
    out_path = tmp_path / target.name

    elf = parse_elf(target)
    fsize = target.stat().st_size

    config = lief.ELF.Builder.config_t()
    config.force_relocate = True

    elf.write(out_path, config)
    check_layout(out_path)

    lief.logging.info(f"File written in {out_path}")
    out_path.chmod(out_path.stat().st_mode | stat.S_IEXEC)
    delta_size = out_path.stat().st_size - fsize
    lief.logging.info(f"delta size: {convert_size(delta_size)}")

    _run(out_path, output="thisisthreadnumber9")


@pytest.mark.slow
def test_go_files(tmp_path: Path):
    targets = [
        lief_samples_dir() / "ELF/batch-x86-64/test.go.pie.bin",
        lief_samples_dir() / "ELF/batch-x86-64/test.go.static.bin",
    ]
    for target in targets:
        out_path = tmp_path / target.name

        elf = parse_elf(target)
        fsize = target.stat().st_size

        config = lief.ELF.Builder.config_t()
        config.force_relocate = True

        elf.write(out_path, config)
        lief.logging.info(f"File written in {out_path}")
        check_layout(out_path)
        out_path.chmod(out_path.stat().st_mode | stat.S_IEXEC)
        delta_size = out_path.stat().st_size - fsize
        lief.logging.info(f"delta size: {convert_size(delta_size)}")

        _run(out_path, output="done")


@pytest.mark.slow
def test_issue_970(tmp_path: Path):
    lib = parse_elf("ELF/libcudart.so.12")
    out = tmp_path / "libcudart.so"

    lib.write(out)
    new = lief.ELF.parse(out)
    assert new is not None
    check_layout(new)

    assert len(new.symbols_version_definition) == 2
    svd_0 = new.symbols_version_definition[0]
    svd_1 = new.symbols_version_definition[1]

    assert len(svd_0.auxiliary_symbols) == 1
    assert len(svd_1.auxiliary_symbols) == 1

    assert svd_0.auxiliary_symbols[0].name == "libcudart.so.12"
    assert svd_1.auxiliary_symbols[0].name == "libcudart.so.12"


def test_issue_1121(tmp_path: Path):
    elf = parse_elf("ELF/issue_1121.elf")
    main_sym = elf.get_symbol("main")
    assert main_sym is not None
    main_sym.name = "main_test"

    out = tmp_path / "main_test.new"
    elf.write(out)

    new = lief.ELF.parse(out)
    assert new is not None
    check_layout(new)
    assert new.has_symbol("main_test")


@pytest.mark.private
@pytest.mark.slow
def test_smart_insert_1(tmp_path: Path):
    """
    The purpose of this test is to make sure that when we have a binary with debug
    info (or not) and we insert a new section/segment, the section is inserted
    prior the debug info so that stripping the binary works
    """
    if is_server_ci() and not ci_runner_arch().startswith("linux/"):
        pytest.skip("skipping: needs linux runner")
    input_path = Path(get_sample("private/ELF/libclang-cpp.so.20.1"))
    elf = lief.ELF.parse(input_path)
    assert elf is not None

    section = lief.ELF.Section(".lief_test")
    section.content = list(b"This is a test")
    elf.add(section)

    output = tmp_path / input_path.name
    elf.write(output)

    new_elf = lief.ELF.parse(output)
    assert new_elf is not None
    check_layout(new_elf)

    sec = new_elf.get_section(".lief_test")
    assert sec is not None
    assert new_elf.get_section_idx(sec) == 28

    if is_linux():
        llvm_strip = shutil.which("llvm-strip")
        if llvm_strip is None:
            pytest.skip("skipping: missing 'llvm-strip'")
        lief.logging.info(f"Using llvm-strip: {llvm_strip}")
        popen_args: dict[str, Any] = {
            "universal_newlines": True,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
        }

        args = [llvm_strip, output.as_posix()]
        with Popen(args, **popen_args) as proc:
            stdout, _ = proc.communicate(timeout=60)
            lief.logging.info(stdout)
            assert proc.returncode == 0
            assert len(stdout) == 0

        elf_strip = lief.ELF.parse(output)
        assert elf_strip is not None
        lief_test_section = elf_strip.get_section(".lief_test")
        assert lief_test_section is not None
        assert bytes(lief_test_section.content) == b"This is a test\x00\x00"


@pytest.mark.private
def test_smart_insert_2(tmp_path: Path):
    input_path = Path(get_sample("private/ELF/libhwui.so"))
    elf = lief.ELF.parse(input_path)
    assert elf is not None

    section = lief.ELF.Section(".lief_section_to_strip")
    section.content = list(b"The content of this section needs to be removed")
    elf.add(section, loaded=False)

    output = tmp_path / input_path.name
    elf.write(output)

    new_elf = lief.ELF.parse(output)
    assert new_elf is not None

    check_layout(new_elf)

    sec = new_elf.get_section(".lief_section_to_strip")
    assert sec is not None
    assert new_elf.get_section_idx(sec) == 26

    if is_linux():
        llvm_strip = shutil.which("llvm-strip")
        if llvm_strip is None:
            pytest.skip("skipping: missing 'llvm-strip'")

        lief.logging.info(f"Using llvm-strip: {llvm_strip}")
        popen_args: dict[str, Any] = {
            "universal_newlines": True,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
        }

        args = [llvm_strip, output]

        with Popen(args, **popen_args) as proc:  # type: ignore[call-overload]
            stdout, _ = proc.communicate(timeout=10)
            lief.logging.info(stdout)
            assert proc.returncode == 0
            assert len(stdout) == 0

        elf_strip = lief.ELF.parse(output)
        assert elf_strip is not None
        lief_test_section = elf_strip.get_section(".lief_section_to_strip")
        assert lief_test_section is None


def test_issue_1175_missing_segment(tmp_path: Path):
    elf = parse_elf("ELF/issue_1175.elf")
    for i in range(2):
        section = lief.ELF.Section(f".lief.dummy.{i + 1}")
        section.content = list(b"Hello World")
        elf.add(section)

    output = tmp_path / "issue_1175.elf"
    elf.write(output)

    new = lief.ELF.parse(output)
    assert new is not None
    check_layout(new)
    assert new.get(lief.ELF.Segment.TYPE.RISCV_ATTRIBUTES) is not None
    assert new.get_section(".stack_sizes") is not None
    stack_section = new.get_section(".stack_sizes")
    assert stack_section is not None
    stacksize_content = lief.dump(stack_section.content)
    # print("\n" + stacksize_content)
    assert stacksize_content == dedent("""\
    +---------------------------------------------------------------------+
    | 9c 00 02 00 10 9c 01 02 00 10 14 02 02 00 00 6e  | ...............n |
    | 02 02 00 00 70 02 02 00 00 72 02 02 00 00 74 02  | ....p....r....t. |
    | 02 00 00 80 02 02 00 00                          | ........         |
    +---------------------------------------------------------------------+""")


def test_ld_relocations(tmp_path: Path):
    elf = parse_elf("ELF/ld-linux-x32.so.2")
    elf.relocate_phdr_table()

    config = lief.ELF.Builder.config_t()
    config.force_relocate = True
    output = tmp_path / "ld.so"
    elf.write(output, config)
    output.chmod(0o755)

    new = lief.ELF.parse(output)
    assert new is not None
    check_layout(new)
    assert new.header.program_header_offset == 52

    if is_linux() and is_x86_64() and not is_github_ci():
        with Popen(
            [output.as_posix(), "--version"],
            universal_newlines=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        ) as proc:
            assert proc.stdout is not None
            stdout = proc.stdout.read()
            proc.poll()
            assert "version 2.41" in stdout


def test_s390x(tmp_path: Path):
    elf = parse_elf("ELF/s390x-linux-gnu-libc.so")

    r = elf.get_relocation("_dl_exception_create")
    assert r is not None
    assert r.address == 0x1C5008
    assert (
        int.from_bytes(
            elf.get_content_from_virtual_address(r.address, 8), byteorder="big"
        )
        == 0x2B07E
    )

    output = tmp_path / "s390x-linux-gnu-libc.so"

    elf.relocate_phdr_table()

    config = lief.ELF.Builder.config_t()
    config.force_relocate = True

    elf.write(output, config)
    new = lief.ELF.parse(output)
    assert new is not None
    check_layout(new)

    if is_github_ci() and is_windows():
        pytest.skip("Not supported")

    r = new.get_relocation("_dl_exception_create")
    assert r is not None
    assert r.address == 0x1C6008
    assert (
        int.from_bytes(
            elf.get_content_from_virtual_address(r.address, 8), byteorder="big"
        )
        == 0x2C07E
    )

    assert new.dynamic_entries[18].flags == [lief.ELF.DynamicEntryFlags.FLAG.STATIC_TLS]  # type: ignore


def test_patchelf(tmp_path: Path):
    elf = parse_elf("ELF/lief-patchelf")
    elf.relocate_phdr_table()

    config = lief.ELF.Builder.config_t()
    config.force_relocate = True
    config.skip_dynamic = True

    output = tmp_path / "lief-patchelf"

    elf.write(output, config)

    check_layout(output)
    output.chmod(0o755)

    if is_linux() and is_x86_64():
        with Popen(
            [output.as_posix(), "--version"],
            universal_newlines=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        ) as proc:
            assert proc.stdout is not None
            stdout = proc.stdout.read()
            proc.poll()
            assert "0.17.0.0" in stdout


def test_remove_segment(tmp_path: Path):
    elf = parse_elf("ELF/lief-patchelf")

    elf.remove(lief.ELF.Segment.TYPE.GNU_RELRO)
    elf.remove(lief.ELF.Segment.TYPE.GNU_STACK)
    elf.remove(lief.ELF.Segment.TYPE.NOTE)
    elf.remove(lief.ELF.Segment.TYPE.GNU_EH_FRAME)

    # The sections must no longer reference the removed segments
    eh_frame_hdr = elf.get_section(".eh_frame_hdr")
    assert eh_frame_hdr is not None
    assert [seg.type for seg in eh_frame_hdr.segments] == [lief.ELF.Segment.TYPE.LOAD]

    output = tmp_path / "lief-patchelf"

    elf.write(output)

    new = lief.ELF.parse(output)
    assert new is not None

    assert new.get(lief.ELF.Segment.TYPE.GNU_EH_FRAME) is None
    check_layout(new)

    if is_linux() and is_x86_64():
        output.chmod(0o755)
        with Popen(
            [output.as_posix(), "--version"],
            universal_newlines=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        ) as proc:
            assert proc.stdout is not None
            stdout = proc.stdout.read()
            proc.poll()
            assert "0.17.0.0" in stdout


def test_issue_1251():
    elf = parse_elf("ELF/libmmkv.so")
    assert elf.relocate_phdr_table() == 64


def test_extend_load_segment(tmp_path: Path):
    target = lief_samples_dir() / "ELF/batch-x86-64/test.clang.bin"
    elf = parse_elf(target)

    # Find the last LOAD segment (typically RW data)
    load_segments = [s for s in elf.segments if s.type == lief.ELF.Segment.TYPE.LOAD]
    assert len(load_segments) > 0
    last_load = load_segments[-1]
    original_psize = last_load.physical_size
    original_vsize = last_load.virtual_size

    extend_size = 0x1000
    result = elf.extend(last_load, extend_size)
    assert result is not None
    assert result.physical_size == original_psize + extend_size
    assert result.virtual_size == original_vsize + extend_size

    out_path = tmp_path / target.name
    elf.write(out_path)
    check_layout(out_path)

    out_path.chmod(out_path.stat().st_mode | stat.S_IEXEC)

    _run(out_path)


@pytest.mark.parametrize(
    "sample",
    [
        "ELF/ELF32_x86_binary_ls.bin",
        "ELF/ELF32_x86_binary_cmake.bin",
        "ELF/ELF32_x86_binary_gcc.bin",
        "ELF/elf_reader.ppc64le.elf",
        "ELF/echo.mips_r3000.bin",
    ],
)
def test_repatch_non_pie(tmp_path: Path, sample: str):
    """
    Patching a non-PIE binary that has already been patched must not relocate
    the segment table a second time: the segment table area which has been
    reserved by the first run still has room for the new segments.
    """
    new_interpreter = "/root/lief/ld-linux-aarch64.so.1"

    new_runpath = "${ORIGIN}:${ORIGIN}/../dep"

    output = tmp_path / "patched.elf"

    elf = parse_elf(sample)
    check_layout(elf)

    elf.add(lief.ELF.DynamicEntryRunPath(new_runpath))
    elf.write(str(output))

    elf = parse_elf(output)
    check_layout(elf)
    phdr_offset = elf.header.program_header_offset

    elf.interpreter = new_interpreter
    elf.write(str(output))

    elf = parse_elf(output)
    check_layout(elf)

    # The segment table must not have been relocated again
    assert elf.header.program_header_offset == phdr_offset

    runpath = elf.get(lief.ELF.DynamicEntry.TAG.RUNPATH)
    assert isinstance(runpath, lief.ELF.DynamicEntryRunPath)
    assert runpath.runpath == new_runpath

    assert elf.has_interpreter
    assert elf.interpreter == new_interpreter


def test_build_error(tmp_path: Path):
    """
    A failed build must leave the output file untouched
    """
    output = tmp_path / "issue_845.elf"
    shutil.copy(get_sample("ELF/issue_845.elf"), output)
    original = output.read_bytes()

    elf = parse_elf(output)
    elf.add(lief.ELF.DynamicEntryRunPath("/" + "x" * 300))
    assert isinstance(lief.ELF.Builder(elf).build(), lief.lief_errors)

    elf = parse_elf(output)
    elf.add(lief.ELF.DynamicEntryRunPath("/" + "x" * 300))

    elf.write(output)
    assert output.read_bytes() == original


def test_unsupported_type(tmp_path: Path):
    elf = parse_elf("ELF/ELF64_x86-64_library_libadd.so")

    elf.header.file_type = lief.ELF.Header.FILE_TYPE.NONE
    assert isinstance(lief.ELF.Builder(elf).build(), lief.lief_errors)

    output = tmp_path / "libadd.so"
    elf.write(output)

    assert not output.exists()


def test_resize_section_without_content():
    elf = parse_elf("ELF/ELF64_x86-64_library_libadd.so")

    section = elf.sections[0]
    assert section.type == lief.ELF.Section.TYPE.SHT_NULL_
    section.size = 0x10
    assert section.size == 0x10


def test_symtab_info(tmp_path: Path):
    """
    sh_info of .symtab is the index of the first non-local symbol
    """
    elf = parse_elf("ELF/ELF64_x86-64_library_libadd.so")
    output = tmp_path / "libadd.so"
    elf.write(output)

    elf = parse_elf(output)
    symtab = elf.get_section(".symtab")
    assert symtab is not None

    for idx, sym in enumerate(elf.symtab_symbols):
        is_local = sym.binding == lief.ELF.Symbol.BINDING.LOCAL
        assert is_local == (idx < symtab.information), sym.name


def test_exec_backward(tmp_path: Path):
    elf = parse_elf("ELF/ELF64_x86-64_binary_hello-c.bin")
    phoff = elf.header.program_header_offset
    loads = [s for s in elf.segments if s.type == lief.ELF.Segment.TYPE.LOAD]
    base = min(s.virtual_address for s in loads)

    lief.logging.enable_debug()
    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.EXEC_BACKWARD) == phoff

    elf.add(lief.ELF.DynamicEntryRunPath("/" + "x" * 0x200))

    output = tmp_path / "hello-c.bin"
    elf.write(output)

    new = parse_elf(output)
    check_layout(new)
    assert new.header.program_header_offset == phoff

    loads = [s for s in new.segments if s.type == lief.ELF.Segment.TYPE.LOAD]
    first = min(loads, key=lambda s: s.virtual_address)
    assert first.file_offset == 0
    assert first.virtual_address == base - 0x1000
    for seg in loads:
        assert (seg.virtual_address - seg.file_offset) % seg.alignment == 0

    # Linux < 5.18 computes AT_PHDR from the first LOAD segment
    phdr = new.get(lief.ELF.Segment.TYPE.PHDR)
    assert phdr is not None
    assert phdr.virtual_address == first.virtual_address + phoff

    if is_linux() and is_x86_64():
        output.chmod(0o755)
        with Popen(
            [output.as_posix()],
            universal_newlines=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        ) as proc:
            assert proc.stdout is not None
            stdout = proc.stdout.read()
            proc.poll()
            assert "Hello" in stdout


@pytest.mark.parametrize(
    "sample",
    [
        "test.clang.lld.norosegment.nopie.bin",
        "test.clang.lld.tbss.tdata.nopie.bin",
    ],
)
def test_exec_backward_null_alignment(tmp_path: Path, sample: str):
    """
    lld sets the alignment of PT_GNU_STACK to 0
    """
    elf = parse_elf(f"ELF/batch-x86-64/{sample}")
    stack = elf.get(lief.ELF.Segment.TYPE.GNU_STACK)
    assert stack is not None
    assert stack.alignment == 0

    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.EXEC_BACKWARD) > 0

    output = tmp_path / sample
    elf.write(output)
    check_layout(output)


def test_exec_backward_capacity(tmp_path: Path):
    sample = get_path_sample("ELF/ELF64_x86-64_binary_hello-c.bin")
    elf = parse_elf(sample)
    base = elf.imagebase
    former_header = sample.read_bytes()[: elf.header.header_size]

    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.EXEC_BACKWARD) > 0

    phdr = elf.get(lief.ELF.Segment.TYPE.PHDR)
    assert phdr is not None
    assert phdr.virtual_address + phdr.virtual_size == base

    segment = lief.ELF.Segment()
    segment.type = lief.ELF.Segment.TYPE.LOAD
    segment.content = [0] * 0x100

    # Add segments until the table is full
    assert any(elf.add(segment) is None for _ in range(100))

    output = tmp_path / "hello-c.bin"
    elf.write(output)

    new = parse_elf(output)
    check_layout(new)

    header = new.header
    table_size = header.numberof_segments * header.program_header_size
    assert new.imagebase + header.program_header_offset + table_size == base
    content = new.get_content_from_virtual_address(base, len(former_header))
    assert bytes(content) == former_header

    if is_x86_64():
        output.chmod(0o755)
        _run(output, "Hello")


def test_exec_backward_relocated_table(tmp_path: Path):
    elf = parse_elf("ELF/ELF64_x86-64_binary_ls.bin")
    base = elf.imagebase
    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.SEGMENT_GAP) > 0x1000

    output = tmp_path / "ls.bin"
    elf.write(output)

    elf = parse_elf(output)
    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.EXEC_BACKWARD) == 0
    assert elf.imagebase == base


def test_exec_backward_mapped_page(tmp_path: Path):
    """
    The first LOAD segment can't be extended over another LOAD segment
    """
    elf = parse_elf("ELF/ELF64_x86-64_binary_hello-c.bin")
    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.EXEC_BACKWARD) > 0
    base = elf.imagebase

    segment = lief.ELF.Segment()
    segment.type = lief.ELF.Segment.TYPE.LOAD
    segment.virtual_address = base - 0x1000
    segment.content = [0] * 0x100
    assert elf.add(segment) is not None

    output = tmp_path / "hello-c.bin"
    elf.write(output)

    elf = parse_elf(output)
    check_layout(elf)
    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.EXEC_BACKWARD) == 0

    first_load = elf.segment_from_offset(0)
    assert first_load is not None
    assert first_load.virtual_address == base


def test_exec_backward_physical_address():
    elf = parse_elf("ELF/elf-HPUX-ia64-bash")
    assert all(segment.physical_address == 0 for segment in elf.segments)

    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.EXEC_BACKWARD) > 0
    assert all(segment.physical_address == 0 for segment in elf.segments)


def test_exec_backward_static(tmp_path: Path):
    """
    A static binary has no PT_PHDR segment to describe the room left in the
    inserted page
    """
    sample = get_path_sample("ELF/i872_hello.elf")
    elf = parse_elf(sample)
    assert not elf.has(lief.ELF.Segment.TYPE.PHDR)
    base = elf.imagebase
    former_header = sample.read_bytes()[: elf.header.header_size]

    segment = lief.ELF.Segment()
    segment.type = lief.ELF.Segment.TYPE.LOAD
    segment.content = [0] * 0x100

    output = tmp_path / "hello.elf"
    for _ in range(3):
        assert elf.add(segment) is not None
        elf.write(output)
        elf = parse_elf(output)
        assert elf.imagebase == base - 0x1000

    # Fill the inserted page
    header = elf.header
    table_size = header.numberof_segments * header.program_header_size
    table_end = elf.imagebase + header.program_header_offset + table_size
    for _ in range((base - table_end) // header.program_header_size):
        assert elf.add(segment) is not None
    elf.write(output)

    new = parse_elf(output)
    check_layout(new)

    header = new.header
    table_size = header.numberof_segments * header.program_header_size
    assert new.imagebase + header.program_header_offset + table_size == base
    content = new.get_content_from_virtual_address(base, len(former_header))
    assert bytes(content) == former_header

    if is_linux() and is_x86_64():
        output.chmod(0o755)
        _run(output, "Hello")


def test_exec_backward_static_padding(tmp_path: Path):
    """
    The inserted page is only reused when the table is followed by null bytes
    """
    elf = parse_elf("ELF/i872_hello.elf")
    base = elf.imagebase

    segment = lief.ELF.Segment()
    segment.type = lief.ELF.Segment.TYPE.LOAD
    segment.content = [0] * 0x100
    assert elf.add(segment) is not None

    output = tmp_path / "hello.elf"
    elf.write(output)

    raw = bytearray(output.read_bytes())
    assert raw[0xFFF] == 0
    raw[0xFFF] = 1
    output.write_bytes(raw)

    elf = parse_elf(output)
    assert elf.imagebase == base - 0x1000
    assert elf.add(segment) is not None
    elf.write(output)

    new = parse_elf(output)
    check_layout(new)
    assert new.imagebase == base - 0x2000
    assert new.get_content_from_virtual_address(base - 1, 1)[0] == 1


def test_bss_end_trailing_segments(tmp_path: Path):
    """
    BSS_END expands the bss-like segment in the file: the segments located
    after it (e.g. added by a previous run) would not follow
    """
    elf = parse_elf("ELF/ELF64_x86-64_binary_hello-c.bin")

    added = sum(elf.add(_added_segment()) is not None for _ in range(100))
    assert added > 0

    output = tmp_path / "hello-c.bin"
    elf.write(output)

    elf = parse_elf(output)

    bss_segment = elf.segments[3]

    assert bss_segment is not None
    assert bss_segment.virtual_size > bss_segment.physical_size

    next_segment = elf.segments[4]
    assert next_segment is not None
    assert next_segment.virtual_size == next_segment.physical_size

    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.BSS_END) == 0

    added += sum(elf.add(_added_segment()) is not None for _ in range(10))
    elf.write(output)

    new = parse_elf(output)
    check_layout(new)
    assert _count_added_segments(new) == added

    if is_x86_64():
        output.chmod(0o755)
        _run(output, "Hello")


def test_bss_end_relro_bss(tmp_path: Path):
    """
    lld can end the RELRO segment with NOBITS sections (`.bss.rel.ro`,
    `.relro_padding`): BSS_END must only expand the last bss-like segment
    """
    elf = parse_elf("ELF/batch-x86-64/test.gcc.lld.bin")
    relro, data = [
        segment
        for segment in elf.segments
        if segment.type == lief.ELF.Segment.TYPE.LOAD
        and segment.virtual_size > segment.physical_size
    ]
    relro_size = relro.physical_size

    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.BSS_END) > 0
    assert relro.physical_size == relro_size
    assert data.physical_size == data.virtual_size

    for _ in range(10):
        assert elf.add(_added_segment()) is not None

    output = tmp_path / "test.gcc.lld.bin"
    elf.write(output)

    new = parse_elf(output)
    check_layout(new)
    assert _count_added_segments(new) == 10

    if is_x86_64():
        output.chmod(0o755)
        _run(output)


def test_segment_gap_memory(tmp_path: Path):
    """
    SEGMENT_GAP extends a LOAD segment up to the next one: the gap between
    their offsets must also exist between their virtual addresses
    """
    elf = parse_elf("ELF/ELF64_x86-64_binary_ls.bin")
    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.BSS_END) > 0

    # Fill the entries reserved by BSS_END
    for _ in range(10):
        assert elf.add(_added_segment()) is not None

    output = tmp_path / "ls.bin"
    elf.write(output)

    elf = parse_elf(output)
    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.SEGMENT_GAP) > 0
    assert elf.add(_added_segment()) is not None
    elf.write(output)

    new = parse_elf(output)
    check_layout(new)
    assert _count_added_segments(new) == 11


def test_segment_gap_readable(tmp_path: Path):
    """
    The loader reads the segments table from the memory: SEGMENT_GAP can't
    extend a LOAD segment that is not readable
    """
    elf = parse_elf("ELF/ls-glibc2.40-relr.elf")

    # The largest gap is located between these two segments
    for _ in range(2):
        segment = _added_segment()
        assert not segment.has(lief.ELF.Segment.FLAGS.R)
        assert elf.add(segment) is not None

    output = tmp_path / "ls.elf"
    elf.write(output)

    elf = parse_elf(output)
    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.SEGMENT_GAP) > 0
    elf.write(output)

    new = parse_elf(output)
    check_layout(new)
    assert _count_added_segments(new) == 2

    table = new.header.program_header_offset
    wrappers = [
        segment
        for segment in new.segments
        if segment.type == lief.ELF.Segment.TYPE.LOAD
        and segment.file_offset <= table < segment.file_offset + segment.physical_size
    ]
    assert len(wrappers) == 1
    assert wrappers[0].has(lief.ELF.Segment.FLAGS.R)

    if is_linux() and is_x86_64() and glibc_version() >= (2, 40):
        output.chmod(0o755)
        subprocess.check_call([output.as_posix(), "--version"], timeout=60)


def test_segment_gap_sections(tmp_path: Path):
    """
    The sections that are not wrapped by a segment can be located between two
    LOAD segments (e.g. after BINARY_END): SEGMENT_GAP can't use this gap
    """
    elf = parse_elf("ELF/i872_hello.elf")
    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.FILE_END) > 0
    for _ in range(2):
        assert elf.add(_added_segment()) is not None

    output = tmp_path / "hello.elf"
    elf.write(output)

    elf = parse_elf(output)
    sections = _unloaded_sections(elf)
    assert len(sections) > 0

    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.SEGMENT_GAP) > 0
    elf.write(output)

    new = parse_elf(output)
    check_layout(new)
    assert _unloaded_sections(new) == sections
    assert _count_added_segments(new) == 2

    if is_linux() and is_x86_64():
        output.chmod(0o755)
        _run(output, "Hello")


def test_file_end_sections_content(tmp_path: Path):
    """
    BINARY_END inserts the segments table after the last LOAD segment: the
    sections that follow (.comment, .debug_*, ...) must keep their content
    """
    elf = parse_elf("ELF/i872_hello.elf")
    sections = _unloaded_sections(elf)
    assert sections[".comment"].startswith(b"GCC")

    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.FILE_END) > 0

    output = tmp_path / "hello.elf"
    elf.write(output)

    new = parse_elf(output)
    check_layout(new)
    assert _unloaded_sections(new) == sections

    if is_linux() and is_x86_64():
        output.chmod(0o755)
        _run(output, "Hello")


def test_file_end_pt_phdr(tmp_path: Path):
    """
    The builder writes the segments table at the location of PT_PHDR too:
    BINARY_END must move PT_PHDR with the table, otherwise the larger table
    overwrites `.interp`
    """
    elf = parse_elf("ELF/batch-x86-64/test.gcc.lld.bin")
    interpreter = elf.interpreter
    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.FILE_END) > 0
    assert elf.add(_added_segment()) is not None

    output = tmp_path / "test.gcc.lld.bin"
    elf.write(output)

    new = parse_elf(output)
    check_layout(new)
    assert new.interpreter == interpreter

    phdr = new.get(lief.ELF.Segment.TYPE.PHDR)
    assert phdr is not None
    assert phdr.file_offset == new.header.program_header_offset

    if is_x86_64():
        output.chmod(0o755)
        _run(output)


def test_file_end_section_headers(tmp_path: Path):
    """
    BINARY_END must only shift the section headers table when it is located
    after the new segments table (which is not the case after BSS_END)
    """
    elf = parse_elf("ELF/lib_symbol_versions.so")
    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.BSS_END) > 0

    output = tmp_path / "lib_symbol_versions.so"
    elf.write(output)

    elf = parse_elf(output)
    section_headers_offset = elf.header.section_header_offset
    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.FILE_END) > 0
    assert elf.header.section_header_offset == section_headers_offset

    elf.write(output)
    check_layout(output)


def test_pie_shift_relocated_table(tmp_path: Path):
    """
    PIE_SHIFT expects everything but the ELF header to be located after the
    segments table, which is no longer the case once BSS_END moved it
    """
    elf = parse_elf("ELF/ls-glibc2.40-relr.elf")
    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.BSS_END) > 0

    # Fill the entries reserved by BSS_END
    for _ in range(10):
        assert elf.add(_added_segment()) is not None

    output = tmp_path / "ls.elf"
    elf.write(output)

    elf = parse_elf(output)
    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.PIE_SHIFT) == 0

    added = 10 + int(elf.add(_added_segment()) is not None)
    elf.write(output)

    new = parse_elf(output)
    check_layout(new)
    assert _count_added_segments(new) == added

    if is_linux() and is_x86_64() and glibc_version() >= (2, 40):
        output.chmod(0o755)
        subprocess.check_call([output.as_posix(), "--version"], timeout=60)


def test_file_end_full_table(tmp_path: Path):
    """
    Once the entries reserved by a strategy are used, the segments table is
    relocated again, whatever the type of the binary
    """
    elf = parse_elf("ELF/i872_hello.elf")
    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.FILE_END) > 0

    # BINARY_END reserves 9 entries
    for _ in range(12):
        assert elf.add(_added_segment()) is not None

    output = tmp_path / "hello.elf"
    elf.write(output)

    new = parse_elf(output)
    check_layout(new)
    assert _count_added_segments(new) == 12

    if is_linux() and is_x86_64():
        output.chmod(0o755)
        _run(output, "Hello")


@pytest.mark.parametrize(
    "sample",
    [
        "ELF/ls-glibc2.40-relr.elf",
        "ELF/libcrypto.so",
        "ELF/libm-ubuntu24.so",
        "ELF/elf64_static_pie.bin",
        "ELF/main.relr.elf",
    ],
)
def test_sections_shift(tmp_path: Path, sample: str):
    elf = parse_elf(sample)

    phoff = elf.header.program_header_offset

    text = elf.get_section(".text")
    assert text is not None

    text_va = text.virtual_address
    contents = _sections_content(elf)

    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.SECTIONS_SHIFT) == phoff
    assert _sections_content(elf) == contents

    segment = lief.ELF.Segment()
    segment.type = lief.ELF.Segment.TYPE.LOAD
    segment.add(lief.ELF.Segment.FLAGS.R)
    segment.content = [0xCC] * 0x100
    assert elf.add(segment) is not None

    output = tmp_path / Path(sample).name
    elf.write(output)

    new = parse_elf(output)
    check_layout(new)

    assert new.header.program_header_offset == phoff

    new_text = new.get_section(".text")
    assert new_text is not None
    assert new_text.virtual_address == text_va

    if not (is_linux() and is_x86_64()):
        return

    if glibc_version() < new.required_glibc_version:
        return

    output.chmod(0o755)
    if sample.endswith(".so"):
        code = f"import ctypes; ctypes.CDLL({output.as_posix()!r})"
        subprocess.check_call([sys.executable, "-c", code], timeout=60)
    else:
        subprocess.check_call([output.as_posix(), "--version"], timeout=60)


def test_sections_shift_no_room():
    """
    The free space after the first LOAD segment can't take 4 entries
    """
    elf = parse_elf("ELF/test_897.elf")
    contents = _sections_content(elf)

    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.SECTIONS_SHIFT) == 0
    assert _sections_content(elf) == contents


def test_sections_shift_unhandled_dynamic_tag():
    elf = parse_elf("ELF/main.relr.elf")

    interp = elf.get_section(".interp")
    assert interp is not None

    address = interp.virtual_address
    entry = elf.add(lief.ELF.DynamicEntry(lief.ELF.DynamicEntry.TAG.UNKNOWN, address))

    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.SECTIONS_SHIFT) == 0
    assert interp.virtual_address == address

    elf.remove(entry)

    count = elf.add(lief.ELF.DynamicEntry(lief.ELF.DynamicEntry.TAG.RELCOUNT, address))
    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.SECTIONS_SHIFT) > 0
    assert count.value == address


@pytest.mark.parametrize("section_name", [".interp", ".dynsym", ".relr.dyn"])
def test_sections_shift_incomplete_sections(section_name: str):
    elf = parse_elf("ELF/main.relr.elf")

    first = elf.get(lief.ELF.Segment.TYPE.LOAD)
    assert first is not None

    section = elf.get_section(section_name)
    assert section is not None
    original = bytes(first.content)

    elf.remove(section, clear=False)

    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.SECTIONS_SHIFT) == 0
    assert bytes(first.content) == original


@pytest.mark.parametrize("overlap", ["file_source", "file_destination", "virtual"])
def test_sections_shift_overlapping_load(overlap: str):
    elf = parse_elf("ELF/main.relr.elf")
    first, _, alias, _ = [
        s for s in elf.segments if s.type == lief.ELF.Segment.TYPE.LOAD
    ]

    match overlap:
        case "virtual":
            alias.virtual_address = first.virtual_address
        case "file_source":
            alias.file_offset = first.physical_size - 8
        case "file_destination":
            alias.file_offset = first.physical_size + 8

    original = bytes(first.content)
    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.SECTIONS_SHIFT) == 0
    assert bytes(first.content) == original


@pytest.mark.parametrize("occupant", ["section", "section_headers"])
def test_sections_shift_used_gap(tmp_path: Path, occupant: str):
    elf = parse_elf("ELF/main.relr.elf")

    first = elf.get(lief.ELF.Segment.TYPE.LOAD)
    assert first is not None

    comment = elf.get_section(".comment")
    assert comment is not None

    contents = bytes(comment.content)
    if occupant == "section":
        comment.file_offset = first.physical_size
        comment.content = list(contents)
    else:
        elf.header.section_header_offset = first.physical_size

    original = bytes(first.content)
    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.SECTIONS_SHIFT) == 0
    assert bytes(first.content) == original

    assert elf.add(_added_segment()) is not None

    output = tmp_path / "occupied-gap"
    elf.write(output)

    new = parse_elf(output)
    check_layout(new)

    comment = new.get_section(".comment")
    assert comment is not None and bytes(comment.content) == contents
    assert new.interpreter == elf.interpreter


@pytest.mark.parametrize("reference", ["address", "addend", "relr"])
def test_sections_shift_relocation(reference: str):
    """
    The sections are not shifted when a relocation patches or references them
    """
    elf = parse_elf("ELF/ls-glibc2.40-relr.elf")
    interp = elf.get_section(".interp")
    data = elf.get_section(".data")
    assert interp is not None and data is not None

    if reference == "relr":
        relr = next(
            r
            for r in elf.relocations
            if r.encoding == lief.ELF.Relocation.ENCODING.RELR
        )
        elf.patch_address(relr.address, interp.virtual_address, 8)
    else:
        relocation = lief.ELF.Relocation(
            data.virtual_address,
            lief.ELF.Relocation.TYPE.X86_64_RELATIVE,
            lief.ELF.Relocation.ENCODING.RELA,
        )
        if reference == "address":
            relocation.address = interp.virtual_address
        else:
            relocation.addend = interp.virtual_address
        elf.add_dynamic_relocation(relocation)

    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.SECTIONS_SHIFT) == 0


@pytest.mark.parametrize(
    "arch,kind",
    [
        (lief.ELF.ARCH.RISCV, lief.ELF.Relocation.TYPE.RISCV_RELATIVE),
        (lief.ELF.ARCH.S390, lief.ELF.Relocation.TYPE.SYSZ_RELATIVE),
        (lief.ELF.ARCH.SH, lief.ELF.Relocation.TYPE.SH_RELATIVE),
        (lief.ELF.ARCH.SPARC, lief.ELF.Relocation.TYPE.SPARC_RELATIVE),
        (lief.ELF.ARCH.LOONGARCH, lief.ELF.Relocation.TYPE.LARCH_RELATIVE),
        (lief.ELF.ARCH.X86_64, lief.ELF.Relocation.TYPE.X86_64_RELATIVE64),
        (lief.ELF.ARCH.SH, lief.ELF.Relocation.TYPE.SH_RELATIVE64),
    ],
)
def test_sections_shift_relative_types(
    arch: lief.ELF.ARCH, kind: lief.ELF.Relocation.TYPE
):
    elf = parse_elf("ELF/libm-ubuntu24.so")
    elf.header.machine_type = arch

    dynstr = elf.get_section(".dynstr")
    assert dynstr is not None

    data = elf.get_section(".data")
    assert data is not None

    rel = elf.add_dynamic_relocation(
        lief.ELF.Relocation(
            data.virtual_address, kind, lief.ELF.Relocation.ENCODING.RELA
        )
    )

    rel.addend = dynstr.virtual_address
    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.SECTIONS_SHIFT) == 0

    rel.addend = data.virtual_address
    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.SECTIONS_SHIFT) > 0


@pytest.mark.parametrize(
    "sample", ["ELF/ld-linux-x86-64.so.2", "ELF/ld-linux-x32.so.2"]
)
def test_sections_shift_dynamic_table(tmp_path: Path, sample: str):
    """
    ld.so reads its dynamic table through `_DYNAMIC`, even when the `PT_DYNAMIC`
    segment moves. LIEF must update the original table entries in place.
    """

    elf = parse_elf(sample)
    is64 = elf.type == lief.ELF.Header.CLASS.ELF64

    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.SECTIONS_SHIFT) > 0

    dynamic = elf.get(lief.ELF.Segment.TYPE.DYNAMIC)
    assert dynamic is not None

    raw_entries = dict(struct.iter_unpack("<QQ" if is64 else "<II", dynamic.content))
    for entry in elf.dynamic_entries:
        assert raw_entries[entry.tag.value] == entry.value, entry.tag

    config = lief.ELF.Builder.config_t()
    config.force_relocate = True

    output = tmp_path / "ld.so"
    elf.write(output, config)
    check_layout(output)

    if is_linux() and is_x86_64() and (is64 or not is_github_ci()):
        output.chmod(0o755)
        subprocess.check_call([output.as_posix(), "--version"], timeout=60)


@pytest.mark.private
def test_sections_shift_lld(tmp_path: Path):
    """
    The segments of a library linked by lld follow each other in the file but
    not in memory. `SECTIONS_SHIFT` inserts a new page in the file.
    """
    elf = parse_elf("private/ELF/lld_layout.bin")

    phoff = elf.header.program_header_offset

    text = elf.get_section(".text")
    assert text is not None

    text_va = text.virtual_address
    text_offset = text.file_offset
    contents = _sections_content(elf)

    assert elf.relocate_phdr_table(lief.ELF.Binary.PHDR_RELOC.SECTIONS_SHIFT) == phoff
    assert _sections_content(elf) == contents

    for section in elf.sections:
        assert section.virtual_address % max(section.alignment, 1) == 0, section.name

    text = elf.get_section(".text")
    assert text is not None

    assert text.virtual_address == text_va
    assert text.file_offset == text_offset + 0x1000

    segment = lief.ELF.Segment()
    segment.type = lief.ELF.Segment.TYPE.LOAD
    segment.add(lief.ELF.Segment.FLAGS.R)
    segment.content = [0xCC] * 0x100

    assert elf.add(segment) is not None

    output = tmp_path / "lld_layout.so"
    elf.write(output)
    check_layout(output)

    if not (is_linux() and is_x86_64()):
        return

    code = f"import ctypes; assert ctypes.CDLL({output.as_posix()!r}).add(1, 2) == 6"
    subprocess.check_call([sys.executable, "-c", code], timeout=60)


def test_dynamic_section_name(tmp_path: Path):

    elf = parse_elf("ELF/ELF64_x86-64_binary_hello-cpp.bin")

    section = elf.get(DYNAMIC_SECTION)
    assert section is not None
    section.name = ".dyn"

    elf.add_library("libfoo.so")

    output = tmp_path / "dynamic_section_name.elf"
    elf.write(output)

    new = parse_elf(output)
    check_layout(new)

    assert new.get_section(".dynamic") is None
    assert new.libraries == [
        "libfoo.so",
        "libstdc++.so.6",
        "libm.so.6",
        "libgcc_s.so.1",
        "libc.so.6",
    ]
    _assert_table_is_mapped(new)


@pytest.mark.private
def test_dynamic_table_copy(tmp_path: Path):
    elf = parse_elf("private/ELF/dynamic_table_copy.elf")
    check_layout(elf)

    pt_dynamic = elf.get(DYNAMIC_SEGMENT)
    assert pt_dynamic is not None

    assert pt_dynamic.file_offset != _mapped_offset(elf, pt_dynamic)

    nb_entries = len(elf.dynamic_entries)
    assert nb_entries == 6

    elf.add_library("libfoo.so")

    output = tmp_path / "dynamic_table_copy_patched.elf"
    elf.write(output)

    new = parse_elf(output)
    check_layout(new)

    assert new.libraries == ["libfoo.so"]
    assert len(new.dynamic_entries) == nb_entries + 1

    _assert_table_is_mapped(new)


def test_dynamic_invalid_offset(tmp_path: Path):
    elf = parse_elf("ELF/issue_dynamic_table.elf")

    pt_dynamic = elf.get(DYNAMIC_SEGMENT)
    assert pt_dynamic is not None

    assert pt_dynamic.file_offset == 0xFFFFFFFFFFFFFFFF

    nb_entries = len(elf.dynamic_entries)
    assert nb_entries == 28

    elf.add_library("libfoo.so")

    output = tmp_path / "issue_dynamic_table.elf"
    elf.write(output)

    new = parse_elf(output)
    check_layout(new)

    assert new.libraries == ["libfoo.so", "libselinux.so.1", "libc.so.6"]
    assert len(new.dynamic_entries) == nb_entries + 1

    _assert_table_is_mapped(new)


def test_dynamic_overlapping_load_segments(tmp_path: Path):
    elf = parse_elf("ELF/ELF32_x86_library_libshellx.so")

    # Special case: the dynamic table is wrapped by two LOAD segments at
    # different file offsets
    pt_dynamic = elf.get(DYNAMIC_SEGMENT)
    assert pt_dynamic is not None

    assert pt_dynamic.file_offset == _mapped_offset(elf, pt_dynamic)
    assert pt_dynamic.file_offset != elf.virtual_address_to_offset(
        pt_dynamic.virtual_address
    )

    libraries = list(elf.libraries)
    nb_entries = len(elf.dynamic_entries)

    lib = libraries[-1]
    assert isinstance(lib, str)

    elf.remove_library(lib)
    elf.add_library("libfoo.so")

    assert len(elf.dynamic_entries) == nb_entries

    output = tmp_path / "libshellx.so"
    elf.write(output)

    new = parse_elf(output)

    assert new.libraries == ["libfoo.so", *libraries[:-1]]

    _assert_table_is_mapped(new)


def test_preserve_preinit_array():
    elf = parse_elf("ELF/issue-1082-pie.elf")

    tag = lief.ELF.DynamicEntry.TAG.PREINIT_ARRAY
    entry = elf.get(tag)
    assert isinstance(entry, lief.ELF.DynamicEntryArray)

    # This PIE stores its startup address in a relocation for the zero-filled slot.
    assert entry.array == [0]
    assert elf.get_relocated_dynamic_array(tag) == [0x5D2]
    entry.array = []

    config = lief.ELF.Builder.config_t()
    config.preinit_array = False
    rebuilt = lief.ELF.parse(elf.write_to_bytes(config))
    assert rebuilt is not None

    size = rebuilt.get(lief.ELF.DynamicEntry.TAG.PREINIT_ARRAYSZ)
    assert size is not None and size.value == 8
    assert rebuilt.get_relocated_dynamic_array(tag) == [0x5D2]
