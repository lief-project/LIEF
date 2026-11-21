import os
import re
import stat
import subprocess
from functools import lru_cache
from pathlib import Path
from subprocess import Popen

import lief
import pytest

from utils import (
    check_layout,
    get_sample,
    glibc_version,
    is_aarch64,
    is_linux,
    is_x86_64,
    parse_elf,
)

CWD = Path(__file__).parent


@lru_cache
def _get_stub() -> lief.ELF.Binary:
    if is_x86_64():
        stub_path = CWD / "hello_lief.bin"
    elif is_aarch64():
        stub_path = CWD / "hello_lief_aarch64.bin"
    else:
        raise RuntimeError("Unsupported platform")

    assert stub_path.is_file()
    stub = lief.ELF.parse(stub_path)
    assert stub is not None
    return stub


def test_simple(tmp_path: Path):
    stub = _get_stub()
    sample_path = get_sample("ELF/ELF64_x86-64_binary_ls.bin")
    output = tmp_path / "ls.section"

    ls = lief.ELF.parse(sample_path)
    assert ls is not None
    for i in range(10):
        section = lief.ELF.Section(f".test.{i}", lief.ELF.Section.TYPE.PROGBITS)
        section += lief.ELF.Section.FLAGS.EXECINSTR
        section += lief.ELF.Section.FLAGS.WRITE
        section.content = stub.segments[
            0
        ].content  # First LOAD segment which holds payload
        if i % 2 == 0:
            section = ls.add(section, loaded=True)
            assert section is not None
            ls.header.entrypoint = section.virtual_address + stub.header.entrypoint
        else:
            section = ls.add(section, loaded=False)
            assert section is not None

    ls.write(output)
    check_layout(output)

    if is_linux() and is_x86_64() and glibc_version() >= (2, 30):
        st = os.stat(output)
        os.chmod(output, st.st_mode | stat.S_IEXEC)

        with Popen(
            output.as_posix(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT
        ) as P:
            assert P.stdout is not None
            stdout = P.stdout.read().decode("utf8")
            lief.logging.info(stdout)
            assert re.search(r"LIEF is Working", stdout) is not None


def test_gcc(tmp_path: Path):
    stub = _get_stub()
    sample_path = get_sample("ELF/ELF64_x86-64_binary_gcc.bin")
    output = tmp_path / "gcc.section"

    gcc = lief.ELF.parse(sample_path)
    assert gcc is not None
    for i in range(10):
        section = lief.ELF.Section(f".test.{i}", lief.ELF.Section.TYPE.PROGBITS)
        section.type = lief.ELF.Section.TYPE.PROGBITS
        section += lief.ELF.Section.FLAGS.EXECINSTR
        section += lief.ELF.Section.FLAGS.WRITE
        section.content = stub.segments[
            0
        ].content  # First LOAD segment which holds payload

        if i % 2 == 0:
            section = gcc.add(section, loaded=True)
            assert section is not None
            gcc.header.entrypoint = section.virtual_address + stub.header.entrypoint
        else:
            section = gcc.add(section, loaded=False)
            assert section is not None

    gcc.write(output)
    check_layout(output)

    if is_linux() and is_x86_64() and glibc_version() >= (2, 30):
        st = os.stat(output)
        os.chmod(output, st.st_mode | stat.S_IEXEC)

        with Popen(
            output.as_posix(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT
        ) as P:
            assert P.stdout is not None
            stdout = P.stdout.read().decode("utf8")
            lief.logging.info(stdout)
            assert re.search(r"LIEF is Working", stdout) is not None


@pytest.mark.private
def test_section_indices(tmp_path: Path):
    def _section_refs(elf: lief.ELF.Binary) -> list[tuple[str, str]]:
        """section xref as a list of `(name, ref)`"""
        SHN_LORESERVE = 0xFF00

        names = [str(section.name) for section in elf.sections]
        refs = []
        for idx, section in enumerate(elf.sections):
            if section.link != 0:
                refs.append((f"{names[idx]}.link", names[section.link]))

            if section.has(lief.ELF.Section.FLAGS.INFO_LINK):
                refs.append((f"{names[idx]}.info", names[section.information]))

        for sym in [*elf.symtab_symbols, *elf.dynamic_symbols]:
            if 0 < sym.shndx < SHN_LORESERVE:
                refs.append((str(sym.name), names[sym.shndx]))
        return sorted(refs)

    elf = parse_elf("private/ELF/test_section_indices.elf")

    expected = _section_refs(elf)

    section = lief.ELF.Section(".lief.test", lief.ELF.Section.TYPE.PROGBITS)
    section += lief.ELF.Section.FLAGS.ALLOC
    section.content = list(b"LIEF" * 8)

    assert elf.add(section, loaded=True) is not None

    names = [section.name for section in elf.sections]
    assert names.index(".lief.test") < len(names) - 1

    added = tmp_path / "main.added"
    elf.write(added)

    elf = lief.ELF.parse(added)
    assert elf is not None

    assert _section_refs(elf) == expected

    elf.remove_section(".lief.test", clear=True)
    removed = tmp_path / "main.removed"
    elf.write(removed)

    elf = lief.ELF.parse(removed)
    assert elf is not None
    assert _section_refs(elf) == expected

    for output in (added, removed):
        check_layout(output)

        if is_linux():
            output.chmod(0o755)
            assert subprocess.run([output], check=False).returncode == 42


@pytest.mark.parametrize(
    "sample",
    [
        "ELF/ELF64_x86-64_binary_hello-c.bin",
        "ELF/ELF64_x86-64_library_libadd.so",
    ],
)
def test_loaded_section_alignment(sample: str):
    # The alignment of the section must not be used for its LOAD segment: the
    # alignment of a LOAD segment must be a multiple of the page size.
    elf = lief.ELF.parse(get_sample(sample))
    assert elf is not None
    section = lief.ELF.Section(".lief.test", lief.ELF.Section.TYPE.PROGBITS)
    section += lief.ELF.Section.FLAGS.ALLOC
    section.alignment = 4
    section.content = list(b"LIEF" * 8)
    added = elf.add(section, loaded=True)
    assert added is not None
    segments = list(added.segments)
    assert len(segments) == 1
    assert segments[0].type == lief.ELF.Segment.TYPE.LOAD
    assert segments[0].alignment >= 0x1000
    assert segments[0].alignment % 0x1000 == 0
    assert added.alignment == 4
