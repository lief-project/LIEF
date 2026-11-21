import os
import re
import stat
import subprocess
from pathlib import Path
from subprocess import Popen

import lief

from utils import (
    check_layout,
    get_sample,
    has_recent_glibc,
    is_linux,
    is_x86_64,
    parse_elf,
)

is_updated_linux = is_linux() and is_x86_64() and has_recent_glibc()


def test_simple(tmp_path: Path):
    sample_path = get_sample("ELF/ELF64_x86-64_binary_ls.bin")
    output = tmp_path / "ls.section"

    ls = lief.ELF.parse(sample_path)
    assert ls is not None
    ls.remove_section(".text", clear=False)
    ls.write(output)
    check_layout(ls)

    if is_updated_linux:
        st = os.stat(output)
        os.chmod(output, st.st_mode | stat.S_IEXEC)

        with Popen(
            [output, "--help"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT
        ) as P:
            assert P.stdout is not None
            stdout = P.stdout.read().decode("utf8")
            lief.logging.info(stdout)
            assert re.search(r"GNU coreutils", stdout) is not None


def test_unlink():
    elf = parse_elf("ELF/ELF64_x86-64_hello-with-relocs.bin")

    idx = [section.name for section in elf.sections].index(".text")
    symbols = [sym for sym in elf.symtab_symbols if sym.shndx == idx]

    relocations = [
        reloc
        for reloc in elf.relocations
        if reloc.section is not None and reloc.section.name == ".text"
    ]

    assert len(symbols) == 9
    assert len(relocations) == 20

    elf.remove_section(".text")

    # Only the symbol tied to `.text` become undefined
    undefined = [sym.type for sym in symbols if sym.shndx == 0]
    assert undefined == [lief.ELF.Symbol.TYPE.SECTION]
    assert all(sym.section is None for sym in symbols)
    assert all(reloc.section is None for reloc in relocations)

    relocations = [reloc for reloc in elf.relocations if reloc.symbol_table is not None]
    assert len(relocations) == 28

    elf.remove_section(".symtab")
    assert all(reloc.symbol_table is None for reloc in relocations)
