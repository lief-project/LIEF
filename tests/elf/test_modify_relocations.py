import os
import re
import stat
import subprocess
from pathlib import Path
from subprocess import Popen

import lief

from utils import check_layout, get_sample, has_recent_glibc, is_linux, is_x86_64

is_updated_linux = is_linux() and is_x86_64() and has_recent_glibc()
is_linux_x64 = is_linux() and is_x86_64()


def test_simple(tmp_path: Path):
    sample_path = get_sample("ELF/ELF64_x86-64_binary_ls.bin")
    output = tmp_path / "ls.relocation"

    ls = lief.ELF.parse(sample_path)
    assert ls is not None

    relocation = lief.ELF.Relocation(
        0x61D370,
        type=lief.ELF.Relocation.TYPE.X86_64_JUMP_SLOT,
        encoding=lief.ELF.Relocation.ENCODING.RELA,
    )

    symbol = lief.ELF.Symbol()
    symbol.name = "printf123"

    relocation.symbol = symbol

    ls.add_pltgot_relocation(relocation)

    ls.write(output)
    check_layout(output)

    if is_updated_linux:
        st = os.stat(output)
        os.chmod(output, st.st_mode | stat.S_IEXEC)

        with Popen(
            [output, "--version"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT
        ) as P:
            assert P.stdout is not None
            stdout = P.stdout.read().decode("utf8")
            lief.logging.info(stdout)
            assert re.search(r"ls \(GNU coreutils\) ", stdout) is not None


def test_all(tmp_path: Path):
    sample_path = get_sample("ELF/ELF64_x86-64_binary_all.bin")
    output = tmp_path / "all.relocation"

    target = lief.ELF.parse(sample_path)
    assert target is not None

    relocation = lief.ELF.Relocation(
        0x201028,
        type=lief.ELF.Relocation.TYPE.X86_64_JUMP_SLOT,
        encoding=lief.ELF.Relocation.ENCODING.RELA,
    )

    symbol = lief.ELF.Symbol()
    symbol.name = "printf123"

    relocation.symbol = symbol
    target.add_pltgot_relocation(relocation)

    target.write(output)

    check_layout(output)

    if is_linux_x64:
        st = os.stat(output)
        os.chmod(output, st.st_mode | stat.S_IEXEC)

        with Popen([output], stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as P:
            assert P.stdout is not None
            stdout = P.stdout.read().decode("utf8")
            lief.logging.info(stdout)
            assert re.search(r"Hello World: 1", stdout) is not None


def test_all32(tmp_path: Path):
    sample_path = get_sample("ELF/ELF32_x86_binary_all.bin")
    output = tmp_path / "all32.relocation"

    target = lief.ELF.parse(sample_path)
    assert target is not None

    relocation = lief.ELF.Relocation(
        0x2018,
        type=lief.ELF.Relocation.TYPE.X86_JUMP_SLOT,
        encoding=lief.ELF.Relocation.ENCODING.REL,
    )

    symbol = lief.ELF.Symbol()
    symbol.name = "printf123"

    relocation.symbol = symbol
    target.add_pltgot_relocation(relocation)

    target.write(output)
    check_layout(output)

    new = lief.ELF.parse(output)
    assert new is not None
    assert new.has_symbol("printf123")
