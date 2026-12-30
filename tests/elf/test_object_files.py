import os
import stat
import subprocess
from pathlib import Path
from subprocess import Popen

import lief
import pytest

from utils import glibc_version, is_linux, lief_samples_dir, parse_elf

BATCH_DIR = lief_samples_dir() / "ELF/batch-x86-64"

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


def _normalize(instr: str) -> str:
    instr = instr.replace("\n", "").replace(" ", "").strip()
    return instr


def build_run_check(obj: Path, new_object: Path):
    if not is_linux() or glibc_version() < (2, 32):
        return
    out_bin = new_object.parent / f"{new_object.name}.bin"
    lief.logging.info(f"Executable: {out_bin}")
    CXX = os.getenv("CXX", "g++")

    extra_flags = []
    if ".nopie." in obj.name:
        extra_flags.append("-no-pie")
    cmd = (
        [CXX, new_object.as_posix(), "-o", out_bin.as_posix()]
        + extra_flags
        + ["-lpthread"]
    )
    with Popen(
        cmd, universal_newlines=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    ) as proc:
        assert proc.stdout is not None
        stdout = proc.stdout.read()

        out_bin.chmod(out_bin.stat().st_mode | stat.S_IEXEC)
        with Popen(
            out_bin.as_posix(),
            universal_newlines=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        ) as proc:
            assert proc.stdout is not None
            stdout = proc.stdout.read()
            assert _normalize(_OUTPUT) == _normalize(stdout)


@pytest.mark.slow
def test_force_relocate(tmp_path: Path):
    for file in BATCH_DIR.rglob("*.o"):
        lief.logging.info(f"Dealing with {file}")
        elf = parse_elf(file)

        config = lief.ELF.Builder.config_t()
        config.force_relocate = True

        out_path = tmp_path / file.name

        lief.logging.info(f"File written in {out_path}")
        elf.write(out_path, config)
        build_run_check(file, out_path)


def test_object_files_section(tmp_path: Path):
    for file in BATCH_DIR.rglob("*.o"):
        lief.logging.info(f"Dealing with {file}")
        elf = parse_elf(file)

        symtab = elf.get_section(".symtab")
        assert symtab is not None
        symtab.name = ".foooooootab"

        out_path = tmp_path / file.name

        lief.logging.info(f"File written in {out_path}")
        elf.write(out_path)
        build_run_check(file, out_path)


@pytest.mark.parametrize(
    "binding",
    (lief.ELF.Symbol.BINDING.GLOBAL, lief.ELF.Symbol.BINDING.LOCAL),
    ids=("global", "local"),
)
def test_object_files_symbols(tmp_path: Path, binding: lief.ELF.Symbol.BINDING):
    for file in BATCH_DIR.rglob("*.o"):
        lief.logging.info(f"Dealing with {file}")
        elf = parse_elf(file)

        sym = lief.ELF.Symbol()
        sym.name = "LIEF_CUSTOM_SYMBOL"
        sym.type = lief.ELF.Symbol.TYPE.NOTYPE
        sym.visibility = lief.ELF.Symbol.VISIBILITY.DEFAULT
        sym.binding = binding

        sym.value = 0xDEADC0DE
        elf.add_symtab_symbol(sym)

        # Modify an existing one
        file_sym = elf.get_symtab_symbol("test.cpp")
        assert file_sym is not None
        file_sym.name = "/tmp/foobar.cpp"

        out_path = tmp_path / file.name

        lief.logging.info(f"File written in {out_path}")
        elf.write(out_path)
        build_run_check(file, out_path)


def _group_signatures(elf: lief.ELF.Binary) -> list[tuple[int, str]]:
    symbols = list(elf.symtab_symbols)
    return [
        (sec.offset, str(symbols[sec.information].name))
        for sec in elf.sections
        if sec.type == lief.ELF.Section.TYPE.GROUP
    ]


def _relocation_symbols(elf: lief.ELF.Binary) -> list[tuple]:
    return sorted(
        (
            str(reloc.section.name),
            reloc.address,
            reloc.type.value,
            reloc.addend,
            str(reloc.symbol.name),
            reloc.symbol.shndx,
            reloc.symbol.value,
        )
        for reloc in elf.object_relocations
        if reloc.section is not None and reloc.symbol is not None
    )


def _check_symtab(elf: lief.ELF.Binary):
    """The local symbols come first and sh_info is the index of the first other one"""
    symtab = elf.get(lief.ELF.Section.TYPE.SYMTAB)
    assert symtab is not None
    is_local = [s.binding == lief.ELF.Symbol.BINDING.LOCAL for s in elf.symtab_symbols]
    assert is_local == sorted(is_local, reverse=True)
    assert symtab.information == sum(is_local)


@pytest.mark.parametrize("name", ("test.gcc.o", "test.clang.o"))
def test_symtab_order(tmp_path: Path, name: str):
    """
    Regression test for https://github.com/lief-project/LIEF/issues/429
    """
    elf = parse_elf(BATCH_DIR / name)
    signatures = _group_signatures(elf)
    assert len(signatures) > 0

    # local -> global
    to_global = [
        s
        for s in elf.symtab_symbols
        if s.binding == lief.ELF.Symbol.BINDING.LOCAL
        and s.type in (lief.ELF.Symbol.TYPE.OBJECT, lief.ELF.Symbol.TYPE.FUNC)
    ]
    assert len(to_global) > 1
    for sym in to_global:
        sym.binding = lief.ELF.Symbol.BINDING.GLOBAL

    # New local symbols, after the global ones
    for i in range(3):
        sym = lief.ELF.Symbol()
        sym.name = f"lief_local_{i}"
        sym.binding = lief.ELF.Symbol.BINDING.LOCAL
        sym.shndx = 1
        elf.add_symtab_symbol(sym)

    relocations = _relocation_symbols(elf)

    out_path = tmp_path / name
    elf.write(out_path)
    new = parse_elf(out_path)

    _check_symtab(new)
    assert _group_signatures(new) == signatures
    assert _relocation_symbols(new) == relocations
    build_run_check(BATCH_DIR / name, out_path)


@pytest.mark.parametrize("name", ("test.gcc.o", "test.clang.o"))
def test_remove_symtab_symbol(tmp_path: Path, name: str):
    elf = parse_elf(BATCH_DIR / name)
    signatures = _group_signatures(elf)
    relocations = _relocation_symbols(elf)

    file_sym = elf.get_symtab_symbol("test.cpp")
    assert file_sym is not None
    elf.remove_symtab_symbol(file_sym)

    out_path = tmp_path / name
    elf.write(out_path)
    new = parse_elf(out_path)

    assert new.get_symtab_symbol("test.cpp") is None
    _check_symtab(new)
    assert _group_signatures(new) == signatures
    assert _relocation_symbols(new) == relocations
    build_run_check(BATCH_DIR / name, out_path)


def test_symtab_order_addrsig():
    """
    .llvm_addrsig references the symbols by index: it must be ignored by the
    linkers (sh_link == 0) if the symbols are moved.
    """

    def rebuild(binding: lief.ELF.Symbol.BINDING) -> tuple[int, int]:
        elf = parse_elf(BATCH_DIR / "test.clang.o")
        sym = lief.ELF.Symbol()
        sym.name = "lief_symbol"
        sym.binding = binding
        elf.add_symtab_symbol(sym)
        new = lief.ELF.parse(elf.write_to_bytes())
        assert new is not None
        addrsig = new.get(lief.ELF.Section.TYPE.LLVM_ADDRSIG)
        symtab = new.get(lief.ELF.Section.TYPE.SYMTAB)
        assert addrsig is not None
        assert symtab is not None
        return addrsig.link, list(new.sections).index(symtab)

    link, symtab_idx = rebuild(lief.ELF.Symbol.BINDING.GLOBAL)
    assert link == symtab_idx

    link, _ = rebuild(lief.ELF.Symbol.BINDING.LOCAL)
    assert link == 0


def test_symtab_order_raw_relocations():
    """
    The symbols are not moved if the relocations that use their index are not parsed
    """
    config = lief.ELF.ParserConfig()
    config.parse_relocations = False

    # Only one of the relocation sections is rebuilt
    partial = lief.ELF.parse(BATCH_DIR / "test.gcc.o", config)
    assert partial is not None
    text = partial.get_section(".text")
    assert text is not None
    partial.add_object_relocation(lief.ELF.Relocation(lief.ELF.ARCH.X86_64), text)

    for elf in (
        partial,
        lief.ELF.parse(BATCH_DIR / "test.gcc.o", config),
        parse_elf("ELF/DynamicEntryRpath-crel.o"),
    ):
        assert elf is not None
        sym = lief.ELF.Symbol()
        sym.name = "lief_local"
        sym.binding = lief.ELF.Symbol.BINDING.LOCAL
        elf.add_symtab_symbol(sym)
        expected = [str(s.name) for s in elf.symtab_symbols]

        new = lief.ELF.parse(elf.write_to_bytes())
        assert new is not None
        assert [str(s.name) for s in new.symtab_symbols] == expected


def test_relocations(tmp_path: Path):
    for file in BATCH_DIR.rglob("*.o"):
        lief.logging.info(f"Dealing with {file}")
        elf = parse_elf(file)

        # Add a relocation that do "nothing"
        rel = lief.ELF.Relocation(lief.ELF.ARCH.X86_64)
        rel.addend = 123
        rel.address = 0x123
        rel.type = lief.ELF.Relocation.TYPE.X86_64_NONE
        rel.purpose = lief.ELF.Relocation.PURPOSE.OBJECT
        text_section = elf.get_section(".text")
        assert text_section is not None
        elf.add_object_relocation(rel, text_section)

        out_path = tmp_path / file.name

        lief.logging.info(f"File written in {out_path}")
        elf.write(out_path)
        build_run_check(file, out_path)


def test_missing_relocation_section():
    """
    The relocations that have lost their relocation section are not written
    """

    def relocations(elf: lief.ELF.Binary) -> list[tuple[str, int]]:
        return [
            (str(reloc.section.name), reloc.address)
            for reloc in elf.object_relocations
            if reloc.section is not None
        ]

    elf = parse_elf("ELF/DW_TAG_reference_type.o")
    initial = relocations(elf)
    expected = [r for r in initial if r[0] != ".text"]
    assert 0 < len(expected) < len(initial)

    section = elf.get_section(".rela.text")
    assert section is not None
    elf.remove(section)

    rebuilt = lief.ELF.parse(elf.write_to_bytes())
    assert rebuilt is not None

    assert rebuilt.get_section(".rela.text") is None
    assert sorted(relocations(rebuilt)) == sorted(expected)


def test_relocation_resolve():
    elf = parse_elf("ELF/issue_975_aarch64.o")
    assert elf.relocations[0].resolve() == 0xFFFFFFE4


@pytest.mark.parametrize(
    "external", (False, True), ids=("table-symbol", "external-symbol")
)
def test_relocation_with_duplicate_symbol_names(external: bool):
    elf = parse_elf("ELF/issue_975_aarch64.o")
    name = "$d"

    first, second = (s for s in elf.symtab_symbols if s.name == name)
    assert first.shndx != second.shndx

    if external:
        target = lief.ELF.Symbol()
        target.name = name
        expected = first
    else:
        target = expected = second
    elf.object_relocations[0].symbol = target

    rebuilt = lief.ELF.parse(elf.write_to_bytes())
    assert rebuilt is not None

    symbol = rebuilt.object_relocations[0].symbol
    assert symbol is not None

    assert (symbol.name, symbol.shndx) == (expected.name, expected.shndx)
