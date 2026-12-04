import os
import stat
import subprocess
from pathlib import Path
from subprocess import Popen

import lief
import pytest

from utils import check_layout, is_linux, is_x86_64, parse_elf


@pytest.mark.parametrize("dynamic", (True, False), ids=("dynsym", "symtab"))
def test_symbol_lookup_after_edits(dynamic: bool):
    elf = parse_elf("ELF/ELF64_x86-64_library_libadd.so")

    if dynamic:
        add, lookup = elf.add_dynamic_symbol, elf.get_dynamic_symbol
        remove, index = elf.remove_dynamic_symbol, elf.dynsym_idx
    else:
        add, lookup = elf.add_symtab_symbol, elf.get_symtab_symbol
        remove, index = elf.remove_symtab_symbol, elf.symtab_idx

    symbol = lief.ELF.Symbol()
    symbol.name = "repeated"
    first = add(symbol)

    symbol.value = 2
    second = add(symbol)

    symbol.name = "last"
    last = add(symbol)

    first_index = index("repeated")
    assert lookup("repeated") is first

    remove(first)
    assert lookup("repeated") is second
    assert index("repeated") == first_index
    assert index("last") == first_index + 1
    assert lookup("last") is last

    second.name = "new_name"
    assert lookup("repeated") is None
    assert lookup("new_name") is second
    if not dynamic:
        elf.strip()
        assert lookup("new_name") is None
        assert index("last") == -1


def test_export_by_name():
    elf = parse_elf("ELF/ELF64_x86-64_library_libadd.so")
    count = len(elf.dynamic_symbols)

    symbol = lief.ELF.Symbol()
    symbol.name = "symtab_only"
    symbol.size = 32
    symtab_symbol = elf.add_symtab_symbol(symbol)

    exported = elf.export_symbol("symtab_only", 0x1234)
    assert exported is elf.get_dynamic_symbol("symtab_only")

    assert symtab_symbol is elf.get_symtab_symbol("symtab_only")

    assert exported is not symtab_symbol
    assert exported.value == symtab_symbol.value == 0x1234
    assert exported.size == 32
    assert exported.binding == lief.ELF.Symbol.BINDING.GLOBAL
    assert exported.type == lief.ELF.Symbol.TYPE.COMMON
    assert elf.sections[exported.shndx].name == ".text"

    assert elf.export_symbol("symtab_only") is exported
    assert exported.value == 0x1234

    assert elf.export_symbol("symtab_only", 0x5678) is exported
    assert exported.value == 0x5678
    assert symtab_symbol.value == 0x1234

    fresh = elf.export_symbol("new_export", 0x9876)
    assert fresh is elf.get_dynamic_symbol("new_export")
    assert fresh.value == 0x9876

    assert elf.add_exported_function(0, "new_export") is fresh
    assert fresh.type == lief.ELF.Symbol.TYPE.FUNC
    assert len(elf.dynamic_symbols) == count + 2
    assert fresh.value == 0


def test_remove_symbol(tmp_path: Path):
    target = parse_elf("ELF/test_dyn_syms.elf")

    target.remove_dynamic_symbol("puts")

    output = tmp_path / "test_sym_removed.elf"
    target.write(output)

    new = lief.ELF.parse(output)
    assert new is not None

    assert "puts" not in {s.name for s in new.dynamic_symbols}

    if is_linux() and is_x86_64():
        st = os.stat(output)
        os.chmod(output, st.st_mode | stat.S_IEXEC)

        with Popen(
            output.as_posix(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT
        ) as P:
            assert P.stdout is not None
            stdout = P.stdout.read().decode("utf8")
            lief.logging.info(stdout)
            assert len(stdout) > 0
            assert "Hello world" in stdout

        # Test with bind now
        env = dict(os.environ)
        env["LD_BIND_NOW"] = "1"
        with Popen(
            output.as_posix(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env
        ) as P:
            assert P.stdout is not None
            stdout = P.stdout.read().decode("utf8")
            lief.logging.info(stdout)
            assert len(stdout) > 0
            assert "Hello world" in stdout


@pytest.mark.lief_extended
def test_demangling():
    elf = parse_elf("ELF/ELF64_x86-64_library_libtriton.so")

    assert (
        elf.symbols[80].demangled_name
        == "vtable for std::basic_streambuf<char, std::char_traits<char>>"
    )
    assert (
        elf.symbols[4902].demangled_name
        == "typeinfo name for triton::smt2lib::smtAstIteNode"
    )


@pytest.mark.parametrize("force_relocate", (True, False))
def test_remove_symbol_newline_names(tmp_path: Path, force_relocate: bool):
    """Test related to issue #321"""

    def _create_symbol(name: str, value: int) -> lief.ELF.Symbol:
        sym = lief.ELF.Symbol()
        sym.name = name
        sym.value = value
        sym.type = lief.ELF.Symbol.TYPE.FUNC
        sym.binding = lief.ELF.Symbol.BINDING.GLOBAL
        sym.visibility = lief.ELF.Symbol.VISIBILITY.DEFAULT
        sym.shndx = 1
        return sym

    weird = "\n" * 32

    extra = (
        [weird] * 64
        + ["\n\n\nfoo", "\n\nfoo", "\nfoo", "foo"]
        + ["survivor", "survivor"]
    )

    elf = parse_elf("ELF/ELF64_x86-64_library_libadd.so")
    for i, name in enumerate(extra):
        elf.add_symtab_symbol(_create_symbol(name, 0x1000 + i))

    for sym in list(elf.symtab_symbols):
        assert isinstance(sym.name, str)
        if sym.name.startswith("\n"):
            elf.remove_symtab_symbol(sym)

    expected = sorted(s.name for s in elf.symtab_symbols)
    assert weird not in expected
    assert "foo" in expected
    assert "survivor" in expected

    config = lief.ELF.Builder.config_t()
    config.force_relocate = force_relocate

    output = tmp_path / "newline_symbols.elf"
    elf.write(output, config)

    new = lief.ELF.parse(output)
    assert new is not None

    assert sorted(s.name for s in new.symtab_symbols) == expected

    check_layout(new)
