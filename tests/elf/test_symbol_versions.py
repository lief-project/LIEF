import subprocess
import sys
from pathlib import Path
from subprocess import Popen
from typing import cast

import lief
import pytest

from utils import (
    address_space_limiter,
    check_layout,
    get_sample,
    is_linux,
    is_x86_64,
    needs_linux,
    parse_elf,
)


@pytest.mark.parametrize(
    ("sample", "expected"),
    [
        ("ELF/lib_symbol_versions.so", (2, 2)),  # GLIBC_2.2.5
        ("ELF/test_897.elf", (2, 29)),  # libm requires 2.29, libc requires 2.17
        ("ELF/main.relr.elf", (2, 36)),  # GLIBC_ABI_DT_RELR and GLIBC_2.34
        ("ELF/ls-glibc2.40-relr.elf", (2, 38)),  # GLIBC_2.38 and GLIBC_ABI_DT_RELR
        ("ELF/ld-linux-x86-64.so.2", (0, 0)),  # Version definitions only
    ],
)
def test_required_glibc_version(sample: str, expected: tuple[int, int]):
    assert parse_elf(sample).required_glibc_version == expected


@pytest.mark.parametrize(
    "name", ["GLIBC_ABI_GNU_TLS", "GLIBC_ABI_GNU2_TLS", "GLIBC_ABI_DT_X86_64_PLT"]
)
def test_required_glibc_version_abi_tags(name: str):
    elf = parse_elf("ELF/lib_symbol_versions.so")
    elf.symbols_version_requirement[0].get_auxiliary_symbols()[0].name = name
    assert elf.required_glibc_version == (2, 43)


def test_required_glibc_version_unknown_names():
    elf = parse_elf("ELF/lib_symbol_versions.so")
    aux = elf.symbols_version_requirement[0].get_auxiliary_symbols()[0]
    for name in (
        "GLIBC_PRIVATE",
        "GLIBC_ABI_GNU2_TLS_EXTRA",
        "GLIBCXX_3.4",
        "GLIBC_2.99x",
        "GLIBC_4294967296.0",
    ):
        aux.name = name
        assert elf.required_glibc_version == (0, 0), name


def test_aux_requirement_index(tmp_path: Path):
    elf = parse_elf("ELF/lib_symbol_versions.so")

    aux = elf.symbols_version_requirement[0].get_auxiliary_symbols()[0]
    assert aux.name == "GLIBC_2.2.5"
    assert aux.other == 4
    assert aux.index == 4

    aux.other = 0x8004
    assert aux.index == 4

    output = tmp_path / "vernaux-hidden.so"
    elf.write(output)

    reparsed = parse_elf(output)
    aux = reparsed.symbols_version_requirement[0].get_auxiliary_symbols()[0]

    assert aux.other == 0x8004
    assert aux.index == 4

    puts = reparsed.get_dynamic_symbol("puts")
    assert puts is not None

    version = puts.symbol_version
    assert version is not None
    assert version.version == aux.index
    assert version.symbol_version_auxiliary is not None
    assert version.symbol_version_auxiliary.name == "GLIBC_2.2.5"


def test_issue_749():
    lib_path = get_sample("ELF/lib_symbol_versions.so")
    lib = cast(lief.ELF.Binary, lief.parse(lib_path))
    sym = lib.get_dynamic_symbol("foo")
    assert sym is not None
    assert sym.symbol_version is not None
    assert sym.symbol_version.symbol_version_auxiliary is not None
    assert sym.symbol_version.symbol_version_auxiliary.name == "LIBFOO_2.0"


def test_issue_1014(tmp_path: Path):
    lib_path = get_sample("ELF/libfoo_issue_1014.so")
    lib = parse_elf(lib_path)

    def check_lib(lib: lief.ELF.Binary):
        svd = lib.symbols_version_definition
        assert len(svd) == 6

        assert len(svd[0].auxiliary_symbols) == 1
        assert svd[0].auxiliary_symbols[0].name == "libfoo.so"

        assert len(svd[1].auxiliary_symbols) == 1
        assert svd[1].auxiliary_symbols[0].name == "LIBFOO_1.0"

        assert len(svd[2].auxiliary_symbols) == 2
        assert svd[2].auxiliary_symbols[0].name == "LIBFOO_2.0"
        assert svd[2].auxiliary_symbols[1].name == "LIBFOO_1.0"

        assert len(svd[3].auxiliary_symbols) == 2
        assert svd[3].auxiliary_symbols[0].name == "LIBFOO_3.0"
        assert svd[3].auxiliary_symbols[1].name == "LIBFOO_2.0"

        assert len(svd[4].auxiliary_symbols) == 1
        assert svd[4].auxiliary_symbols[0].name == "LIBBAR_1.0"

        assert len(svd[5].auxiliary_symbols) == 2
        assert svd[5].auxiliary_symbols[0].name == "LIBBAR_2.0"
        assert svd[5].auxiliary_symbols[1].name == "LIBBAR_1.0"

    check_lib(lib)

    out = tmp_path / "libfoo_issue_1014.so"
    lib.write(out)
    new_lib = lief.ELF.parse(out)
    assert new_lib is not None
    check_lib(new_lib)


def test_versym_hidden(tmp_path: Path):
    elf = parse_elf("ELF/ELF32_x86_binary_all.bin")
    symbol = elf.get_dynamic_symbol("first")
    assert symbol is not None

    version = symbol.symbol_version
    assert version is not None
    assert version.value == 0x8002
    assert version.version == 2
    assert version.is_hidden
    assert not version.is_local
    assert not version.is_global

    version.is_hidden = False
    assert version.value == 2
    assert not version.is_hidden
    assert version.symbol_version_auxiliary is not None

    output = tmp_path / "versym-hidden.elf"
    elf.write(output)

    reparsed = parse_elf(output)
    symbol = reparsed.get_dynamic_symbol("first")
    assert symbol is not None
    version = symbol.symbol_version
    assert version is not None
    assert version.value == 2
    assert version.version == 2
    assert not version.is_hidden
    assert version.symbol_version_auxiliary is not None

    version.is_hidden = True
    assert version.value == 0x8002
    assert version.is_hidden

    version.as_global()
    assert version.value == 1
    assert version.is_global
    assert not version.is_hidden

    version.is_hidden = True
    assert version.value == 0x8001
    assert version.is_global
    assert version.is_hidden

    version.as_local()
    assert version.value == 0
    assert version.is_local
    assert not version.is_hidden


def test_remove_symbol(tmp_path: Path):
    elf = parse_elf("ELF/lib_symbol_versions.so")

    sym = cast(lief.ELF.Symbol, elf.get_symbol("puts"))

    version = cast(lief.ELF.SymbolVersion, sym.symbol_version)
    assert version is not None
    assert str(version) == "GLIBC_2.2.5(4)"
    version.as_global()

    output = tmp_path / "lib_symbol_versions.so"

    elf.write(output)
    check_layout(elf)

    new = lief.ELF.parse(output)
    assert new is not None
    symbol = cast(lief.ELF.Symbol, new.get_symbol("puts"))
    assert str(symbol.symbol_version) == "* Global *"


def test_remove_all_version(tmp_path: Path):
    elf = parse_elf("ELF/ELF64_x86-64_binary_all.bin")
    to_delete = set()
    for s in elf.symbols:
        version = s.symbol_version
        if version is None:
            continue
        aux = version.symbol_version_auxiliary
        aux_name = aux.name if aux is not None else None
        if (
            aux is None
            or not isinstance(aux_name, str)
            or not aux_name.startswith("GLIBC_")
        ):
            continue

        to_delete.add(aux.name)
        version.as_global()

    for req in elf.symbols_version_requirement:
        for version in to_delete:
            req.remove_aux_requirement(str(version))

    out = tmp_path / "out.elf"
    elf.write(out)

    new = lief.ELF.parse(out)
    assert new is not None
    check_layout(new)
    libc_start_main = new.get_symbol("__libc_start_main")
    assert libc_start_main is not None
    assert libc_start_main.symbol_version is not None  # type: ignore
    assert libc_start_main.symbol_version.symbol_version_auxiliary is None  # type: ignore
    assert new.find_version_requirement("libc.so.6") is None
    out.chmod(0o755)

    if is_linux() and is_x86_64():
        with Popen(
            [out.as_posix()],
            universal_newlines=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        ) as proc:
            assert proc.stdout is not None
            stdout = proc.stdout.read()
            proc.poll()
            assert "Hello World: 1" in stdout


@pytest.mark.thread_unsafe(reason="test_897.elf uses the fixed path /tmp/test")
def test_remove_req(tmp_path: Path):
    elf = parse_elf("ELF/test_897.elf")
    assert len(elf.symbols_version_requirement) == 2
    assert elf.symbols_version_requirement[0].name == "libm.so.6"
    assert elf.symbols_version_requirement[1].name == "libc.so.6"

    # GLIBC_2.2.5 is required from libm.so.6 and libc.so.6: the versions of the
    # symbols bound to libc.so.6 must be kept
    libc = elf.symbols_version_requirement[1]
    libc_versions = {aux.other: aux.name for aux in libc.get_auxiliary_symbols()}

    assert "GLIBC_2.2.5" in libc_versions.values()

    libc_symbols = {
        sym.name: libc_versions[sym.symbol_version.version]  # type: ignore
        for sym in elf.dynamic_symbols
        if sym.symbol_version is not None
        and sym.symbol_version.version in libc_versions
    }
    assert "GLIBC_2.2.5" in libc_symbols.values()

    assert elf.remove_version_requirement("libm.so.6")

    out = tmp_path / "out.elf"
    elf.write(out)

    new = lief.ELF.parse(out)
    assert new is not None

    assert new.find_version_requirement("libm.so.6") is None
    assert new.find_version_requirement("libc.so.6") is not None

    assert len(new.symbols_version_requirement) == 1

    for name, version in libc_symbols.items():
        assert isinstance(name, str)

        sym = new.get_dynamic_symbol(name)
        assert sym is not None

        assert sym.symbol_version is not None
        aux = sym.symbol_version.symbol_version_auxiliary
        assert aux is not None, name

        assert aux.name == version

    out.chmod(0o755)

    if is_linux() and is_x86_64():
        with Popen(
            [out.as_posix()],
            universal_newlines=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        ) as proc:
            assert proc.stdout is not None
            stdout = proc.stdout.read()
            proc.poll()
            assert "fun6!" in stdout


@pytest.mark.thread_unsafe(reason="test_897.elf uses the fixed path /tmp/test")
def test_remove_all_req(tmp_path: Path):
    elf = parse_elf("ELF/test_897.elf")

    assert len(elf.symbols_version_definition) == 0
    assert elf.remove_version_requirement("libm.so.6")
    assert elf.remove_version_requirement("libc.so.6")

    out = tmp_path / "out.elf"
    elf.write(out)

    # The glibc crashes on a DT_VERSYM without DT_VERNEED and DT_VERDEF
    new = lief.ELF.parse(out)
    assert new is not None

    assert len(new.symbols_version_requirement) == 0
    assert not new.has(lief.ELF.DynamicEntry.TAG.VERNEED)
    assert not new.has(lief.ELF.DynamicEntry.TAG.VERSYM)
    assert new.get_section(".gnu.version") is None

    check_layout(new)

    if is_linux() and is_x86_64():
        out.chmod(0o755)
        proc = subprocess.run(
            [out.as_posix()],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        )
        assert proc.returncode == 0
        assert "fun6!" in proc.stdout


def test_verdef_without_verdefnum(tmp_path: Path):
    """
    The number of definitions can be missing: it must not crash the builder
    """
    TAG = lief.ELF.DynamicEntry.TAG

    elf = parse_elf("ELF/ELF64_x86-64_library_libfreebl3.so")

    assert len(elf.symbols_version_definition) == 3
    elf.remove(TAG.VERDEFNUM)

    out = tmp_path / "libfreebl3.so"
    elf.write(out)

    new = parse_elf(out)

    assert new.has(TAG.VERDEF)
    assert not new.has(TAG.VERDEFNUM)


def test_verdef_without_dynstr(tmp_path: Path):
    TAG = lief.ELF.DynamicEntry.TAG

    elf = parse_elf("ELF/ELF64_x86-64_library_libfreebl3.so")
    names = [
        [aux.name for aux in definition.auxiliary_symbols]
        for definition in elf.symbols_version_definition
    ]
    assert len(names) == 3

    config = lief.ELF.Builder.config_t()
    config.dyn_str = False

    out = tmp_path / "libfreebl3.so"
    elf.write(out, config)

    new = parse_elf(out)
    assert names == [
        [aux.name for aux in definition.auxiliary_symbols]
        for definition in new.symbols_version_definition
    ]

    elf.remove(TAG.STRTAB)
    elf.write(out)

    new = parse_elf(out)
    assert new.has(TAG.VERDEF)
    assert not new.has(TAG.STRTAB)


@pytest.mark.private
def test_verneed_section_out_of_file(tmp_path: Path):
    """
    The offset of .gnu.version_r is after the end of the file
    """
    elf = parse_elf("private/ELF/verneed_offset.elf")

    out = tmp_path / "verneed_offset.elf"
    elf.write(out)

    assert parse_elf(out).required_glibc_version == (2, 2)


@pytest.mark.private
def test_verneed_vn_next_wrap_bounded():
    sample = get_sample("private/ELF/verneed_vn_next.elf")

    elf = lief.ELF.parse(sample)
    assert elf is not None
    assert len(elf.symbols_version_requirement) <= 2


@pytest.mark.private
def test_verneed_vna_next_wrap_bounded():
    sample = get_sample("private/ELF/verneed_vna_next.elf")

    elf = lief.ELF.parse(sample)
    assert elf is not None
    reqs = elf.symbols_version_requirement
    assert len(reqs) == 1
    assert len(reqs[0].get_auxiliary_symbols()) <= 2


@needs_linux
@pytest.mark.private
def test_verneed_next_wrap_no_oom():
    sample = Path(get_sample("private/ELF/verneed_combined.elf")).absolute()

    subprocess.check_call(
        [sys.executable, "-c", f'import lief; lief.parse(r"{sample}")'],
        timeout=60.0,
        preexec_fn=address_space_limiter(),
    )


@pytest.mark.private
def test_capped_verdef():
    sample = get_sample("private/ELF/verdef_num.elf")
    elf = lief.ELF.parse(sample)
    assert elf is not None
    assert len(elf.symbols_version_definition) == 1_000_000
