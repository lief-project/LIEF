import hashlib
from pathlib import Path
from typing import cast

import lief
import pytest

from utils import get_sample, parse_pe


@pytest.mark.parametrize(
    "test_exe",
    [
        "PE/PE32_x86_binary_HelloWorld.exe",
        "PE/PE64_x86-64_binary_HelloWorld.exe",
    ],
)
def test_add_ordinal(tmp_path: Path, test_exe: str):
    lib_name = "LIEF_UNITTEST.dll"
    ordinal_val = 42
    orig_path = get_sample(test_exe)
    new_path = tmp_path / "add_ordinal.exe"

    binary = lief.PE.parse(orig_path)
    assert binary is not None
    pe_type = binary.optional_header.magic
    ordinal_mask = 0x1 << 63  # PE32+, aka 64-bit PE
    if pe_type == lief.PE.PE_TYPE.PE32:
        ordinal_mask = 0x1 << 31  # PE32, aka 32-bit PE
    test_lib = binary.add_import(lib_name)
    ord_data = ordinal_val | ordinal_mask
    new_entry = lief.PE.ImportEntry(data=ord_data, type=pe_type)
    test_lib.add_entry(entry=new_entry)

    config = lief.PE.Builder.config_t()
    config.imports = True
    binary.write(new_path, config)

    new_binary = lief.PE.parse(new_path)
    assert new_binary is not None
    assert new_binary.has_import(lib_name)
    new_lib = binary.get_import(lib_name)
    assert new_lib is not None
    first_ord = next(iter([e for e in new_lib.entries if e.is_ordinal]))
    assert first_ord is not None
    assert first_ord.ordinal == ordinal_val


def test_resolve_ordinal():
    pe = parse_pe("PE/PE64_x86-64_binary_mfc-application.exe")
    imp = pe.get_import("OLEAUT32.dll")
    assert imp is not None
    new_imp = cast(lief.PE.Import, lief.PE.resolve_ordinals(imp))
    assert new_imp.entries[0].name == "SysAllocString"
    assert new_imp.entries[1].name == "VariantClear"


def test_partially_resolve_wordpad_imports():
    pe = parse_pe("PE/PE64_x86-64_binary_wordpad.exe")

    shlwapi = pe.get_import("SHLWAPI.dll")
    assert shlwapi is not None

    def symbols(imp: lief.PE.Import) -> list[int | str | bytes]:
        return [
            entry.ordinal if entry.is_ordinal else entry.name for entry in imp.entries
        ]

    original = symbols(shlwapi)
    assert [symbol for symbol in original if isinstance(symbol, int)] == [158, 628, 231]

    # WordPad mixes named imports with ordinals missing from the lookup table.
    assert isinstance(lief.PE.resolve_ordinals(shlwapi, strict=True), lief.lief_errors)

    resolved = lief.PE.resolve_ordinals(shlwapi)
    assert isinstance(resolved, lief.PE.Import)
    assert symbols(resolved) == [
        "StrCmpICW" if symbol == 158 else symbol for symbol in original
    ]
    assert symbols(shlwapi) == original


@pytest.mark.parametrize(
    ("dll", "bits", "count", "expected_sha256"),
    [
        # Microsoft Visual C++ 2010 SP1, file version 10.0.40219.1
        (
            "msvcr100.dll",
            32,
            1621,
            "853489726424fd825c3baa7502cd89a3812d6541a9b235a61bc677d97fa10d43",
        ),
        # Microsoft Visual C++ 2012, file version 11.0.51106.1
        (
            "msvcp110.dll",
            64,
            1591,
            "3fc834fad3ca8c4f3896a0d92e4b887e4f376dde9d50ac251347c25f6f443580",
        ),
        (
            "msvcr110.dll",
            32,
            1710,
            "4a4790fccf361dd80373ca2f00dc1c1199de96525c43b5e4aa688f6b3de11c06",
        ),
        # Microsoft Visual C++ 2013, file version 12.0.40664.0
        (
            "msvcp120.dll",
            64,
            1569,
            "aa465e0edbe4043830e230984fcaaf83bbb3ce8e5c4f626a5a722da178b517f1",
        ),
        (
            "msvcr120.dll",
            32,
            1966,
            "259bd7940f922b5b58899fde3af90d36382222e3728c2e508627a318e34bfb26",
        ),
    ],
    ids=[
        "vc100-crt-x86",
        "vc110-stl-x64",
        "vc110-crt-x86",
        "vc120-stl-x64",
        "vc120-crt-x86",
    ],
)
def test_visual_cpp_runtime_exports(
    dll: str, bits: int, count: int, expected_sha256: str
):
    imports = lief.PE.Import(dll)

    pe_type = lief.PE.PE_TYPE.PE32 if bits == 32 else lief.PE.PE_TYPE.PE32_PLUS

    ordinal_flag = 1 << (bits - 1)
    for ordinal in range(1, count + 1):
        imports.add_entry(lief.PE.ImportEntry(ordinal_flag | ordinal, pe_type))

    resolved = lief.PE.resolve_ordinals(imports, strict=True)
    assert isinstance(resolved, lief.PE.Import)

    names = []
    for entry in resolved.entries:
        assert not entry.is_ordinal
        name = entry.name
        assert isinstance(name, str)
        names.append(name)

    assert (
        hashlib.sha256("\0".join(names).encode("ascii")).hexdigest() == expected_sha256
    )
