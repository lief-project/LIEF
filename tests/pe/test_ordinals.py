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
