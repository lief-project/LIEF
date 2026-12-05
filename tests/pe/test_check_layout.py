import lief

from utils import parse_pe

CHARACTERISTICS = lief.PE.Header.CHARACTERISTICS
DLL_CHARACTERISTICS = lief.PE.OptionalHeader.DLL_CHARACTERISTICS


def test_appcontainer():
    pe = parse_pe("PE/PE64_x86-64_binary_HelloWorld.exe")
    pe.optional_header.add(DLL_CHARACTERISTICS.APPCONTAINER)
    ok, err = lief.PE.check_layout(pe)
    assert ok, err

    pe.header.add_characteristic(CHARACTERISTICS.RELOCS_STRIPPED)
    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "AppContainer with stripped relocations"


def test_stripped_relocations():
    x64 = parse_pe("PE/PE64_x86-64_binary_HelloWorld.exe")
    x64.header.add_characteristic(CHARACTERISTICS.RELOCS_STRIPPED)
    ok, err = lief.PE.check_layout(x64)
    assert ok, err

    arm64 = parse_pe("PE/SFAPE.dll")
    ok, err = lief.PE.check_layout(arm64)
    assert ok, err

    arm64.header.add_characteristic(CHARACTERISTICS.RELOCS_STRIPPED)
    ok, err = lief.PE.check_layout(arm64)
    assert not ok
    assert err == "Relocations can't be stripped for ARM64"


def test_section_without_raw_data():
    pe = parse_pe("PE/PE64_x86-64_binary_HelloWorld.exe")
    data = pe.get_section(".data")
    assert data is not None
    assert data.pointerto_raw_data > 0

    data.sizeof_raw_data = 0
    ok, err = lief.PE.check_layout(pe)
    assert ok, err


def test_section_overflow():
    pe = parse_pe("PE/PE64_x86-64_binary_HelloWorld.exe")
    data = pe.get_section(".data")
    assert data is not None

    data.pointerto_raw_data = 0xFFFFFE00
    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "Section overflow"
