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
