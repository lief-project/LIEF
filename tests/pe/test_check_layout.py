import struct

import lief
import pytest

from utils import parse_pe

CHARACTERISTICS = lief.PE.Header.CHARACTERISTICS
DLL_CHARACTERISTICS = lief.PE.OptionalHeader.DLL_CHARACTERISTICS
IMAGE_GUARD = lief.PE.LoadConfiguration.IMAGE_GUARD
BASE_RELOCATION_TABLE = lief.PE.DataDirectory.TYPES.BASE_RELOCATION_TABLE
IAT = lief.PE.DataDirectory.TYPES.IAT
CHARACTERISTICS_SECTION = lief.PE.Section.CHARACTERISTICS
LAYOUT_MODE = lief.PE.LAYOUT_MODE


def _section(pe: lief.PE.Binary, name: str) -> lief.PE.Section:
    section = pe.get_section(name)
    assert section is not None
    return section


def _winapp_load_configuration() -> tuple[lief.PE.Binary, lief.PE.LoadConfiguration]:
    pe = parse_pe("PE/PE64_x86-64_binary_WinApp.exe")

    config = pe.load_configuration
    assert config is not None and config.has(IMAGE_GUARD.CF_FUNCTION_TABLE_PRESENT)

    return pe, config


def _sfape_load_configuration() -> tuple[lief.PE.Binary, lief.PE.LoadConfiguration]:
    pe = parse_pe("PE/SFAPE.dll")
    config = pe.load_configuration

    assert config is not None
    assert config.dynamic_value_reloctable_section == 7
    assert config.dynamic_value_reloctable_offset == 0x74
    return pe, config


def _hybrid_metadata(sample: str) -> tuple[lief.PE.Binary, lief.PE.CHPEMetadataARM64]:
    pe = parse_pe(sample)

    config = pe.load_configuration
    assert config is not None

    metadata = config.chpe_metadata
    assert isinstance(metadata, lief.PE.CHPEMetadataARM64)

    return pe, metadata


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


@pytest.mark.private
def test_no_sections():
    pe = parse_pe("private/PE/no_sections_0x200.exe")
    ok, err = lief.PE.check_layout(pe)
    assert ok, err

    pe = parse_pe("private/PE/no_sections_0x1000.exe")
    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "No sections"


@pytest.mark.private
def test_sizeof_headers():
    pe = parse_pe("private/PE/no_sections_0x200.exe")

    pe.optional_header.sizeof_headers = pe.optional_header.sizeof_image

    ok, err = lief.PE.check_layout(pe)
    assert not ok

    assert err == "Size of Headers must be smaller than the image size"


def test_architecture():
    pe = parse_pe("PE/PE64_x86-64_binary_HelloWorld.exe")
    pe.header.machine = lief.PE.Header.MACHINE_TYPES.IA64
    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "Invalid Architecture"


@pytest.mark.private
def test_truncated_nt_headers():
    pe = parse_pe("private/PE/no_sections_0x200_0x148.exe")
    pe.optional_header.sizeof_headers = 0x148

    ok, err = lief.PE.check_layout(pe)
    assert ok, err

    pe = parse_pe("private/PE/no_sections_0x200_0x144.exe")
    pe.optional_header.sizeof_headers = 0x144

    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "The NT headers are beyond the file size"


@pytest.mark.private
def test_section_table():
    pe = parse_pe("private/PE/no_sections_0x200_0x400.exe")

    pe.header.numberof_sections = 50

    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "The section table is beyond the file size"

    pe = parse_pe("private/PE/no_sections_0x200_0x2000.exe")

    pe.header.numberof_sections = 50
    pe.optional_header.sizeof_image = 0x800

    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "The section table is beyond the image size"


@pytest.mark.private
def test_low_alignment():
    pe = parse_pe("private/PE/no_sections_0x200_0x2000.exe")

    pe.header.machine = lief.PE.Header.MACHINE_TYPES.ARMNT
    pe.optional_header.add(DLL_CHARACTERISTICS.DYNAMIC_BASE)
    pe.optional_header.add(DLL_CHARACTERISTICS.NX_COMPAT)

    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "Section alignment must be at least a page for ARMNT"


@pytest.mark.private
def test_e_lfanew_beyond_section_alignment():
    # Intel driver of Windows build 29716 whose sections are aligned on 0x80
    # bytes: the NT headers (DOS.e_lfanew = 0xf8) and the section table end
    # beyond the section alignment
    pe = parse_pe("private/PE/E1G6032E.sys")
    assert pe.dos_header.addressof_new_exeheader == 0xF8
    assert pe.optional_header.section_alignment == 0x80

    ok, err = lief.PE.check_layout(pe, hvci=False)
    assert ok, err

    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "Section alignment must be at least a page with HVCI: 0x80"


def test_tls_in_code_section():
    # The x86 images whose `.rdata` is merged into `.text` (e.g.
    # SysWOW64/fstx.dll) have the TLS directory in a code section
    pe = parse_pe("PE/tls_callbacks.exe")
    tls_dir = pe.data_directory(lief.PE.DataDirectory.TYPES.TLS_TABLE)
    assert tls_dir is not None

    section = tls_dir.section
    assert section is not None

    assert section.name == ".data"

    section.characteristics &= ~int(CHARACTERISTICS_SECTION.CNT_INITIALIZED_DATA)
    section.characteristics |= int(
        CHARACTERISTICS_SECTION.CNT_CODE | CHARACTERISTICS_SECTION.MEM_EXECUTE
    )

    ok, err = lief.PE.check_layout(pe)
    assert ok, err

    section.characteristics &= ~int(CHARACTERISTICS_SECTION.MEM_READ)
    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "Missing MEM_READ for TLS section: '.data'"


def test_relocation_block_size():
    pe = parse_pe("PE/PE64_x86-64_binary_HelloWorld.exe")

    relocation_dir = pe.data_directory(BASE_RELOCATION_TABLE)
    assert relocation_dir is not None

    block = pe.relocations[0]
    assert block.block_size % 4 == 0

    block.add_entry(lief.PE.RelocationEntry(0, lief.PE.RelocationEntry.BASE_TYPES.ABS))
    block.block_size += 2
    relocation_dir.size += 2

    ok, err = lief.PE.check_layout(pe)
    assert ok, err

    block.block_size += 1
    relocation_dir.size += 1

    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "Relocation block 0x2000 is not correctly aligned"


def test_relocation_dir_size():
    pe = parse_pe("PE/PE64_x86-64_binary_HelloWorld.exe")

    relocation_dir = pe.data_directory(BASE_RELOCATION_TABLE)
    assert relocation_dir is not None

    size = relocation_dir.size

    relocation_dir.size = size + 8
    ok, err = lief.PE.check_layout(pe)
    assert ok, err

    relocation_dir.size = size + 12
    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "Size mismatch. DataDirectory=0x0028, Computed=0x001c"


def test_mandatory_relocations():
    x64 = parse_pe("PE/PE64_x86-64_binary_WinApp.exe")
    x64.relocations[1].virtual_address = x64.relocations[0].virtual_address

    ok, err = lief.PE.check_layout(x64)
    assert ok, err

    x64.optional_header.add(DLL_CHARACTERISTICS.APPCONTAINER)

    ok, err = lief.PE.check_layout(x64)
    assert not ok
    assert err == "Relocation block 0xa000 is not sorted"

    arm64 = parse_pe("PE/SFAPE.dll")
    arm64.relocations[1].virtual_address = arm64.relocations[0].virtual_address

    ok, err = lief.PE.check_layout(arm64)
    assert not ok
    assert err == "Relocation block 0xa000 is not sorted"

    arm64 = parse_pe("PE/SFAPE.dll")
    last_page = arm64.optional_header.sizeof_image - 0x1000
    arm64.relocations[1].virtual_address = last_page + 4

    ok, err = lief.PE.check_layout(arm64)
    assert not ok
    assert err == "Relocation block 0x10004 is beyond the image size"


def test_mandatory_relocation_dir():
    arm64 = parse_pe("PE/SFAPE.dll")
    relocation_dir = arm64.data_directory(BASE_RELOCATION_TABLE)
    assert relocation_dir is not None

    rva = relocation_dir.rva

    relocation_dir.rva = 0
    ok, err = lief.PE.check_layout(arm64)
    assert not ok
    assert err == "Inconsistent relocation data directory: RVA=0x0, Size=0x74"

    relocation_dir.rva = arm64.optional_header.sizeof_image - 0x10
    ok, err = lief.PE.check_layout(arm64)
    assert not ok
    assert err == "Relocation data directory is beyond the image size"

    relocation_dir.rva = rva
    arm64.dos_header.addressof_new_exeheader += 4
    ok, err = lief.PE.check_layout(arm64)
    assert not ok
    assert err == (
        "OptionalHeader.imagebase can't be relocated: its offset (0x12c) is not aligned"
    )

    x64 = parse_pe("PE/PE64_x86-64_binary_WinApp.exe")
    x64.dos_header.addressof_new_exeheader += 4
    ok, err = lief.PE.check_layout(x64)
    assert ok, err


def test_dynamic_relocation_section():
    pe = parse_pe("PE/SFAPE.dll")
    config = pe.load_configuration
    assert config is not None

    assert config.dynamic_value_reloctable_section == len(pe.sections)

    config.dynamic_value_reloctable_section = len(pe.sections) + 1

    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "Dynamic value relocation table: section #8 does not exist"


def test_guard_cf_functions():
    pe, config = _winapp_load_configuration()

    config.guard_cf_functions[1].rva = config.guard_cf_functions[0].rva - 1

    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "Guard CF function table is not sorted: 0x100f follows 0x1010"

    pe.optional_header.remove(DLL_CHARACTERISTICS.DYNAMIC_BASE)
    ok, err = lief.PE.check_layout(pe)
    assert ok, err

    pe, config = _winapp_load_configuration()
    config.guard_cf_functions[-1].rva = pe.optional_header.sizeof_image
    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "Guard CF function 0x30000 is beyond the image size"

    assert config.guard_flags is not None
    config.guard_flags &= ~int(IMAGE_GUARD.CF_FUNCTION_TABLE_PRESENT)
    ok, err = lief.PE.check_layout(pe)
    assert ok, err


def test_guard_cf_function_table():
    pe, config = _winapp_load_configuration()
    config.guard_cf_function_count = 0
    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "Guard CF function table is empty"

    pe, config = _winapp_load_configuration()
    config.guard_cf_function_count = 0x40000000
    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "Guard CF function table has too many entries: 1073741824"

    pe, config = _winapp_load_configuration()
    config.guard_cf_function_table = pe.imagebase - 0x1000
    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "Guard CF function table is below the image base: 0x13ffff000"

    pe, config = _winapp_load_configuration()
    config.guard_cf_function_table = pe.imagebase + pe.optional_header.sizeof_image
    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "Guard CF function table is beyond the image size: 0x140030000"


def test_guard_address_taken_iat_entry_table():
    pe, config = _winapp_load_configuration()
    assert config.guard_flags is not None
    config.guard_flags |= int(IMAGE_GUARD.CF_EXPORT_SUPPRESSION_INFO_PRESENT)
    ok, err = lief.PE.check_layout(pe)
    assert ok, err

    config.guard_address_taken_iat_entry_table = config.guard_cf_function_table
    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "Guard address taken IAT entry table is empty"


def test_dynamic_relocation_table():
    pe, config = _sfape_load_configuration()

    config.dynamic_value_reloctable_offset = 0xFFC
    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == (
        "Dynamic value relocation table is beyond the image size: RVA=0x10ffc"
    )

    pe, _config = _sfape_load_configuration()
    section = pe.sections[6]
    content = bytearray(section.content)
    struct.pack_into("<I", content, 0x74 + 4, pe.optional_header.sizeof_image)
    section.content = memoryview(content)

    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == (
        "Dynamic value relocation table ends after the image: RVA=0x10074, Size=0x11000"
    )


def test_up_system_only():
    x64 = parse_pe("PE/PE64_x86-64_binary_HelloWorld.exe")
    x64.header.add_characteristic(CHARACTERISTICS.UP_SYSTEM_ONLY)

    ok, err = lief.PE.check_layout(x64)
    assert ok, err

    for sample in (
        "PE/SFAPE.dll",
        "PE/win11_arm64ec_Windows_AI_MachineLearning_x64.dll",
    ):
        pe = parse_pe(sample)
        ok, err = lief.PE.check_layout(pe)
        assert ok, err

        pe.header.add_characteristic(CHARACTERISTICS.UP_SYSTEM_ONLY)

        ok, err = lief.PE.check_layout(pe)
        assert not ok
        assert err == "UP_SYSTEM_ONLY is not supported on ARM64"


def test_arm64_relocation_blocks():
    x64 = parse_pe("PE/PE64_x86-64_binary_WinApp.exe")
    x64.optional_header.add(DLL_CHARACTERISTICS.APPCONTAINER)
    x64.relocations[1].virtual_address += 4
    ok, err = lief.PE.check_layout(x64)
    assert ok, err

    arm64 = parse_pe("PE/SFAPE.dll")
    arm64.relocations[1].virtual_address += 4
    ok, err = lief.PE.check_layout(arm64)
    assert not ok
    assert err == "Relocation block 0xd004 is not aligned on a page"

    arm64 = parse_pe("PE/SFAPE.dll")
    relocation_dir = arm64.data_directory(BASE_RELOCATION_TABLE)
    assert relocation_dir is not None

    trailer = lief.PE.Relocation()
    trailer.virtual_address = 0xF000
    trailer.block_size = 8
    arm64.add_relocation(trailer)
    relocation_dir.size += 8
    ok, err = lief.PE.check_layout(arm64)
    assert ok, err

    last = lief.PE.Relocation()
    last.virtual_address = 0x10000
    last.block_size = 10
    last.add_entry(lief.PE.RelocationEntry(0, lief.PE.RelocationEntry.BASE_TYPES.ABS))
    arm64.add_relocation(last)
    relocation_dir.size += 10
    ok, err = lief.PE.check_layout(arm64)
    assert not ok
    assert err == "Relocation block 0xf000 is empty"


def test_hybrid_metadata():
    arm64ec = "PE/win11_arm64ec_Windows_AI_MachineLearning_x64.dll"

    pe, metadata = _hybrid_metadata(arm64ec)
    ok, err = lief.PE.check_layout(pe)
    assert ok, err

    metadata.code_map_count = 0
    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "Hybrid metadata: invalid code map count: 0"

    pe, metadata = _hybrid_metadata(arm64ec)
    metadata.code_map = pe.optional_header.sizeof_image
    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "Hybrid metadata: the code map is beyond the image size"

    pe, metadata = _hybrid_metadata(arm64ec)
    metadata.alternate_entry_point = pe.optional_header.sizeof_image
    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == (
        "Hybrid metadata: the alternate entry point is beyond the image size"
    )


def test_hybrid_code_ranges():
    arm64ec = "PE/win11_arm64ec_Windows_AI_MachineLearning_x64.dll"

    pe, metadata = _hybrid_metadata(arm64ec)
    assert [r.type for r in metadata.code_ranges] == [
        lief.PE.CHPEMetadataARM64.range_entry_t.TYPE.ARM64,
        lief.PE.CHPEMetadataARM64.range_entry_t.TYPE.ARM64EC,
        lief.PE.CHPEMetadataARM64.range_entry_t.TYPE.AMD64,
    ]

    metadata.code_ranges[1].length = 0
    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "Hybrid metadata: the code range 0x3000 is empty"

    pe, metadata = _hybrid_metadata(arm64ec)
    metadata.code_ranges[2].length = pe.optional_header.sizeof_image
    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == ("Hybrid metadata: the code range 0x105000 is beyond the image size")

    pe, metadata = _hybrid_metadata(arm64ec)
    metadata.code_ranges[2].start_offset = metadata.code_ranges[1].start_offset
    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "Hybrid metadata: the code range 0x3000 is not sorted"

    arm64x = "PE/win11_arm64x_api-ms-win-security-base-l1-1-0.dll"
    pe, metadata = _hybrid_metadata(arm64x)
    metadata.code_ranges[1].start_offset = metadata.code_ranges[0].start_offset
    ok, err = lief.PE.check_layout(pe)
    assert ok, err


def test_data_only_image():
    arm64 = parse_pe("PE/SFAPE.dll")

    relocation_dir = arm64.data_directory(BASE_RELOCATION_TABLE)
    assert relocation_dir is not None

    arm64.remove_all_relocations()
    relocation_dir.rva = 0
    relocation_dir.size = 0

    arm64.dos_header.addressof_new_exeheader += 4

    ok, err = lief.PE.check_layout(arm64)
    assert not ok
    assert err == (
        "OptionalHeader.imagebase can't be relocated: its offset (0x12c) is not aligned"
    )

    for section in arm64.sections:
        section.characteristics &= ~int(lief.PE.Section.CHARACTERISTICS.MEM_EXECUTE)

    ok, err = lief.PE.check_layout(arm64)
    assert ok, err


def test_arm64_imagebase():
    arm64 = parse_pe("PE/SFAPE.dll")

    arm64.optional_header.imagebase = 0xFFFF0000
    ok, err = lief.PE.check_layout(arm64)
    assert not ok
    assert err == "Image base must be at least 4 GiB on ARM64: 0xffff0000"

    x64 = parse_pe("PE/PE64_x86-64_binary_HelloWorld.exe")
    x64.optional_header.add(DLL_CHARACTERISTICS.APPCONTAINER)
    x64.optional_header.imagebase = 0xFFFF0000
    _, err = lief.PE.check_layout(x64)
    assert not err.startswith("Image base")


@pytest.mark.private
def test_non_utf8_section_name():
    pe = parse_pe("private/PE/check_layout_non_utf8_section_name.pe")
    section = pe.sections[1]
    assert section.name == b"\xff\xfe\xfd\xfc"
    section.characteristics &= ~int(lief.PE.Section.CHARACTERISTICS.MEM_READ)

    # Only the user-mode loader requires the IAT slots to be readable
    ok, err = lief.PE.check_layout(pe, mode=LAYOUT_MODE.USER)
    assert not ok
    assert (
        "ataport.SYS:AtaPortCopyMemory IAT: 0x00004010 -- Missing MEM_READ in the "
        "pointed section ('\\xff\\xfe\\xfd\\xfc')"
    ) in err


@pytest.mark.parametrize(
    "sample", ["PE/PE64_x86-64_atapi.sys", "PE/winsetupmon.sys", "PE/netio.sys"]
)
def test_driver_layout(sample: str):
    pe = parse_pe(sample)
    assert pe.is_kernel_driver

    ok, err = lief.PE.check_layout(pe)
    assert ok, err


def test_driver_iat_slots():
    pe = parse_pe("PE/PE64_x86-64_atapi.sys")
    iat_dir = pe.data_directory(IAT)
    assert iat_dir is not None

    assert pe.imports[0].entries[-1].iat_address == 0x40C0
    iat_dir.size = 0xC0

    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == (
        "ataport.SYS:AtaPortRequestCallback IAT slot 0x000040c0 is outside the "
        "IAT directory [0x00004000, 0x000040c0)"
    )

    iat_dir.size = 0xD0
    iat_dir.rva = pe.optional_header.sizeof_image - 0x10
    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "IAT directory is beyond the image size: RVA=0x8ff0, Size=0xd0"


def test_user_mode_iat_slots():
    # The user-mode loader requires the IAT slots outside of the IAT directory
    # to be writable
    pe = parse_pe("PE/PE64_x86-64_atapi.sys")
    iat_dir = pe.data_directory(IAT)
    assert iat_dir is not None
    iat_dir.size = 0xC0

    ok, err = lief.PE.check_layout(pe, mode=LAYOUT_MODE.USER)
    assert not ok
    assert "Missing MEM_WRITE" in err


def test_driver_without_iat_directory():
    pe = parse_pe("PE/PE64_x86-64_atapi.sys")
    iat_dir = pe.data_directory(IAT)
    assert iat_dir is not None

    iat_dir.rva = 0
    iat_dir.size = 0

    # The kernel makes the address table of each import writable
    ok, err = lief.PE.check_layout(pe)
    assert ok, err

    _section(pe, ".rdata").characteristics |= int(CHARACTERISTICS_SECTION.MEM_EXECUTE)
    ok, err = lief.PE.check_layout(pe, hvci=False)
    assert ok, err

    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == (
        "ataport.SYS:AtaPortCopyMemory IAT slot 0x00004010 is in the executable "
        "section '.rdata'"
    )

    # The user-mode loader requires the IAT directory
    ok, err = lief.PE.check_layout(pe, mode=LAYOUT_MODE.USER)
    assert not ok
    assert err == "IAT directory is not set"


def test_driver_hvci_alignment():
    pe = parse_pe("PE/PE64_x86-64_atapi.sys")
    pe.optional_header.section_alignment = 0x200

    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "Section alignment must be at least a page with HVCI: 0x200"

    # The size of the sections no longer matches SizeOfImage
    ok, err = lief.PE.check_layout(pe, hvci=False)
    assert not ok
    assert err == "Section size mismatch"


@pytest.mark.private
def test_x86_driver_hvci():
    # A driver for x86 (PE32) whose section alignment is 0x200
    pe = parse_pe("private/PE/driver_x86_low_alignment.sys")
    assert pe.header.machine == lief.PE.Header.MACHINE_TYPES.I386
    assert pe.optional_header.section_alignment == 0x200
    assert pe.is_kernel_driver

    # HVCI doesn't exist on x86
    ok, err = lief.PE.check_layout(pe)
    assert ok, err


def test_driver_hvci_writable_code():
    pe = parse_pe("PE/PE64_x86-64_atapi.sys")

    init = _section(pe, "INIT")
    assert init.has_characteristic(CHARACTERISTICS_SECTION.MEM_WRITE)
    assert init.has_characteristic(CHARACTERISTICS_SECTION.MEM_EXECUTE)
    assert init.has_characteristic(CHARACTERISTICS_SECTION.MEM_DISCARDABLE)

    _section(pe, ".text").characteristics |= int(CHARACTERISTICS_SECTION.MEM_WRITE)

    ok, err = lief.PE.check_layout(pe, hvci=False)
    assert ok, err

    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "Section '.text' is both writable and executable"

    # The rules of HVCI only apply to the kernel drivers
    ok, err = lief.PE.check_layout(pe, mode=LAYOUT_MODE.USER)
    assert ok, err


def test_user_mode_executable_iat():
    # The IAT of this executable is in a section that the kernel can't make
    # writable with HVCI
    pe = parse_pe("PE/PE64_x86-64_binary_HelloWorld.exe")
    _section(pe, ".rdata").characteristics |= int(CHARACTERISTICS_SECTION.MEM_EXECUTE)
    assert not pe.is_kernel_driver

    ok, err = lief.PE.check_layout(pe)
    assert ok, err

    # The rules of the kernel only apply to a user-mode image on request
    ok, err = lief.PE.check_layout(pe, mode=LAYOUT_MODE.KERNEL)
    assert not ok
    assert err == "The IAT directory is in the executable section '.rdata'"

    ok, err = lief.PE.check_layout(pe, mode=LAYOUT_MODE.KERNEL, hvci=False)
    assert ok, err


def test_driver_hvci_code_raw_size():
    pe = parse_pe("PE/PE64_x86-64_atapi.sys")

    text = _section(pe, ".text")
    assert text.virtual_size == 0x2BE4
    text.sizeof_raw_data = 0x1C00

    ok, err = lief.PE.check_layout(pe, hvci=False)
    assert ok, err

    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == (
        "Executable section '.text' has more pages in memory than in the file: "
        "SizeOfRawData=0x1c00, VirtualSize=0x2be4"
    )

    pe = parse_pe("PE/PE64_x86-64_atapi.sys")
    init = _section(pe, "INIT")
    init.sizeof_raw_data = 0

    ok, err = lief.PE.check_layout(pe)
    assert ok, err

    init.characteristics &= ~int(
        CHARACTERISTICS_SECTION.MEM_WRITE | CHARACTERISTICS_SECTION.MEM_DISCARDABLE
    )
    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == (
        "Executable section 'INIT' has more pages in memory than in the file: "
        "SizeOfRawData=0x0, VirtualSize=0x42a"
    )


def test_driver_hvci_executable_iat():
    pe = parse_pe("PE/PE64_x86-64_atapi.sys")
    _section(pe, ".rdata").characteristics |= int(CHARACTERISTICS_SECTION.MEM_EXECUTE)

    ok, err = lief.PE.check_layout(pe, hvci=False)
    assert ok, err

    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == "The IAT directory is in the executable section '.rdata'"


def test_driver_hvci_load_configuration():
    pe = parse_pe("PE/winsetupmon.sys")
    config = pe.load_configuration
    assert config is not None

    text = _section(pe, ".text")
    config.guard_cf_dispatch_function_pointer = pe.imagebase + text.virtual_address

    ok, err = lief.PE.check_layout(pe, hvci=False)
    assert ok, err

    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert err == (
        "Guard CF dispatch function pointer is in the executable section '.text'"
    )


@pytest.mark.private
def test_driver_non_utf8_section_name():
    # See test_non_utf8_section_name()
    pe = parse_pe("private/PE/check_layout_non_utf8_section_name.pe")
    pe.sections[1].characteristics |= int(CHARACTERISTICS_SECTION.MEM_EXECUTE)

    ok, err = lief.PE.check_layout(pe)
    assert not ok
    assert (
        err == "The IAT directory is in the executable section '\\xff\\xfe\\xfd\\xfc'"
    )
