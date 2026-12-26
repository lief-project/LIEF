import lief
import pytest

from utils import parse_pe

CHARACTERISTICS = lief.PE.Section.CHARACTERISTICS
SUBSYSTEM = lief.PE.OptionalHeader.SUBSYSTEM


@pytest.mark.parametrize(
    "sample",
    [
        "PE/PE64_x86-64_atapi.sys",
        "PE/netio.sys",
        "PE/winsetupmon.sys",
        "PE/ntoskrnl.exe",
    ],
)
def test_drivers(sample: str):
    assert parse_pe(sample).is_kernel_driver


@pytest.mark.parametrize(
    "sample",
    [
        "PE/PE64_x86-64_binary_HelloWorld.exe",
        "PE/PE64_x86-64_binary_WinApp.exe",
        "PE/SFAPE.dll",
    ],
)
def test_user_mode(sample: str):
    assert not parse_pe(sample).is_kernel_driver


def test_native_user_mode():
    pe = parse_pe("PE/PE64_x86-64_binary_HelloWorld.exe")
    pe.optional_header.subsystem = SUBSYSTEM.NATIVE
    assert not pe.is_kernel_driver


@pytest.mark.parametrize(
    "subsystem",
    [
        SUBSYSTEM.WINDOWS_CUI,
        SUBSYSTEM.EFI_BOOT_SERVICE_DRIVER,
        SUBSYSTEM.WINDOWS_BOOT_APPLICATION,
    ],
)
def test_subsystem(subsystem: lief.PE.OptionalHeader.SUBSYSTEM):
    pe = parse_pe("PE/PE64_x86-64_atapi.sys")
    pe.optional_header.subsystem = subsystem
    assert not pe.is_kernel_driver


@pytest.mark.parametrize(
    "module", ["ntdll.dll", "KERNEL32.dll", "api-ms-win-core-file-l1-1-0.dll"]
)
def test_user_mode_import(module: str):
    pe = parse_pe("PE/PE64_x86-64_atapi.sys")
    pe.add_import(module)
    assert not pe.is_kernel_driver


def test_kernel_mode_import():
    pe = parse_pe("PE/PE64_x86-64_atapi.sys")
    for section in pe.sections:
        section.characteristics &= ~int(
            CHARACTERISTICS.MEM_NOT_PAGED | CHARACTERISTICS.MEM_DISCARDABLE
        )

    # The import of the port driver is enough, as for a storage driver
    assert pe.remove_import("NTOSKRNL.exe")
    assert pe.is_kernel_driver

    assert pe.remove_import("ataport.SYS")
    pe.add_import("HAL.dll")
    assert pe.is_kernel_driver

    pe.remove_all_imports()
    pe.add_import("ntoskrnl.exe")
    assert pe.is_kernel_driver

    # A module that is neither a user-mode nor a kernel-mode module
    pe.remove_all_imports()
    pe.add_import("unknown.dll")
    assert not pe.is_kernel_driver


def test_without_imports():
    # e.g. a packed driver or a kernel-mode DLL that imports nothing
    pe = parse_pe("PE/PE64_x86-64_atapi.sys")
    pe.remove_all_imports()
    assert pe.is_kernel_driver

    for section in pe.sections:
        section.characteristics &= ~int(CHARACTERISTICS.MEM_NOT_PAGED)
    assert pe.is_kernel_driver

    init = pe.get_section("INIT")
    assert init is not None
    init.characteristics &= ~int(CHARACTERISTICS.MEM_DISCARDABLE)
    assert not pe.is_kernel_driver

    pe.optional_header.add(lief.PE.OptionalHeader.DLL_CHARACTERISTICS.WDM_DRIVER)
    assert pe.is_kernel_driver

    pe.optional_header.remove(lief.PE.OptionalHeader.DLL_CHARACTERISTICS.WDM_DRIVER)
    init.name = "PAGEINIT"
    assert pe.is_kernel_driver

    # Like a keyboard layout (kbd*.dll)
    init.name = "INIT"
    assert not pe.is_kernel_driver
