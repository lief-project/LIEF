import subprocess
import sys
from pathlib import Path

import lief
import pytest

from utils import check_layout, get_sample, needs_linux, parse_elf


@pytest.mark.slow
def test_chrome_arm64(tmp_path: Path):
    chrome_sample = Path(get_sample("ELF/libmonochrome-arm64.so"))
    chrome = lief.ELF.parse(chrome_sample)
    assert chrome is not None
    assert chrome.has(lief.ELF.DynamicEntry.TAG.AARCH64_BTI_PLT)

    packed_relocs = [r for r in chrome.dynamic_relocations if r.is_android_packed]
    assert len(packed_relocs) == 145599

    assert packed_relocs[0].address == 0x6426910
    assert packed_relocs[0].addend == 0x6426910
    assert packed_relocs[0].type == lief.ELF.Relocation.TYPE.AARCH64_RELATIVE

    assert packed_relocs[145576].address == 0x65E3598
    assert packed_relocs[145576].addend == 0
    assert packed_relocs[145576].symbol is not None
    assert packed_relocs[145576].symbol.name == "memfd_create"
    assert packed_relocs[145576].type == lief.ELF.Relocation.TYPE.AARCH64_GLOB_DAT

    assert packed_relocs[145598].address == 0x6646A48
    assert packed_relocs[145598].addend == 0
    assert packed_relocs[145598].symbol is not None
    assert packed_relocs[145598].symbol.name == "ioctl"
    assert packed_relocs[145598].type == lief.ELF.Relocation.TYPE.AARCH64_ABS64

    assert chrome.get_relocated_dynamic_array(lief.ELF.DynamicEntry.TAG.INIT_ARRAY) == [
        0x31D6534,
        0x31D6B14,
        0x21CDCC8,
        0x42544C0,
    ]
    assert chrome.get_relocated_dynamic_array(lief.ELF.DynamicEntry.TAG.FINI_ARRAY) == [
        0x31871A8,
        0x3187190,
    ]

    out_simple = tmp_path / "chrome_simple.so"
    chrome.write(out_simple)
    check_layout(out_simple)
    original_size = chrome_sample.stat().st_size
    new_size = out_simple.stat().st_size
    assert new_size <= original_size

    new = lief.ELF.parse(out_simple)
    assert new is not None

    new_packed_relocs = [r for r in new.dynamic_relocations if r.is_android_packed]
    assert len(new_packed_relocs) == 145599

    assert new_packed_relocs[0].address == 0x6426910
    assert new_packed_relocs[0].addend == 0x6426910
    assert new_packed_relocs[0].type == lief.ELF.Relocation.TYPE.AARCH64_RELATIVE

    assert new_packed_relocs[145576].address == 0x65E3598
    assert new_packed_relocs[145576].addend == 0
    assert new_packed_relocs[145576].symbol is not None
    assert new_packed_relocs[145576].symbol.name == "memfd_create"
    assert new_packed_relocs[145576].type == lief.ELF.Relocation.TYPE.AARCH64_GLOB_DAT

    assert new_packed_relocs[145598].address == 0x6646A48
    assert new_packed_relocs[145598].addend == 0
    assert new_packed_relocs[145598].symbol is not None
    assert new_packed_relocs[145598].symbol.name == "ioctl"
    assert new_packed_relocs[145598].type == lief.ELF.Relocation.TYPE.AARCH64_ABS64

    chrome_mod = lief.ELF.parse(chrome_sample)
    assert chrome_mod is not None
    chrome_mod_out = tmp_path / "chrome_mod.so"
    config = lief.ELF.Builder.config_t()
    config.force_relocate = True
    chrome_mod.write(chrome_mod_out, config)
    assert abs(chrome_mod_out.stat().st_size - original_size) < 0x5CF000

    chrome_mod = lief.ELF.parse(chrome_mod_out)
    assert chrome_mod is not None
    check_layout(chrome_mod)

    mod_packed_relocs = [
        r for r in chrome_mod.dynamic_relocations if r.is_android_packed
    ]
    assert len(mod_packed_relocs) == 145599

    assert mod_packed_relocs[0].address == 0x6426910 + 0x4000
    assert mod_packed_relocs[0].addend == 0x6426910 + 0x4000
    assert mod_packed_relocs[0].type == lief.ELF.Relocation.TYPE.AARCH64_RELATIVE

    assert mod_packed_relocs[145576].address == 0x65E3598 + 0x4000
    assert mod_packed_relocs[145576].addend == 0
    assert mod_packed_relocs[145576].symbol is not None
    assert mod_packed_relocs[145576].symbol.name == "memfd_create"
    assert mod_packed_relocs[145576].type == lief.ELF.Relocation.TYPE.AARCH64_GLOB_DAT

    assert mod_packed_relocs[145598].address == 0x6646A48 + 0x4000
    assert mod_packed_relocs[145598].addend == 0
    assert mod_packed_relocs[145598].symbol is not None
    assert mod_packed_relocs[145598].symbol.name == "ioctl"
    assert mod_packed_relocs[145598].type == lief.ELF.Relocation.TYPE.AARCH64_ABS64


@pytest.mark.slow
def test_chrome_armv7(tmp_path: Path):
    chrome_sample = Path(get_sample("ELF/libmonochrome-armv7.so"))
    chrome = lief.ELF.parse(chrome_sample)
    assert chrome is not None

    packed_relocs = [r for r in chrome.dynamic_relocations if r.is_android_packed]
    assert len(packed_relocs) == 513897

    assert packed_relocs[0].address == 0x471B14C
    assert packed_relocs[0].addend == 0
    assert packed_relocs[0].type == lief.ELF.Relocation.TYPE.ARM_RELATIVE

    assert packed_relocs[513855].address == 0x49BBAD0
    assert packed_relocs[513855].addend == 0
    assert packed_relocs[513855].symbol is not None
    assert packed_relocs[513855].symbol.name == "android_fdsan_exchange_owner_tag"
    assert packed_relocs[513855].type == lief.ELF.Relocation.TYPE.ARM_GLOB_DAT

    assert packed_relocs[513896].address == 0x49FD61C
    assert packed_relocs[513896].addend == 0
    assert packed_relocs[513896].symbol is not None
    assert packed_relocs[513896].symbol.name == "ioctl"
    assert packed_relocs[513896].type == lief.ELF.Relocation.TYPE.ARM_ABS32

    assert chrome.get_relocated_dynamic_array(lief.ELF.DynamicEntry.TAG.INIT_ARRAY) == [
        0x2657DF9,
        0xC2F481,
        0x1724FA9,
    ]
    assert chrome.get_relocated_dynamic_array(lief.ELF.DynamicEntry.TAG.FINI_ARRAY) == [
        0xBE9A14,
        0xBE9A00,
    ]

    out_simple = tmp_path / "chrome_simple.so"
    chrome.write(out_simple)
    check_layout(out_simple)
    original_size = chrome_sample.stat().st_size
    new_size = out_simple.stat().st_size
    assert new_size <= original_size

    new = lief.ELF.parse(out_simple)
    assert new is not None

    new_packed_relocs = [r for r in new.dynamic_relocations if r.is_android_packed]
    assert len(new_packed_relocs) == 513897

    assert new_packed_relocs[0].address == 0x471B14C
    assert new_packed_relocs[0].addend == 0
    assert new_packed_relocs[0].type == lief.ELF.Relocation.TYPE.ARM_RELATIVE

    assert new_packed_relocs[513855].address == 0x49BBAD0
    assert new_packed_relocs[513855].addend == 0
    assert new_packed_relocs[513855].symbol is not None
    assert new_packed_relocs[513855].symbol.name == "android_fdsan_exchange_owner_tag"
    assert new_packed_relocs[513855].type == lief.ELF.Relocation.TYPE.ARM_GLOB_DAT

    assert new_packed_relocs[513896].address == 0x49FD61C
    assert new_packed_relocs[513896].addend == 0
    assert new_packed_relocs[513896].symbol is not None
    assert new_packed_relocs[513896].symbol.name == "ioctl"
    assert new_packed_relocs[513896].type == lief.ELF.Relocation.TYPE.ARM_ABS32

    chrome_mod = lief.ELF.parse(chrome_sample)
    assert chrome_mod is not None
    chrome_mod_out = tmp_path / "chrome_mod.so"
    config = lief.ELF.Builder.config_t()
    config.force_relocate = True
    chrome_mod.write(chrome_mod_out, config)
    check_layout(chrome_mod_out)
    assert abs(chrome_mod_out.stat().st_size - original_size) < 0x5CF000

    chrome_mod = lief.ELF.parse(chrome_mod_out)
    assert chrome_mod is not None

    mod_packed_relocs = [
        r for r in chrome_mod.dynamic_relocations if r.is_android_packed
    ]
    assert len(mod_packed_relocs) == 513897

    assert mod_packed_relocs[0].address == 0x471B14C + 0x1000
    assert mod_packed_relocs[0].addend == 0
    assert mod_packed_relocs[0].type == lief.ELF.Relocation.TYPE.ARM_RELATIVE

    assert mod_packed_relocs[513855].address == 0x49BBAD0 + 0x1000
    assert mod_packed_relocs[513855].addend == 0
    assert mod_packed_relocs[513855].symbol is not None
    assert mod_packed_relocs[513855].symbol.name == "android_fdsan_exchange_owner_tag"
    assert mod_packed_relocs[513855].type == lief.ELF.Relocation.TYPE.ARM_GLOB_DAT

    assert mod_packed_relocs[513896].address == 0x49FD61C + 0x1000
    assert mod_packed_relocs[513896].addend == 0
    assert mod_packed_relocs[513896].symbol is not None
    assert mod_packed_relocs[513896].symbol.name == "ioctl"
    assert mod_packed_relocs[513896].type == lief.ELF.Relocation.TYPE.ARM_ABS32


def _address_space_limiter():
    try:
        import resource
    except ImportError:
        return None

    def _limit():
        # Limit the memory size to 2 GiB
        cap = 2 * 1024 * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (cap, cap))

    return _limit


@pytest.mark.private
@needs_linux
def test_large_packed_relocations():
    sample = Path(get_sample("private/ELF/large_packed_reloc.elf"))

    subprocess.check_call(
        [sys.executable, "-c", f'import lief; lief.parse(r"{sample}")'],
        timeout=30.0,
        preexec_fn=_address_space_limiter(),
    )

    parsed = parse_elf(sample)
    packed = [r for r in parsed.dynamic_relocations if r.is_android_packed]
    assert len(packed) == 0


def test_packed_relative64(tmp_path: Path):
    elf = parse_elf("ELF/main.relr.elf")

    elf.add(lief.ELF.DynamicEntry(lief.ELF.DynamicEntry.TAG.ANDROID_RELA, 0))
    elf.add(lief.ELF.DynamicEntry(lief.ELF.DynamicEntry.TAG.ANDROID_RELASZ, 0))

    data = elf.get_section(".data")
    assert data is not None

    reloc = lief.ELF.Relocation(
        data.virtual_address,
        lief.ELF.Relocation.TYPE.X86_64_RELATIVE64,
        lief.ELF.Relocation.ENCODING.ANDROID_SLEB,
    )
    reloc.addend = 0x1234
    elf.add_dynamic_relocation(reloc)

    output = tmp_path / "main.relr.elf"
    elf.write(output)

    new = lief.ELF.parse(output)
    assert new is not None

    packed = [
        (r.type, r.addend) for r in new.dynamic_relocations if r.is_android_packed
    ]
    assert packed == [(lief.ELF.Relocation.TYPE.X86_64_RELATIVE64, 0x1234)]
