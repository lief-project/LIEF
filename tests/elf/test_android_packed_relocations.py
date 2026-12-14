import subprocess
import sys
from pathlib import Path

import lief
import pytest

from utils import check_layout, get_sample, needs_linux, parse_elf


def _packed_relocations(
    elf: lief.ELF.Binary,
) -> list[tuple[int, int, lief.ELF.Relocation.TYPE]]:
    return [
        (r.address, r.addend, r.type)
        for r in elf.dynamic_relocations
        if r.is_android_packed
    ]


@pytest.mark.parametrize(
    ("sample", "unused_symbol"),
    [
        ("ELF/libnl.so", "nl_socket_modify_err_cb"),
        pytest.param(
            "ELF/libmonochrome-armv7.so", "Java_J_N_MXN5q0Tw", marks=pytest.mark.slow
        ),
    ],
    ids=["aarch64", "armv7"],
)
@pytest.mark.parametrize("edit", ["export", "add", "remove"])
def test_packed_symbol_indices(
    tmp_path: Path, sample: str, unused_symbol: str, edit: str
):
    elf = parse_elf(sample)
    expected = [
        (r.type, r.symbol.name, r.info)
        for r in elf.dynamic_relocations
        if r.is_android_packed and r.symbol is not None
    ]

    match edit:
        case "export":
            elf.export_symbol("lief_added_symbol", 0x1000)
        case "add":
            symbol = lief.ELF.Symbol()
            symbol.name = "lief_import"
            symbol.binding = lief.ELF.Symbol.BINDING.GLOBAL
            symbol.type = lief.ELF.Symbol.TYPE.FUNC
            elf.add_dynamic_symbol(symbol)
        case "remove":
            assert elf.get_relocation(unused_symbol) is None
            elf.remove_dynamic_symbol(unused_symbol)

    output = tmp_path / Path(sample).name
    elf.write(output)

    new = parse_elf(output)
    check_layout(new)

    packed = (r for r in new.dynamic_relocations if r.is_android_packed)
    moved = False
    for (kind, name, index), r in zip(expected, packed, strict=True):
        assert r.symbol is not None
        assert (r.type, r.symbol.name) == (kind, name)
        moved |= r.info != index
    assert moved


def test_packed_symbol_index_grows(tmp_path: Path):
    elf = parse_elf("ELF/libnl.so")

    relasz = elf.get(lief.ELF.DynamicEntry.TAG.ANDROID_RELASZ)
    assert relasz is not None

    size = relasz.value

    # From index 512 the SLEB128 encoding of r_info needs one more byte.
    relocation = elf.get_relocation("nl_debug_dp")
    assert relocation is not None and relocation.is_android_packed

    symbol = lief.ELF.Symbol()
    symbol.binding = lief.ELF.Symbol.BINDING.GLOBAL

    for i in range(512 - relocation.info):
        symbol.name = f"lief_import_{i}"
        elf.add_dynamic_symbol(symbol)

    output = tmp_path / "libnl.so"
    elf.write(output)

    assert elf.dynamic_symbols[relocation.info] is relocation.symbol

    new = parse_elf(output)
    check_layout(new)

    new_relasz = new.get(lief.ELF.DynamicEntry.TAG.ANDROID_RELASZ)
    assert new_relasz is not None
    assert new_relasz.value == size + 1

    new_relocation = new.get_relocation("nl_debug_dp")
    assert new_relocation is not None
    assert new_relocation.info == 512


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


def test_layout_shift_grows_addend(tmp_path: Path):
    RELATIVE = lief.ELF.Relocation.TYPE.AARCH64_RELATIVE
    ANDROID_RELASZ = lief.ELF.DynamicEntry.TAG.ANDROID_RELASZ

    elf = parse_elf("ELF/hello-android-packed.aarch64.elf")

    relasz = elf.get(ANDROID_RELASZ)
    assert relasz is not None

    assert relasz.value == 24
    assert _packed_relocations(elf) == [
        (0x2950, 0x1638, RELATIVE),
        (0x2958, 0x1638, RELATIVE),
        (0x2960, 0x1738, RELATIVE),
        (0x39A8, 0x16E4, RELATIVE),
    ]

    elf.add_library("libfoo.so")

    output = tmp_path / "hello-android-packed.aarch64.elf"
    elf.write(output)

    new = parse_elf(output)
    check_layout(new)

    new_relasz = new.get(ANDROID_RELASZ)
    assert new_relasz is not None

    assert new_relasz.value > 24
    assert _packed_relocations(new) == [
        (0x3950, 0x2638, RELATIVE),
        (0x3958, 0x2638, RELATIVE),
        (0x3960, 0x2738, RELATIVE),
        (0x49A8, 0x26E4, RELATIVE),
    ]


def test_layout_shift_grows_offset(tmp_path: Path):
    RELATIVE = lief.ELF.Relocation.TYPE.X86_RELATIVE

    elf = parse_elf("ELF/ELF32_x86_binary_all.bin")

    elf.add(lief.ELF.DynamicEntry(lief.ELF.DynamicEntry.TAG.ANDROID_REL, 0))
    elf.add(lief.ELF.DynamicEntry(lief.ELF.DynamicEntry.TAG.ANDROID_RELSZ, 0))

    tdata = elf.get_section(".tdata")
    assert tdata is not None
    assert tdata.virtual_address == 0x1ED8

    elf.add_dynamic_relocation(
        lief.ELF.Relocation(
            tdata.virtual_address,
            RELATIVE,
            lief.ELF.Relocation.ENCODING.ANDROID_SLEB,
        )
    )

    output = tmp_path / "ELF32_x86_binary_all.bin"
    elf.write(output)

    new = parse_elf(output)
    check_layout(new)

    new_tdata = new.get_section(".tdata")
    assert new_tdata is not None

    assert new_tdata.virtual_address == 0x2ED8
    assert _packed_relocations(new) == [(0x2ED8, 0, RELATIVE)]


def test_unmodified_table_stays_in_place(tmp_path: Path):
    ANDROID_RELA = lief.ELF.DynamicEntry.TAG.ANDROID_RELA

    sample = Path(get_sample("ELF/hello-android-packed.aarch64.elf"))
    elf = parse_elf(sample)

    table = elf.get(ANDROID_RELA)
    assert table is not None

    assert table.value == 0x4A0

    relocations = _packed_relocations(elf)
    nb_segments = len(elf.segments)

    output = tmp_path / sample.name
    elf.write(output)

    new = parse_elf(output)
    check_layout(new)

    new_table = new.get(ANDROID_RELA)
    assert new_table is not None

    assert new_table.value == 0x4A0

    assert output.stat().st_size == sample.stat().st_size
    assert len(new.segments) == nb_segments
    assert _packed_relocations(new) == relocations


def test_relocated_array(tmp_path: Path):
    INIT_ARRAY = lief.ELF.DynamicEntry.TAG.INIT_ARRAY
    RELATIVE = lief.ELF.Relocation.TYPE.AARCH64_RELATIVE
    PAGE_SHIFT = 0x4000

    elf = parse_elf("ELF/libnl.so")

    init_array = elf.get(INIT_ARRAY)
    assert isinstance(init_array, lief.ELF.DynamicEntryArray)
    constructors = init_array.array
    assert len(constructors) == 14
    new_entry = init_array.value + len(constructors) * 8

    relocations = _packed_relocations(elf)
    assert len(relocations) == 11
    assert all(type != RELATIVE for _, _, type in relocations)

    init_array.append(constructors[0])
    relocation = lief.ELF.Relocation(
        new_entry, RELATIVE, lief.ELF.Relocation.ENCODING.ANDROID_SLEB
    )
    relocation.addend = constructors[0]
    elf.add_dynamic_relocation(relocation)

    output = tmp_path / "libnl.so"
    elf.write(output)

    new = lief.ELF.parse(output)
    assert new is not None
    check_layout(new)

    new_init_array = new.get(INIT_ARRAY)
    assert isinstance(new_init_array, lief.ELF.DynamicEntryArray)
    assert new_init_array.array == [
        constructor + PAGE_SHIFT for constructor in [*constructors, constructors[0]]
    ]

    assert sorted(_packed_relocations(new)) == sorted(
        [(address + PAGE_SHIFT, addend, type) for address, addend, type in relocations]
        + [
            (
                new_init_array.value + len(constructors) * 8,
                constructors[0] + PAGE_SHIFT,
                RELATIVE,
            )
        ]
    )

    relative = {r.address for r in new.relocations if r.is_relatively_encoded}
    assert relative.issuperset(
        new_init_array.value + i * 8 for i in range(len(constructors))
    )


def test_packed_table_grows_alone(tmp_path: Path):
    elf = parse_elf("ELF/hello-android-packed.aarch64.elf")
    nb_segments = len(elf.segments)
    relocation = lief.ELF.Relocation(
        0x39B0,
        lief.ELF.Relocation.TYPE.AARCH64_RELATIVE,
        lief.ELF.Relocation.ENCODING.ANDROID_SLEB,
    )
    relocation.addend = 0x1638
    elf.add_dynamic_relocation(relocation)
    expected = _packed_relocations(elf)

    output = tmp_path / "hello.elf"
    elf.write(output)

    new = parse_elf(output)
    check_layout(new)

    assert len(new.segments) == nb_segments + 1

    section = new.get_section(".rela.dyn")
    assert section is not None

    relasz = new.get(lief.ELF.DynamicEntry.TAG.ANDROID_RELASZ)
    assert relasz is not None

    assert section.size == relasz.value == 28
    assert _packed_relocations(new) == [
        (address + 0x1000, addend + 0x1000, kind) for address, addend, kind in expected
    ]


def test_relocated_adjacent_arrays(tmp_path: Path):
    """The appended `.fini_array` slot overlaps the original `.init_array`."""
    TAG = lief.ELF.DynamicEntry.TAG
    RELATIVE = lief.ELF.Relocation.TYPE.AARCH64_RELATIVE
    elf = parse_elf("ELF/libnl.so")
    init = elf.get(TAG.INIT_ARRAY)
    fini = elf.get(TAG.FINI_ARRAY)
    assert isinstance(init, lief.ELF.DynamicEntryArray)
    assert isinstance(fini, lief.ELF.DynamicEntryArray)
    assert fini.value + len(fini.array) * 8 == init.value

    elf.add_library("libfoo.so")
    for array in (init, fini):
        relocation = lief.ELF.Relocation(
            array.value + len(array.array) * 8,
            RELATIVE,
            lief.ELF.Relocation.ENCODING.ANDROID_SLEB,
        )
        relocation.addend = array.array[0]
        elf.add_dynamic_relocation(relocation)
        array.append(array.array[0])

    output = tmp_path / "libnl.so"
    elf.write(output)
    new = parse_elf(output)
    check_layout(new)

    relr = {r.address for r in new.relocations if r.is_relatively_encoded}
    packed = _packed_relocations(new)
    for tag in (TAG.INIT_ARRAY, TAG.FINI_ARRAY):
        entry = new.get(tag)
        assert isinstance(entry, lief.ELF.DynamicEntryArray)
        last = entry.value + (len(entry.array) - 1) * 8
        assert relr.issuperset(range(entry.value, last, 8))
        assert (last, entry.array[0], RELATIVE) in packed


def test_relocated_array_without_relocation(tmp_path: Path):
    """An appended slot does not take the relocation of the array it overlaps."""
    TAG = lief.ELF.DynamicEntry.TAG
    elf = parse_elf("ELF/libnl.so")
    ptr_size = 8

    init = elf.get(TAG.INIT_ARRAY)
    assert isinstance(init, lief.ELF.DynamicEntryArray)

    fini = elf.get(TAG.FINI_ARRAY)
    assert isinstance(fini, lief.ELF.DynamicEntryArray)

    assert fini.value + len(fini.array) * ptr_size == init.value

    nb_relocations = len(elf.relocations)
    fini.append(fini.array[0])

    output = tmp_path / "libnl.so"
    elf.write(output)

    new = parse_elf(output)
    check_layout(new)

    new_init = new.get(TAG.INIT_ARRAY)
    assert isinstance(new_init, lief.ELF.DynamicEntryArray)

    new_fini = new.get(TAG.FINI_ARRAY)
    assert isinstance(new_fini, lief.ELF.DynamicEntryArray)

    assert len(new_fini.array) == len(fini.array)
    assert len(new.relocations) == nb_relocations

    relr = {r.address for r in new.relocations if r.is_relatively_encoded}

    init_end = new_init.value + len(new_init.array) * ptr_size
    assert relr.issuperset(range(new_init.value, init_end, ptr_size))

    appended = new_fini.value + (len(new_fini.array) - 1) * ptr_size
    assert relr.issuperset(range(new_fini.value, appended, ptr_size))
    assert new.get_relocation(appended) is None
