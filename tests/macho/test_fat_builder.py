import pathlib
import re
import struct
from pathlib import Path

import lief
import pytest

from utils import get_sample, is_osx, parse_macho

from .test_builder import run_program


def test_all(tmp_path: Path):
    bin_path = pathlib.Path(get_sample("MachO/FAT_MachO_x86-x86-64-binary_fatall.bin"))
    original = lief.MachO.parse(bin_path)
    assert original is not None
    output = tmp_path / bin_path.name

    assert len(original) == 2
    original.write(output)

    new = lief.MachO.parse(output)
    assert new is not None

    checked, err = lief.MachO.check_layout(new)
    assert checked, err

    if is_osx():
        stdout = run_program(output)
        lief.logging.info(stdout)
        assert re.search(r"Hello World", stdout) is not None


def test_create_fat():
    CPU = lief.MachO.Header.CPU_TYPE
    x86_64 = parse_macho("MachO/MachO64_x86-64_binary_all.bin").take(CPU.X86_64)
    arm64 = parse_macho("MachO/MachO64_AArch64_binary_all.bin").take(CPU.ARM64)

    assert x86_64 is not None
    assert arm64 is not None

    thin_images = {
        (
            binary.header.cpu_type.value,
            binary.header.cpu_subtype,
        ): binary.write_to_bytes()
        for binary in (x86_64, arm64)
    }

    fat = lief.MachO.FatBinary.create([x86_64, arm64])
    assert fat is not None

    raw = bytes(fat.raw())
    header = struct.Struct(">II")
    magic, count = header.unpack_from(raw)
    assert magic == lief.MachO.MACHO_TYPES.MAGIC_FAT.value
    assert count == len(fat) == len(thin_images)

    # Select a slice by the CPU type and subtype in each fat_arch.
    arch = struct.Struct(">5I")
    for i in range(count):
        cpu_type, subtype, offset, size, align = arch.unpack_from(
            raw, header.size + i * arch.size
        )
        thin = thin_images.pop((cpu_type, subtype))
        assert offset % (1 << align) == 0
        assert size == len(thin)
        assert raw[offset : offset + size] == thin


def test_create_fat_duplicate_architecture():
    fat = lief.MachO.FatBinary.create(
        [
            parse_macho("MachO/variants_alt.dylib").take(
                lief.MachO.Header.CPU_TYPE.ARM64
            ),
            parse_macho("MachO/variants_alt.dylib").take(
                lief.MachO.Header.CPU_TYPE.ARM64
            ),
        ]
    )
    assert fat is None


def test_take_binary_from_iterator():
    fat = parse_macho("MachO/MachO64_x86-64_binary_id.bin")
    binary = next(iter(fat))
    assert fat.take(binary.header.cpu_type) is binary
    assert binary.header.cpu_type == lief.MachO.Header.CPU_TYPE.X86_64
    assert len(fat) == 0


def test_take_in_a_loop():
    fat = parse_macho("MachO/MachO64_x86-64_binary_id.bin")
    with pytest.raises(RuntimeError, match="invalidated"):
        for binary in fat:
            assert fat.take(binary.header.cpu_type) is binary
    assert len(fat) == 0


def test_take_invalidates_existing_iterators():
    CPU = lief.MachO.Header.CPU_TYPE
    fat = parse_macho("MachO/FatMachO64_x86-64_arm64_binary_ls.bin")
    it = iter(fat)
    other = iter(fat)
    assert fat.take(CPU.ARM) is None

    assert next(it).header.cpu_type == CPU.X86_64
    assert other[-1].header.cpu_type == CPU.ARM64

    copied = iter(it)
    assert fat.take(CPU.ARM64) is not None

    for stale in (it, other, copied):
        with pytest.raises(RuntimeError, match="invalidated"):
            next(stale)
        with pytest.raises(RuntimeError, match="invalidated"):
            len(stale)
        with pytest.raises(RuntimeError, match="invalidated"):
            _ = stale[0]

    assert [binary.header.cpu_type for binary in fat] == [CPU.X86_64]


def test_take_borrowed_binary():
    fat = parse_macho("MachO/FatMachO64_x86-64_arm64_binary_ls.bin")

    binary = fat[0]
    assert binary is not None

    cpu = binary.header.cpu_type
    assert fat.get(cpu) is binary
    assert fat.take(cpu) is binary
    assert fat.take(cpu) is None
    assert len(fat) == 1
    del fat

    rebuilt = lief.MachO.FatBinary.create([binary])
    assert rebuilt is not None
    assert rebuilt.take(cpu) is binary
    assert binary.header.cpu_type == cpu


def test_take_from_created_fat():
    CPU = lief.MachO.Header.CPU_TYPE
    arm = parse_macho("MachO/FAT_MachO_arm-arm64-binary-helloworld.bin")
    x86 = parse_macho("MachO/FAT_MachO_x86-x86-64-binary_fatall.bin")

    slices = [
        arm.take(CPU.ARM),
        arm.take(CPU.ARM64),
        x86.take(CPU.X86),
        x86.take(CPU.X86_64),
    ]
    fat = lief.MachO.FatBinary.create(slices)
    assert fat is not None

    assert len(fat) == 4

    cpus = [binary.header.cpu_type for binary in fat]
    assert cpus == [CPU.ARM, CPU.ARM64, CPU.X86, CPU.X86_64]
    for i, arch in enumerate(cpus[:-1]):
        assert fat.take(arch) is slices[i]
    assert len(fat) == 1

    remaining = slices[-1]
    del fat, slices
    assert remaining is not None
    assert remaining.header.cpu_type == CPU.X86_64


def test_create_fat_missing_slice():
    CPU = lief.MachO.Header.CPU_TYPE
    thin = parse_macho("MachO/MachO64_x86-64_binary_id.bin")

    fat = lief.MachO.FatBinary.create([thin.take(CPU.ARM64), thin.take(CPU.X86_64)])
    assert fat is not None

    assert len(fat) == 1
    assert [binary.header.cpu_type for binary in fat] == [CPU.X86_64]
    assert fat.take(CPU.X86_64) is not None
