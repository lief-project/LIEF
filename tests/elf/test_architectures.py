import shutil
import subprocess
from pathlib import Path
from zipfile import ZipFile

import lief
import pytest

from utils import is_linux, lief_samples_dir, parse_elf


@pytest.mark.parametrize(
    ("arch", "emulator", "editions"),
    [
        (
            lief.ELF.ARCH.LOONGARCH,
            "qemu-loongarch64",
            {
                "lp64s": lief.ELF.PROCESSOR_FLAGS.LOONGARCH_ABI_SOFT_FLOAT,
                "lp64f": lief.ELF.PROCESSOR_FLAGS.LOONGARCH_ABI_SINGLE_FLOAT,
                "lp64d": lief.ELF.PROCESSOR_FLAGS.LOONGARCH_ABI_DOUBLE_FLOAT,
            },
        ),
        (
            lief.ELF.ARCH.ARM,
            "qemu-arm",
            {
                "armel": lief.ELF.PROCESSOR_FLAGS.ARM_SOFT_FLOAT,
                "armhf": lief.ELF.PROCESSOR_FLAGS.ARM_VFP_FLOAT,
            },
        ),
    ],
)
@pytest.mark.private
def test_select_thermometer_by_float_abi(tmp_path: Path, arch, emulator: str, editions):
    with ZipFile(lief_samples_dir() / "private/ELF/thermometers.zip") as kit:
        for edition, abi in editions.items():
            raw = kit.read(f"{edition}.elf")
            program = parse_elf(raw)
            header = program.header

            assert header.machine_type == arch
            assert [flag for flag in editions.values() if header.has(flag)] == [abi]
            assert abi in header.flags_list

            if arch == lief.ELF.ARCH.ARM:
                assert lief.ELF.PROCESSOR_FLAGS.ARM_EABI_VER5 in header.flags_list

            if is_linux() and (qemu := shutil.which(emulator)):
                path = tmp_path / edition
                path.write_bytes(raw)
                path.chmod(0o755)
                assert subprocess.run([qemu, path], check=False).returncode == 32


def test_s390():
    s390 = parse_elf("ELF/elf_reader.s390.elf")
    assert len(s390.segments) == 10
    assert len(s390.sections) == 32
    assert len(s390.dynamic_symbols) == 278
    assert len(s390.dynamic_entries) == 27


def test_xtensa():
    xtensa = parse_elf("ELF/elf_reader.xtensa.elf")
    assert len(xtensa.segments) == 10
    assert len(xtensa.sections) == 30
    assert len(xtensa.dynamic_symbols) == 247
    assert len(xtensa.dynamic_entries) == 25


def test_mips():
    mips = parse_elf("ELF/elf_reader.mips.elf")
    assert len(mips.segments) == 12
    assert len(mips.sections) == 39
    assert len(mips.dynamic_symbols) == 450
    assert len(mips.dynamic_entries) == 36


def test_riscv64():
    riscv64 = parse_elf("ELF/elf_reader.riscv64.elf")
    assert len(riscv64.segments) == 10
    assert len(riscv64.sections) == 30
    assert len(riscv64.dynamic_symbols) == 439
    assert len(riscv64.dynamic_entries) == 29

    assert riscv64.header.flags_list == [
        lief.ELF.PROCESSOR_FLAGS.RISCV_RVC,
        lief.ELF.PROCESSOR_FLAGS.RISCV_FLOAT_ABI_DOUBLE,
    ]


def test_riscv32():
    riscv32 = parse_elf("ELF/elf_reader.riscv32.elf")
    assert len(riscv32.segments) == 10
    assert len(riscv32.sections) == 30
    assert len(riscv32.dynamic_symbols) == 445
    assert len(riscv32.dynamic_entries) == 29

    assert riscv32.header.flags_list == [
        lief.ELF.PROCESSOR_FLAGS.RISCV_RVC,
        lief.ELF.PROCESSOR_FLAGS.RISCV_FLOAT_ABI_DOUBLE,
    ]


def test_ppc64le():
    ppc64le = parse_elf("ELF/elf_reader.ppc64le.elf")
    assert len(ppc64le.segments) == 10
    assert len(ppc64le.sections) == 32
    assert len(ppc64le.dynamic_symbols) == 246
    assert len(ppc64le.dynamic_entries) == 29


def test_hexagon():
    hexagon = parse_elf("ELF/modem.hexagon.elf")
    assert len(hexagon.segments) == 7
