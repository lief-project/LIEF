import ctypes
import subprocess
import sys
from pathlib import Path
from textwrap import dedent

import lief
import pytest

from utils import address_space_limiter, get_sample, is_64bits_platform, parse_pe


@pytest.mark.parametrize("test_name", ["pr_1371_0.exe", "pr_1371_1.exe"])
def test_aarch64_epilog_scopes_dos(test_name: str):
    sample = Path(get_sample(f"PE/{test_name}")).absolute()

    code = dedent("""\
    import lief
    import sys
    lief.logging.disable()
    config = lief.PE.ParserConfig()
    config.parse_exceptions = True
    pe = lief.PE.parse(sys.argv[1], config)
    assert pe is not None
    scopes = sum(len(e.epilog_scopes) for e in pe.exceptions
                 if isinstance(e, lief.PE.unwind_aarch64.UnpackedFunction))
    assert scopes < 1_000_000, scopes
    print("OK")""")

    stdout = subprocess.check_output(
        [sys.executable, "-c", code, str(sample)],
        timeout=60.0,
        preexec_fn=address_space_limiter(),
    )

    assert b"OK" in stdout


@pytest.mark.private
def test_patch_address_out_of_segment():
    GAP = 0x20_000_000
    sample = Path(get_sample("private/PE/bss_issue.exe")).absolute()

    code = dedent(f"""\
    import lief
    import sys
    lief.logging.disable()
    pe = lief.PE.parse(sys.argv[1])
    sec = next(s for s in pe.sections if s.virtual_size > len(s.content) > 0)
    rva = sec.virtual_address + len(sec.content) + {GAP // 2}
    pe.patch_address(rva, 0x4141414141414141, 8, lief.Binary.VA_TYPES.RVA)
    print("OK")""")

    stdout = subprocess.check_output(
        [sys.executable, "-c", code, str(sample)],
        timeout=60.0,
        preexec_fn=address_space_limiter(),
    )

    assert b"OK" in stdout


@pytest.mark.parametrize("layout", ["content", "padding"])
@pytest.mark.private
def test_issue_1412(layout: str):
    pe = parse_pe(f"private/PE/issue_1412_{layout}.pe")

    assert len(pe.sections) == 1000

    sections_size = sum(len(s.content) + len(s.padding) for s in pe.sections)
    assert sections_size <= 2 * 0x10000

    assert len(pe.sections[1].content) in {1, 65536}


@pytest.mark.skipif(not is_64bits_platform(), reason="needs a 64-bit platform")
@pytest.mark.parametrize("size", [1 << 62, (1 << 64) - 1])
@pytest.mark.private
def test_issue_1412_memory(size: int):
    """
    The content of the sections must be read whatever the size given to
    parse_from_memory()
    """

    image = bytearray(
        Path(get_sample(f"private/PE/1412_memory_{size:#x}.pe")).read_bytes()
    )

    buffer = (ctypes.c_uint8 * len(image)).from_buffer(image)
    mapped = lief.PE.parse_from_memory(ctypes.addressof(buffer), size)
    assert mapped is not None

    assert len(mapped.sections) == 6

    for section in mapped.sections:
        start = section.virtual_address
        assert bytes(section.content) == image[start : start + section.virtual_size]
