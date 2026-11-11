import ctypes
from multiprocessing import Process
from pathlib import Path

import lief
import pytest

from utils import get_sample, is_windows, is_windows_x86_64, parse_pe, win_exec

if is_windows():
    SEM_NOGPFAULTERRORBOX = 0x0002  # From MSDN
    ctypes.windll.kernel32.SetErrorMode(SEM_NOGPFAULTERRORBOX)  # type: ignore


def _load_library(path: Path):  # pragma: no cover
    lib = ctypes.windll.LoadLibrary(path.as_posix())  # type: ignore
    assert lib is not None


def _run_sample(input_path: Path, output: Path):  # pragma: no cover
    if not is_windows_x86_64():
        return

    if input_path.name.endswith(".dll"):
        p = Process(target=_load_library, args=(output,))
        p.start()
        p.join()
        assert p.exitcode == 0

    if input_path.name == "pe_reader.exe":
        ret = win_exec(
            output,
            gui=False,
            args=[
                output.as_posix(),
            ],
        )
        assert ret is not None

        retcode, stdout = ret
        assert retcode == 0
        assert len(stdout) > 0

    if input_path.name == "tls_callbacks.exe":
        ret = win_exec(
            output,
            gui=False,
            args=[
                output.as_posix(),
            ],
        )
        assert ret is not None

        retcode, stdout = ret
        assert retcode == 0
        assert len(stdout) > 0


def test_remove_tls_callback(tmp_path: Path):
    input_path = Path(get_sample("PE/tls_callbacks.exe"))

    pe = lief.PE.parse(input_path)
    assert pe is not None
    tls = pe.tls
    assert tls is not None

    check, msg = lief.PE.check_layout(pe)
    assert check, msg

    tls_cbk_start = tls.addressof_callbacks - pe.optional_header.imagebase
    tls_cbk_end = tls_cbk_start + len(tls.callbacks) * 8 + 4
    assert tls_cbk_start > 0

    assert len(tls.callbacks) == 1
    assert tls.callbacks[0] == 0x140001000
    tls.callbacks = []
    assert len(tls.callbacks) == 0

    output = tmp_path / input_path.name
    pe.write(output)

    new = lief.PE.parse(output)
    assert new is not None

    check, msg = lief.PE.check_layout(new)
    assert check, msg

    assert len(new.tls.callbacks) == 0

    # Make sure the relocations are correctly removed
    for reloc in new.relocations:
        for entry in reloc.entries:
            addr = entry.address
            assert not (tls_cbk_start <= addr < tls_cbk_end)

    if is_windows_x86_64():
        ret = win_exec(output, gui=False)
        assert ret is not None
        retcode, stdout = ret
        assert retcode == 0
        assert len(stdout) > 0
        assert "Hello World" in stdout
        assert "TLS Callback" not in stdout


def test_add_callback(tmp_path: Path):
    input_path = Path(get_sample("PE/tls_callbacks.exe"))
    pe = lief.PE.parse(input_path)
    assert pe is not None
    tls = pe.tls
    assert tls is not None

    check, msg = lief.PE.check_layout(pe)
    assert check, msg

    new_callback_addr = 0x140001010
    callbacks = list(tls.callbacks)

    assert len(callbacks) == 1

    assert callbacks[0] == 0x140001000
    nb = 21
    for _ in range(nb):
        callbacks.append(new_callback_addr)
    tls.callbacks = callbacks

    output = tmp_path / input_path.name
    pe.write(output)

    new = lief.PE.parse(output)
    assert new is not None

    check, msg = lief.PE.check_layout(new)
    assert check, msg

    assert len(new.tls.callbacks) == nb + 1
    assert new.tls.callbacks[0] == 0x140001000
    assert new.tls.callbacks[1] == 0x140001010
    assert new.tls.callbacks[nb] == 0x140001010

    tls = new.tls

    tls_cbk_start = tls.addressof_callbacks - pe.optional_header.imagebase
    tls_cbk_end = tls_cbk_start + len(tls.callbacks) * 8 + 4

    # Make sure we have relocation for the callback table
    found: list[lief.PE.RelocationEntry] = []
    for reloc in new.relocations:
        for entry in reloc.entries:
            addr = entry.address
            if tls_cbk_start <= addr < tls_cbk_end:
                found.append(entry)
    assert len(found) == nb + 1

    if is_windows_x86_64():
        ret = win_exec(output, gui=False)
        assert ret is not None
        retcode, stdout = ret
        assert retcode == 0
        assert len(stdout) > 0
        assert "Hello World" in stdout
        assert "TLS Callback #2" in stdout


def test_remove_tls(tmp_path: Path):
    """
    Check that we can strip the whole TLS info
    """
    input_path = Path(get_sample("PE/tls_callbacks.exe"))

    pe = lief.PE.parse(input_path)
    assert pe is not None
    tls = pe.tls
    assert tls is not None

    check, msg = lief.PE.check_layout(pe)
    assert check, msg

    pe.remove_tls()

    output = tmp_path / input_path.name
    pe.write(output)

    new = lief.PE.parse(output)
    assert new is not None

    check, msg = lief.PE.check_layout(new)
    assert check, msg

    assert new.tls is None

    if is_windows_x86_64():
        ret = win_exec(output, gui=False)
        assert ret is not None
        retcode, stdout = ret
        assert retcode == 0
        assert len(stdout) > 0
        assert "Hello World" in stdout
        assert "TLS Callback" not in stdout


def test_create_tls(tmp_path: Path):
    """
    Check that we can craft custom TLS
    """
    input_path = Path(get_sample("PE/tls_callbacks.exe"))

    pe = lief.PE.parse(input_path)
    assert pe is not None
    tls = pe.tls
    assert tls is not None

    check, msg = lief.PE.check_layout(pe)
    assert check, msg

    pe.remove_tls()

    empty_tls_path = tmp_path / "empty_tls.exe"
    pe.write(empty_tls_path)

    empty_tls = lief.PE.parse(empty_tls_path)
    assert empty_tls is not None

    check, msg = lief.PE.check_layout(empty_tls)
    assert check, msg

    assert empty_tls.tls is None

    tls = lief.PE.TLS()
    tls.callbacks = [
        0x140001000,
        0x140001010,
    ]

    empty_tls.tls = tls
    output = tmp_path / "crafted_tls.exe"
    lief.logging.enable_debug()
    empty_tls.write(output)

    new = lief.PE.parse(output)
    assert new is not None

    check, msg = lief.PE.check_layout(new)
    assert check, msg

    tls = new.tls
    assert tls is not None
    assert tls.callbacks[0] == 0x140001000
    assert tls.callbacks[1] == 0x140001010

    if is_windows_x86_64():
        ret = win_exec(output, gui=False)
        assert ret is not None
        retcode, stdout = ret
        assert retcode == 0
        assert len(stdout) > 0
        assert "Hello World" in stdout
        assert "TLS Callback #1" in stdout
        assert "TLS Callback #2" in stdout


@pytest.mark.parametrize(
    "sample", ["PE/tls_callbacks.exe", "PE/PE32_x86_binary_HelloWorld.exe"]
)
@pytest.mark.parametrize("nb_callbacks", [0, 54, 57, 58, 115, 119, 120])
def test_create_tls_at_section_boundary(tmp_path: Path, sample: str, nb_callbacks: int):
    pe = parse_pe(sample)

    pe.remove_tls()

    empty_path = tmp_path / "empty_tls.exe"
    pe.write(empty_path)

    pe = parse_pe(empty_path)
    assert pe.tls is None

    text = pe.get_section(".text")
    assert text is not None

    callback = pe.optional_header.imagebase + text.virtual_address
    callbacks = [callback] * nb_callbacks
    raw_data = (callback, callback + 4)

    tls = lief.PE.TLS()
    tls.callbacks = callbacks
    tls.addressof_raw_data = raw_data
    tls.sizeof_zero_fill = 0x20
    pe.tls = tls

    output = tmp_path / "crafted_tls.exe"
    pe.write(output)

    new = parse_pe(output)

    tls = new.tls
    assert tls is not None

    assert list(tls.callbacks) == callbacks
    assert tls.addressof_raw_data == raw_data
    assert tls.sizeof_zero_fill == 0x20

    directory = new.tls_dir
    assert directory is not None

    section = directory.section
    assert section is not None

    header_offset = directory.rva - section.virtual_address
    assert 0 <= header_offset
    assert header_offset + directory.size <= len(section.content)

    index_offset = (
        tls.addressof_index - new.optional_header.imagebase - section.virtual_address
    )
    assert 0 <= index_offset
    assert index_offset + 4 <= len(section.content)
    assert bytes(section.content[index_offset : index_offset + 4]) == bytes(4)

    check, msg = lief.PE.check_layout(new)
    assert check, msg


def test_create_tls_with_raw_data(tmp_path: Path):
    """
    Create a TLS with addressof_raw_data set to exercise the relocation
    creation for RawDataStartVA/RawDataEndVA in build_tls.
    Also sets addressof_callbacks to a non-zero value before assigning TLS
    to cover the "Replacing existing address of callbacks" warning path.
    """
    input_path = Path(get_sample("PE/tls_callbacks.exe"))

    pe = lief.PE.parse(input_path)
    assert pe is not None
    pe.remove_tls()

    empty_tls_path = tmp_path / "empty_tls.exe"
    pe.write(empty_tls_path)

    empty_tls = lief.PE.parse(empty_tls_path)
    assert empty_tls is not None
    assert empty_tls.tls is None

    imagebase = empty_tls.optional_header.imagebase

    tls = lief.PE.TLS()
    tls.callbacks = [0x140001000]
    tls.addressof_raw_data = (imagebase + 0x3000, imagebase + 0x3060)
    # Set a non-zero addressof_callbacks to trigger the replacement warning
    tls.addressof_callbacks = imagebase + 0x5000

    empty_tls.tls = tls
    output = tmp_path / "crafted_tls_raw.exe"
    empty_tls.write(output)

    new = lief.PE.parse(output)
    assert new is not None

    check, msg = lief.PE.check_layout(new)
    assert check, msg

    new_tls = new.tls
    assert new_tls is not None
    assert new_tls.callbacks[0] == 0x140001000
    raw_start, raw_end = new_tls.addressof_raw_data
    assert raw_start > 0
    assert raw_end > 0
