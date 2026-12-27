import ctypes
from functools import lru_cache
from multiprocessing import Process
from pathlib import Path

import lief
import pytest

from utils import get_sample, is_windows_x86_64, parse_pe

_DEFAULT_NEW_SEC = ".ldbg"


@lru_cache(maxsize=1)
def _get_default_config() -> lief.PE.Builder.config_t:
    conf = lief.PE.Builder.config_t()
    conf.debug = True
    conf.debug_section = _DEFAULT_NEW_SEC
    return conf


def _load_library(path: Path):  # pragma: no cover
    lib = ctypes.windll.LoadLibrary(path.as_posix())  # type: ignore
    assert lib is not None


def _run_sample(input_path: Path, output: Path):
    if not is_windows_x86_64():
        return

    if input_path.name.endswith(".dll"):
        p = Process(target=_load_library, args=(output,))
        p.start()
        p.join()
        assert p.exitcode == 0


def _compare_dbg(pe_lhs: lief.PE.Binary, pe_rhs: lief.PE.Binary):
    assert len(pe_lhs.debug) == len(pe_rhs.debug)

    for lhs, rhs in zip(pe_lhs.debug, pe_rhs.debug):
        assert lhs.type == rhs.type
        assert lhs.characteristics == rhs.characteristics
        assert lhs.timestamp == rhs.timestamp
        assert lhs.major_version == rhs.major_version
        assert lhs.minor_version == rhs.minor_version
        assert lhs.payload == rhs.payload
        assert lhs.addressof_rawdata == rhs.addressof_rawdata
        assert lhs.pointerto_rawdata == rhs.pointerto_rawdata


def _check_offsets(pe: lief.PE.Binary):
    entries = [entry for entry in pe.debug if entry.addressof_rawdata > 0]
    assert len(entries) > 0

    for entry in entries:
        offset = pe.rva_to_offset(entry.addressof_rawdata)
        assert entry.pointerto_rawdata == offset


@pytest.mark.parametrize(
    "sample",
    [
        "PE/PE32_x86_binary_PGO-LTCG.exe",
        "PE/PE32_x86_binary_PGO-PGI.exe",
        "PE/PE64_x86-64_binary_ConsoleApplication1.exe",
        "PE/ntoskrnl.exe",
        "PE/LIEF-win64.dll",
        "PE/ANCUtility.dll",
    ],
)
def test_dbg_mod_idempotency(tmp_path: Path, sample: str):
    input_path = Path(get_sample(sample))
    pe = lief.PE.parse(input_path)
    assert pe is not None

    output = tmp_path / input_path.name
    pe.write(output, _get_default_config())

    new = lief.PE.parse(output)
    assert new is not None
    check, msg = lief.PE.check_layout(new)
    assert check, msg

    pe = lief.PE.parse(input_path)
    assert pe is not None

    # Make sure that we don't relocate the debug headers without modifications
    pe_debug_dir = pe.debug_dir
    assert pe_debug_dir is not None
    new_debug_dir = new.debug_dir
    assert new_debug_dir is not None
    assert pe_debug_dir.rva == new_debug_dir.rva

    _compare_dbg(new, pe)


def test_dbg_modify_entry(tmp_path: Path):
    input_path = Path(get_sample("PE/ANCUtility.dll"))
    pe = lief.PE.parse(input_path)
    assert pe is not None

    cv_pdb = pe.codeview_pdb
    assert cv_pdb is not None

    cv_pdb.filename = r"C:\lief_test.pdb"
    cv_pdb.age = 3

    output = tmp_path / input_path.name
    pe.write(output, _get_default_config())
    new = lief.PE.parse(output)
    assert new is not None
    check, msg = lief.PE.check_layout(new)

    assert check, msg
    new_cv_pdb = new.codeview_pdb
    assert new_cv_pdb is not None
    assert new_cv_pdb.filename == r"C:\lief_test.pdb"
    assert new_cv_pdb.age == 3

    # Make sure we didn't relocate the payload
    assert new_cv_pdb.addressof_rawdata == cv_pdb.addressof_rawdata
    _run_sample(input_path, output)

    pe = lief.PE.parse(input_path)
    assert pe is not None

    cv_pdb = pe.codeview_pdb
    assert cv_pdb is not None

    cv_pdb.filename = r"D:\Build\Target\Acrobat\Installers\ANCUtility\Release_x64\ANCUtility_debug.pdb"
    cv_pdb.age = 3
    original_rva = cv_pdb.addressof_rawdata

    output = tmp_path / input_path.name
    pe.write(output, _get_default_config())
    new = lief.PE.parse(output)
    assert new is not None
    check, msg = lief.PE.check_layout(new)
    assert check, msg

    new_cv_pdb = new.codeview_pdb
    assert new_cv_pdb is not None
    assert (
        new_cv_pdb.filename
        == r"D:\Build\Target\Acrobat\Installers\ANCUtility\Release_x64\ANCUtility_debug.pdb"
    )
    assert new_cv_pdb.age == 3
    assert new_cv_pdb.addressof_rawdata != original_rva
    assert new_cv_pdb.addressof_rawdata == cv_pdb.addressof_rawdata
    _run_sample(input_path, output)


def test_dbg_delete_add(tmp_path: Path):
    input_path = Path(get_sample("PE/ANCUtility.dll"))
    pe = lief.PE.parse(input_path)
    assert pe is not None
    cv_pdb = pe.codeview_pdb
    assert cv_pdb is not None
    pe.remove_debug(cv_pdb)
    pe_debug_dir = pe.debug_dir
    assert pe_debug_dir is not None
    debug_dir_rva = pe_debug_dir.rva

    assert pe.codeview_pdb is None

    output = tmp_path / input_path.name
    pe.write(output, _get_default_config())

    new = lief.PE.parse(output)
    assert new is not None
    assert new.codeview_pdb is None

    # Make sure we didn't relocate the header
    new_debug_dir = new.debug_dir
    assert new_debug_dir is not None
    assert new_debug_dir.rva == debug_dir_rva

    new_cv = lief.PE.CodeViewPDB(r"C:\Some\random\Path\to\the\pdb\target.pdb")
    new_cv.age = 33
    assert new_cv.signature == [0] * 16

    new_cv.signature = list(b"HelloWorld\0\0\0\0\0\0")

    new.add_debug_info(new_cv)

    assert new.codeview_pdb is not None
    assert new.codeview_pdb.filename == r"C:\Some\random\Path\to\the\pdb\target.pdb"
    assert new.codeview_pdb.age == 33

    output = tmp_path / f"bis_{input_path.name}"
    new.write(output, _get_default_config())

    new = lief.PE.parse(output)
    assert new is not None

    new_cv_pdb = new.codeview_pdb
    assert new_cv_pdb is not None
    assert new_cv_pdb.filename == r"C:\Some\random\Path\to\the\pdb\target.pdb"
    assert new_cv_pdb.age == 33
    assert new_cv_pdb.guid == "6c6c6548-576f-726f-6c64-000000000000"
    assert bytes(new_cv_pdb.signature) == b"HelloWorld\0\0\0\0\0\0"

    assert new.get_section(_DEFAULT_NEW_SEC) is not None

    _run_sample(input_path, output)


def test_clear_debug(tmp_path: Path):
    input_path = Path(get_sample("PE/ANCUtility.dll"))
    pe = lief.PE.parse(input_path)
    assert pe is not None
    pe.clear_debug()

    output = tmp_path / input_path.name
    pe.write(output, _get_default_config())

    delta = output.stat().st_size - input_path.stat().st_size
    assert delta <= 0

    new = lief.PE.parse(output)
    assert new is not None
    assert not new.has_debug

    _run_sample(input_path, output)


def test_dbg_write_twice(tmp_path: Path):
    """
    The payloads and the headers that are relocated by the first write must not be
    relocated again by the next one
    """
    input_path = Path(get_sample("PE/PE64_x86-64_binary_ConsoleApplication1.exe"))
    pe = parse_pe(input_path)

    entry = pe.add_debug_info(lief.PE.CodeViewPDB("lief_test.pdb"))
    assert entry is not None

    debug_dir = pe.debug_dir
    assert debug_dir is not None

    output = tmp_path / input_path.name
    pe.write(output, _get_default_config())

    for relocated in (entry, debug_dir):
        assert relocated.section is not None
        assert relocated.section.name == _DEFAULT_NEW_SEC

    first = output.read_bytes()
    pe.write(output, _get_default_config())
    assert output.read_bytes() == first

    new = parse_pe(output)
    _compare_dbg(pe, new)


@pytest.mark.parametrize(
    "sample, nb_sections",
    [
        # The sections are moved before the write
        ("PE/PE64_x86-64_binary_ConsoleApplication1.exe", 6),
        # The sections are moved by the write, which relocates an entry
        ("PE/WinStore.Instrumentation.dll", 0),
    ],
)
def test_dbg_moved_sections(sample: str, nb_sections: int):
    """
    The sections are moved in the file when there is no room for the header of a
    new one: the debug entries must follow the section that holds their payload
    """
    pe = parse_pe(sample)
    first_offset = pe.sections[0].offset
    load_configuration = hash(pe.load_configuration)

    for i in range(nb_sections):
        pe.add_section(lief.PE.Section(f".lief{i}"))

    new = parse_pe(pe.write_to_bytes())
    assert new.sections[0].offset > first_offset

    _check_offsets(new)
    _compare_dbg(pe, new)

    assert hash(new.load_configuration) == load_configuration


def test_dbg_moved_sections_without_address():
    """
    An entry whose address is reset does not get a new one with its section: the
    builder has to write its payload somewhere else
    """
    pe = parse_pe("PE/PE64_x86-64_binary_ConsoleApplication1.exe")

    pdb = pe.codeview_pdb
    assert pdb is not None

    pdb.addressof_rawdata = 0
    pdb.pointerto_rawdata = 0

    for i in range(6):
        pe.add_section(lief.PE.Section(f".lief{i}"))
    assert pdb.pointerto_rawdata == 0

    new = parse_pe(pe.write_to_bytes())
    _check_offsets(new)

    assert new.codeview_pdb is not None
    assert new.codeview_pdb.filename == pdb.filename


def test_dbg_add_after_write():
    """
    The second write moves the section that is added by the first one
    """
    pe = parse_pe("PE/PE64_x86-64_binary_winenotepad.exe")
    filenames = []
    for filename in ("first.pdb", "second.pdb"):
        filenames.append(filename)
        pe.add_debug_info(lief.PE.CodeViewPDB(filename))

        new = parse_pe(pe.write_to_bytes())
        _check_offsets(new)
        pdbs = [entry for entry in new.debug if isinstance(entry, lief.PE.CodeViewPDB)]
        assert [pdb.filename for pdb in pdbs] == filenames


def test_dbg_oversized_directory(tmp_path: Path):
    """
    The headers can't be written in place if the directory goes beyond the end of
    its section
    """
    input_path = Path(get_sample("PE/PE64_x86-64_binary_ConsoleApplication1.exe"))
    pe = parse_pe(input_path)

    assert len(pe.debug) > 0

    debug_dir = pe.debug_dir
    assert debug_dir is not None

    assert debug_dir.section is not None
    debug_dir.size = debug_dir.section.size + 1

    output = tmp_path / input_path.name
    pe.write(output, _get_default_config())

    new = parse_pe(output)

    check, msg = lief.PE.check_layout(new)
    assert check, msg

    _compare_dbg(pe, new)

    assert new.debug_dir is not None
    assert new.debug_dir.section is not None
    assert new.debug_dir.section.name == _DEFAULT_NEW_SEC

    _run_sample(input_path, output)


@pytest.mark.parametrize(
    "sample",
    [
        "PE/PE64_x86-64_binary_ConsoleApplication1.exe",
        "PE/WinStore.Instrumentation.dll",
        "PE/ntoskrnl.exe",
        "PE/test.debug.repro.exe",
    ],
)
def test_dbg_without_payload(tmp_path: Path, sample: str):
    """
    The entries that don't have a payload can't be written in place, whatever the
    size that they declare
    """
    input_path = Path(get_sample(sample))
    pe = parse_pe(input_path)
    assert len(pe.debug) > 0

    for dbg in pe.debug:
        dbg.addressof_rawdata = 0
        dbg.pointerto_rawdata = 0
        assert len(dbg.payload) == 0

    output = tmp_path / input_path.name
    pe.write(output, _get_default_config())

    new = parse_pe(output)

    assert len(new.debug) == len(pe.debug)

    for lhs, rhs in zip(pe.debug, new.debug):
        assert lhs.type == rhs.type
        match (lhs, rhs):
            case (lief.PE.CodeViewPDB(), lief.PE.CodeViewPDB()):
                assert (lhs.guid, lhs.filename) == (rhs.guid, rhs.filename)
            case (lief.PE.Repro(), lief.PE.Repro()):
                assert lhs.hash == rhs.hash
            case (lief.PE.VCFeature(), lief.PE.VCFeature()):
                assert (lhs.c_cpp, lhs.gs) == (rhs.c_cpp, rhs.gs)
            case (lief.PE.Pogo(), lief.PE.Pogo()):
                assert lhs.signature == rhs.signature
                assert len(lhs.entries) > 0
                assert list(map(str, lhs.entries)) == list(map(str, rhs.entries))
            case (lief.PE.PDBChecksum(), lief.PE.PDBChecksum()):
                assert (lhs.algorithm, lhs.hash) == (rhs.algorithm, rhs.hash)
            case (lief.PE.ExDllCharacteristics(), lief.PE.ExDllCharacteristics()):
                assert lhs.ex_characteristics == rhs.ex_characteristics
            case (lief.PE.Debug(), lief.PE.Debug()):
                pass


def test_dbg_modify_pdbchecksum(tmp_path: Path):
    """
    Modify PDBChecksum hash to trigger payload relocation (delta > 0).
    Covers build_pdbchecksum and the relocation branch.
    """
    input_path = Path(get_sample("PE/WinStore.Instrumentation.dll"))
    pe = lief.PE.parse(input_path)
    assert pe is not None

    pdbchecksum = None
    for dbg in pe.debug:
        if isinstance(dbg, lief.PE.PDBChecksum):
            pdbchecksum = dbg
            break
    assert pdbchecksum is not None

    # Make the hash much larger to force relocation
    pdbchecksum.hash = [0xAA] * 512

    output = tmp_path / input_path.name
    pe.write(output, _get_default_config())

    new = lief.PE.parse(output)
    assert new is not None
    check, msg = lief.PE.check_layout(new)
    assert check, msg


def test_dbg_modify_repro(tmp_path: Path):
    """
    Modify Repro hash to trigger payload relocation (delta > 0).
    Covers build_repro and the relocation branch.
    """
    input_path = Path(get_sample("PE/WinStore.Instrumentation.dll"))
    pe = lief.PE.parse(input_path)
    assert pe is not None

    repro = None
    for dbg in pe.debug:
        if isinstance(dbg, lief.PE.Repro):
            repro = dbg
            break
    assert repro is not None

    # Make the hash much larger to force relocation
    repro.hash = bytes([0xBB] * 1024)

    output = tmp_path / input_path.name
    pe.write(output, _get_default_config())

    new = lief.PE.parse(output)
    assert new is not None
    check, msg = lief.PE.check_layout(new)
    assert check, msg


def test_dbg_modify_vcfeatures(tmp_path: Path):
    """
    Covers build_vcfeatures.
    """
    input_path = Path(get_sample("PE/ANCUtility.dll"))
    pe = lief.PE.parse(input_path)
    assert pe is not None

    vcfeat = None
    for dbg in pe.debug:
        if isinstance(dbg, lief.PE.VCFeature):
            vcfeat = dbg
            break
    assert vcfeat is not None

    vcfeat.pre_vcpp = 42
    vcfeat.c_cpp = 99

    output = tmp_path / input_path.name
    pe.write(output, _get_default_config())

    new = lief.PE.parse(output)
    assert new is not None
    check, msg = lief.PE.check_layout(new)
    assert check, msg


def test_dbg_modify_exdllcharacteristics(tmp_path: Path):
    """
    Covers build_exdllcharacteristics.
    """
    input_path = Path(get_sample("PE/arm64x_ImagingEngine.dll"))
    pe = lief.PE.parse(input_path)
    assert pe is not None

    exdll = None
    for dbg in pe.debug:
        if isinstance(dbg, lief.PE.ExDllCharacteristics):
            exdll = dbg
            break
    assert exdll is not None

    exdll.characteristics = int(
        lief.PE.ExDllCharacteristics.CHARACTERISTICS.CET_COMPAT
        | lief.PE.ExDllCharacteristics.CHARACTERISTICS.HOTPATCH_COMPATIBLE
    )

    output = tmp_path / input_path.name
    pe.write(output, _get_default_config())

    new = lief.PE.parse(output)
    assert new is not None
    check, msg = lief.PE.check_layout(new)
    assert check, msg
