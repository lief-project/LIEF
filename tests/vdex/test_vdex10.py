import json
from pathlib import Path

import lief
import pytest

from utils import get_path_sample, get_sample

CWD = Path(__file__).parent


def test_vdex10():
    telecom = lief.VDEX.parse(get_sample("VDEX/VDEX_10_AArch64_Telecom.vdex"))
    assert telecom is not None

    # 1 Dex File registered
    assert len(telecom.dex_files) == 1

    dex_file = telecom.dex_files[0]
    dex2dex_json_info_lhs = json.loads(dex_file.dex2dex_json_info)

    json_test_path = CWD / "VDEX_10_AArch64_Telecom_quickinfo.json"

    dex2dex_json_info_rhs = None

    with open(json_test_path, "r") as f:
        dex2dex_json_info_rhs = json.load(f)
    assert dex2dex_json_info_lhs == dex2dex_json_info_rhs


def test_header():
    telecom = lief.VDEX.parse(get_sample("VDEX/VDEX_10_AArch64_Telecom.vdex"))
    assert telecom is not None
    header = telecom.header

    assert header.magic == [118, 100, 101, 120]
    assert header.version == 10
    assert header.nb_dex_files == 1
    assert header.dex_size == 1421904
    assert header.quickening_info_size == 584
    assert header.verifier_deps_size == 18988


@pytest.mark.thread_unsafe(
    reason="the default DEX output is relative to the working directory"
)
def test_extract_dex(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    vdex_path = get_path_sample("VDEX/VDEX_10_AArch64_Telecom.vdex")
    apk_dex = get_path_sample(
        "VDEX/VDEX_10_AArch64_Telecom.apk_classes.dex"
    ).read_bytes()
    telecom = lief.VDEX.parse(vdex_path)
    assert telecom is not None
    dex = telecom.dex_files[0]

    # VDEX 010 stores its DEX files after a 24-byte header and one checksum per DEX.
    start = 24 + 4 * telecom.header.nb_dex_files
    embedded_dex = vdex_path.read_bytes()[start : start + len(apk_dex)]
    assert embedded_dex != apk_dex

    monkeypatch.chdir(tmp_path)
    assert dex.save("restored.dex") == "restored.dex"
    assert (tmp_path / "restored.dex").read_bytes() == apk_dex
    assert dex.save(deoptimize=False) == "classes.dex"
    assert (tmp_path / "classes.dex").read_bytes() == embedded_dex
