import json

import lief
import pytest

from utils import get_sample


@pytest.mark.parametrize("path", ["ELF/issue_1277.elf", "MachO/issue_1055.bin"])
def test_invalid_utf8(path: str):
    """
    These binaries have names that are not valid UTF-8: `to_json()` used to abort
    """
    binary = lief.parse(get_sample(path))
    assert isinstance(binary, lief.Binary)

    output = lief.to_json(binary)
    assert "\N{REPLACEMENT CHARACTER}" in output
    assert len(json.loads(output)) > 0
