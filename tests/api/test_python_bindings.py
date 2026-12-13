import sys

import lief
import pytest

from utils import get_sample, parse_pe


def test_one_liner():
    _parsed = lief.parse(get_sample("MachO/issue_853_classes_15.bin"))
    assert isinstance(_parsed, lief.MachO.Binary)
    assert len(_parsed.sections[0].name) > 0


def test_abstract_concrete():
    filepath = get_sample("PE/PE32_x86_binary_cmd.exe")
    _b1 = lief.parse(filepath)
    assert isinstance(_b1, lief.PE.Binary)
    assert isinstance(_b1.abstract, lief.Binary)
    _b2 = lief.parse(filepath)
    assert isinstance(_b2, lief.PE.Binary)
    assert isinstance(_b2.abstract.concrete, lief.PE.Binary)
    _b3 = lief.parse(filepath)
    assert isinstance(_b3, lief.PE.Binary)
    assert isinstance(_b3.concrete.abstract, lief.Binary)  # type: ignore
    _b4 = lief.parse(filepath)
    assert isinstance(_b4, lief.PE.Binary)
    assert isinstance(_b4.concrete.abstract.concrete, lief.PE.Binary)  # type: ignore


@pytest.mark.parametrize(
    "owner_of",
    [
        pytest.param(lambda pe: pe.sections[0], id="Section.content"),
        pytest.param(lambda pe: pe.signatures[0], id="Signature.raw_der"),
    ],
)
def test_memoryview_lifetime(owner_of):
    """
    A memoryview refers to the memory of a C++ object: this object must
    outlive the view and the views derived from it
    """
    sample = get_sample("PE/PE32_x86-64_binary_avast-free-antivirus-setup-online.exe")

    pe = parse_pe(sample)
    owner = owner_of(pe)

    def view_of(obj) -> memoryview:
        return obj.content if isinstance(obj, lief.PE.Section) else obj.raw_der

    references = sys.getrefcount(owner)
    view = view_of(owner)
    assert sys.getrefcount(owner) == references + 1

    part = view[4:8]
    del view
    assert sys.getrefcount(owner) == references + 1

    del part
    assert sys.getrefcount(owner) == references

    expected = bytes(view_of(owner))
    assert bytes(view_of(owner_of(lief.PE.parse(sample)))) == expected
    assert bytes(view_of(owner_of(lief.PE.parse(sample)))[4:8]) == expected[4:8]


def test_invalid_enum():
    """From: issues/1128"""
    with pytest.raises(ValueError):
        lief.ELF.Header.VERSION.from_value(2)

    assert lief.ELF.Header.VERSION.from_value(0) == lief.ELF.Header.VERSION.NONE

    with pytest.raises(ValueError):
        lief.ELF.Segment.FLAGS(7000000000000000)
