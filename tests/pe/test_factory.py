#!python
import lief
import pytest


@pytest.mark.parametrize("pe_type", [lief.PE.PE_TYPE.PE32, lief.PE.PE_TYPE.PE32_PLUS])
def test_simple(pe_type):
    factory = lief.PE.Factory.create(pe_type)
    assert factory is not None
    text_sec = lief.PE.Section(".text", [0xCC, 0xCC])
    factory.add_section(text_sec)
    pe = factory.get()
    assert pe is not None

    text = pe.get_section(".text")

    assert text is not None
    assert list(text.content) == [0xCC, 0xCC]

    assert len(pe.data_directories) == 16
    authentihash = pe.authentihash_sha256

    rebuilt = lief.PE.parse(pe.write_to_bytes())
    assert rebuilt is not None

    assert authentihash and authentihash == rebuilt.authentihash_sha256
