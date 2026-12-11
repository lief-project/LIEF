import json
import struct

import lief


def _dex_with_type(descriptor: bytes) -> bytes:
    """Build a minimal DEX file with a single type whose descriptor is ``descriptor``."""

    def uleb128(value: int) -> bytes:
        out = bytearray()
        while True:
            byte = value & 0x7F
            value >>= 7
            if value:
                out.append(byte | 0x80)
            else:
                out.append(byte)
                return bytes(out)

    string_data = uleb128(len(descriptor)) + descriptor + b"\0"
    header = bytearray(0x70)
    header[0:8] = b"dex\n035\0"
    struct.pack_into("<I", header, 0x20, 0x78 + len(string_data))  # file_size
    struct.pack_into("<I", header, 0x24, 0x70)  # header_size
    struct.pack_into("<I", header, 0x28, 0x12345678)  # endian_tag
    struct.pack_into("<II", header, 0x38, 1, 0x70)  # string_ids
    struct.pack_into("<II", header, 0x40, 1, 0x74)  # type_ids
    # string_ids[0] -> 0x78, type_ids[0] -> string #0
    return bytes(header) + struct.pack("<II", 0x78, 0) + string_data


def _type_to_json(descriptor: bytes) -> dict:
    dex = lief.DEX.parse(list(_dex_with_type(descriptor)))
    assert dex is not None
    types = list(dex.types)
    assert len(types) == 1
    return json.loads(lief.to_json(types[0]))


def test_type_json():
    assert _type_to_json(b"I") == {"type": "PRIMITIVE", "value": "int"}
    assert _type_to_json(b"[I") == {"type": "ARRAY", "dim": 1, "value": "int"}
    assert _type_to_json(b"[[J") == {"type": "ARRAY", "dim": 2, "value": "long"}
    assert _type_to_json(b"[Ljava/lang/String;") == {
        "type": "ARRAY",
        "dim": 1,
        "value": "Ljava/lang/String;",
    }
