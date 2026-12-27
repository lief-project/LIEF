from pathlib import Path

import lief
import pytest

from utils import get_sample


def test_vector_stream_from_file():
    path = get_sample("ELF/ELF64_x86-64_binary_ls.bin")
    vs = lief.VectorStream.from_file(path)
    assert isinstance(vs, lief.VectorStream)
    assert vs.size > 0
    content = vs.content
    assert len(content) == vs.size

    # Test slice with offset and size
    sliced = vs.slice(0, 64)
    assert sliced is not None
    assert sliced.size == 64

    # Test slice with only offset
    sliced2 = vs.slice(0)
    assert sliced2 is not None
    assert sliced2.size == vs.size

    # Test slice out of bounds
    sliced3 = vs.slice(vs.size + 100, 10)
    assert sliced3 is None

    # SpanStream content and to_vector
    sliced = vs.slice(0, 128)
    assert sliced is not None
    span_content = sliced.content
    assert len(span_content) == 128

    vec = sliced.to_vector()
    assert vec is not None
    assert vec.size == 128

    # SpanStream slice
    sub = sliced.slice(0, 32)
    assert isinstance(sub, lief.SpanStream)
    assert sub.size == 32


def test_vector_stream_from_file_error():
    vs = lief.VectorStream.from_file("/does/not/exist/at/all")
    assert vs is lief.lief_errors.read_error


def test_vector_stream_from_directory(tmp_path: Path):
    vs = lief.VectorStream.from_file(str(tmp_path))
    assert vs is lief.lief_errors.read_error


def test_file_stream():
    path = get_sample("ELF/ELF64_x86-64_binary_ls.bin")
    fs = lief.FileStream.from_file(path)
    assert isinstance(fs, lief.FileStream)
    assert fs.size > 0
    content = fs.content
    assert len(content) == fs.size


def test_file_stream_error():
    fs = lief.FileStream.from_file("/does/not/exist/at/all")
    assert fs is lief.lief_errors.read_error


def test_file_stream_from_directory(tmp_path: Path):
    fs = lief.FileStream.from_file(str(tmp_path))
    assert fs is lief.lief_errors.read_error


def test_write_stream_chained_calls():
    stream = lief.WriteStream()

    assert stream.write_u8(1) is stream
    assert stream.write([2]) is stream
    assert stream.put(3) is stream
    assert stream.seekp(0) is stream
    stream.seekp(3).write_u16(4).write_u32(5).align(8).write_u8(6)
    values = b"\x01\x02\x03" + b"\x04\x00" + b"\x05\x00\x00\x00"
    assert bytes(stream) == values + bytes(7) + b"\x06"
    assert bytes(lief.WriteStream().write([7] * 64)) == bytes([7] * 64)


def test_write_stream_overloads():
    stream = lief.WriteStream()
    stream.write(b"abc").write("def").write([1, 2]).write(bytearray(b"\x03"))
    stream.write(lief.WriteStream().write(b"end"))
    assert bytes(stream) == b"abc" + b"def\x00" + b"\x01\x02\x03" + b"end"


def test_write_stream_seek_overflow():
    stream = lief.WriteStream()
    stream.pad(16, 0x42)
    original = bytes(stream)

    with pytest.raises(OverflowError):
        stream.seekp((1 << 64) - 1)

    assert stream.tellp == 0
    assert bytes(stream) == original
