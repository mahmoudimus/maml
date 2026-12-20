"""Flat image files: save_flat/open_flat, buffer-protocol entry points, Image immutability."""
import mmap
import os
import re
import struct
import zlib

import pytest

from maml import Function, _core, v1

QUERIES = [
    'str("PitchUpStart") -> ptrrefs -> offset(8) -> read_ptr -> func:strict',
    'str("PitchUpStart") -> xrefs -> func',
    'str("PitchUpStart") -> ptrrefs',
]
PATTERNS = ['48 8B ?? 20', '48 89 5C 24 ?? 57', 'E8 rel32(callee):follow CC', 'C3']
SRC = 0x7FF600000000   # the address the file was linked at; pointers in the data hold these
CODE = bytes.fromhex('48 8B 41 20 C3 CC 48 89 5C 24 08 57 E8 01 00 00 00 CC C3 CC')


def make_image(base=0x140000000):
    raw = bytearray(0x400)
    raw[0x100:0x10d] = b'PitchUpStart\0'
    struct.pack_into('<QQ', raw, 0x200, SRC + 0x100, SRC + 0x300)
    raw[0x300:0x300 + len(CODE)] = CODE
    # Second function is made of two disjoint spans.
    return v1.Image(
        raw, base=base,
        pointer_map={SRC + 0x100: base + 0x100, SRC + 0x300: base + 0x300, SRC + 0x3f0: base + 0x3f0},
        rodata=[(0x100, 0x120)], data_ranges=[(0x200, 0x230)], code=[(0x300, 0x320), (0x330, 0x340)],
        instructions=[(0x300, 0x304), (0x304, 0x305)],
        functions=[Function(0x300, [(0x300, 0x306)]), Function(0x306, [(0x306, 0x312), (0x330, 0x338)])])


def describe(image):
    return dict(base=image.base, pointer_map=image.pointer_map, code=image.code, rodata=image.rodata,
                data_ranges=image.data_ranges, instructions=image.instructions,
                functions=[(f.entry, f.spans) for f in image.functions], data=bytes(image.data))


@pytest.fixture
def flat(tmp_path):
    path = tmp_path / 'image.flat'
    make_image().save_flat(path)
    return path


def rejected(path, pattern, what):
    try:
        v1.Image.open_flat(path)
    except ValueError as exc:
        assert re.search(pattern, str(exc)), f'{what}: rejected with the wrong error: {exc}'
        return
    pytest.fail(f'{what}: open_flat accepted the file')


def buffers(raw):
    yield 'bytes', raw
    yield 'bytearray', bytearray(raw)
    yield 'memoryview', memoryview(raw)
    yield 'writable memoryview', memoryview(bytearray(raw))


def test_native_entry_points_take_any_buffer(tmp_path):
    image = make_image()
    raw = bytes(image.data)
    pattern, pipeline = v1.Pattern('48 8B ?? 20')._native, v1.Pipeline(QUERIES[0])._native
    path = tmp_path / 'raw.bin'
    path.write_bytes(raw)
    with open(path, 'rb') as f:
        mapping = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    mapped = memoryview(mapping)
    try:
        want_scan = pattern.scan(raw, image.base, image.pointer_map)
        want_run = pipeline.run(raw, image.base, image.pointer_map, image.code, image.rodata,
                                image.functions, image.instructions, image.data_ranges)
        want_token = _core.native_instruction_token(raw, 0, 0x300, '', False, False, False)
        assert want_scan and want_run[3], 'fixture should match so the comparison is not vacuous'
        for name, buf in list(buffers(raw)) + [('mmap view', mapped)]:
            assert pattern.scan(buf, image.base, image.pointer_map) == want_scan, f'scan over {name}'
            assert list(pattern.find_offsets(buf, image.base, image.pointer_map)) == [0x300], f'find_offsets over {name}'
            assert pattern.count(buf, image.base, image.pointer_map) == 1, f'count over {name}'
            assert pattern.contains(buf, image.base, image.pointer_map) is True, f'contains over {name}'
            assert pipeline.run(buf, image.base, image.pointer_map, image.code, image.rodata,
                                image.functions, image.instructions, image.data_ranges) == want_run, f'run over {name}'
            assert _core.native_instruction_token(buf, 0, 0x300, '', False, False, False) == want_token, f'token over {name}'
    finally:
        buf = None
        mapped.release()
        mapping.close()


def test_read_only_buffers_are_kept_without_copying():
    raw = bytes(range(256))
    assert v1.Image(raw).data is raw, 'bytes must be kept, not copied'
    image = v1.Image(memoryview(raw))
    assert isinstance(image.data, memoryview) and image.data.obj is raw, 'a read-only memoryview must share its exporter'
    assert image.data.readonly


def test_writable_buffers_are_copied():
    for name, make in (('bytearray', bytearray), ('writable memoryview', lambda b: memoryview(bytearray(b))),
                       ('read-only view of a bytearray', lambda b: memoryview(bytearray(b)).toreadonly())):
        owner = make(b'\x90' * 16)
        image = v1.Image(owner)
        before = bytes(image.data)
        target = owner.obj if isinstance(owner, memoryview) else owner
        target[0] = 0xCC
        assert bytes(image.data) == before, f'{name}: the image changed when its source buffer did'


def test_non_contiguous_and_non_byte_buffers_still_work():
    strided = v1.Image(memoryview(b'abcdef')[::2])
    assert bytes(strided.data) == b'ace', 'strided views are copied'
    assert v1.Pattern('63').count(strided) == 1, 'a strided view must be made contiguous before it reaches native code'
    wide = v1.Image(memoryview(bytes(range(8))).cast('H'))
    assert bytes(wide.data) == bytes(range(8))
    assert v1.Pattern('05 06').count(wide) == 1, 'a 16-bit view must be scanned as bytes'


def test_empty_multidimensional_view_is_accepted():
    import ctypes
    view = memoryview((ctypes.c_ubyte * 3 * 0)()).toreadonly()
    assert view.shape == (0, 3) and view.readonly, 'fixture must be an empty read-only 2-D view'
    assert len(v1.Image(view).data) == 0, 'an empty multidimensional view must become an empty image'


def test_flat_round_trip_preserves_every_field(flat):
    original = make_image()
    with v1.Image.open_flat(flat) as opened:
        assert describe(opened) == describe(original), 'metadata differs after save_flat/open_flat'
        assert all(isinstance(f, Function) for f in opened.functions)


@pytest.mark.parametrize('base', [0, 0x140000000])
def test_flat_image_gives_the_same_results(tmp_path, base):
    original = make_image(base)
    path = tmp_path / 'image.flat'
    original.save_flat(path)
    with v1.Image.open_flat(path) as opened:
        for text in PATTERNS:
            pattern = v1.Pattern(text)
            for exhaustive in (False, True):
                assert pattern.find_all(opened, exhaustive=exhaustive) == pattern.find_all(original, exhaustive=exhaustive), f'find_all {text}'
                assert list(pattern.find_offsets(opened, exhaustive=exhaustive)) == list(pattern.find_offsets(original, exhaustive=exhaustive)), f'find_offsets {text}'
                assert pattern.count(opened, exhaustive=exhaustive) == pattern.count(original, exhaustive=exhaustive), f'count {text}'
                assert pattern.contains(opened, exhaustive=exhaustive) == pattern.contains(original, exhaustive=exhaustive), f'contains {text}'
        for source in QUERIES:
            pipeline = v1.Pipeline(source)
            assert pipeline.run(opened) == pipeline.run(original), f'pipeline {source}'
        assert v1.Pipeline(QUERIES[0]).run(original).ok, 'fixture pipeline must produce a result'
        assert v1.instruction_token(opened, 0x300) == v1.instruction_token(original, 0x300), 'instruction_token'
    assert v1.Pattern(PATTERNS[0]).count(original) == 1


def test_open_flat_is_zero_copy(flat):
    with v1.Image.open_flat(flat) as opened:
        data = opened.data
        assert isinstance(data, memoryview), 'data must be a memoryview, not a bytes copy'
        assert isinstance(data.obj, mmap.mmap), f'data must be backed by the mmap, not {type(data.obj).__name__}'
        assert data.readonly
        with pytest.raises(TypeError):
            data[0] = 1
        assert data.obj is opened._mapping
        assert len(data) == 0x400
        assert data.nbytes == 0x400
        # Data begins at a page boundary inside the mapping, so it is shareable and aligned.
        assert os.path.getsize(flat) == 4096 + 0x400


def test_empty_image_round_trips(tmp_path):
    path = tmp_path / 'empty.flat'
    v1.Image(b'', base=7).save_flat(path)
    with v1.Image.open_flat(path) as opened:
        assert opened.base == 7 and len(opened.data) == 0, 'empty image did not round trip'
        assert v1.Pattern('90').count(opened) == 0 and v1.Pattern('90').count(v1.Image(b'')) == 0


def test_every_truncation_is_rejected(flat):
    raw = flat.read_bytes()
    for cut in (0, 1, 8, 63, 64, 100, 4095, 4096, len(raw) - 1):
        bad = flat.with_name(f'cut{cut}')
        bad.write_bytes(raw[:cut])
        rejected(bad, 'not a valid MAML flat image', f'file cut to {cut} of {len(raw)} bytes')


def test_bad_magic_version_and_damage_are_rejected(flat):
    raw = bytearray(flat.read_bytes())

    def write(mutated, name):
        path = flat.with_name(name)
        path.write_bytes(bytes(mutated))
        return path

    bad = bytearray(raw)
    bad[0:8] = b'NOTMAML!'
    rejected(write(bad, 'magic'), 'bad magic', 'wrong magic')

    bad = bytearray(raw)
    struct.pack_into('<I', bad, 8, 99)
    struct.pack_into('<I', bad, 60, zlib.crc32(bytes(bad[:60])))
    rejected(write(bad, 'version'), 'unsupported format version 99', 'unknown version')

    bad = bytearray(raw)
    bad[20] ^= 0xFF      # inside the header, checksum left stale
    rejected(write(bad, 'header'), 'header checksum', 'damaged header')

    bad = bytearray(raw)
    bad[64 + 8 * 7] ^= 0xFF  # first metadata block
    rejected(write(bad, 'meta'), 'metadata checksum', 'damaged metadata')

    rejected(write(raw + b'\0', 'trailing'), 'inconsistent layout', 'trailing byte')


def test_open_flat_rejects_metadata_that_points_outside_the_image(tmp_path):
    # Checksums are right but a function span leaves the image: it must not reach native code.
    path = tmp_path / 'ok.flat'
    make_image().save_flat(path)
    raw = bytearray(path.read_bytes())
    meta_size = struct.unpack_from('<Q', raw, 32)[0]
    words = meta_size // 8
    struct.pack_into('<Q', raw, 64 + (words - 1) * 8, 0x10000)   # last span end
    struct.pack_into('<I', raw, 56, zlib.crc32(bytes(raw[64:64 + meta_size])))
    struct.pack_into('<I', raw, 60, zlib.crc32(bytes(raw[:60])))
    bad = tmp_path / 'bad.flat'
    bad.write_bytes(bytes(raw))
    rejected(bad, 'function spans', 'a function span past the end of the image')


def test_failed_open_releases_its_mapping(flat, monkeypatch):
    mappings = []
    real = mmap.mmap

    def spy(*args, **kwargs):
        mappings.append(real(*args, **kwargs))
        return mappings[-1]
    monkeypatch.setattr(mmap, 'mmap', spy)
    bad = flat.with_name('bad.flat')
    bad.write_bytes(b'NOTMAML!' + flat.read_bytes()[8:])
    with pytest.raises(ValueError):
        v1.Image.open_flat(bad)
    assert mappings and all(m.closed for m in mappings), 'a rejected file left its mapping open'


def test_save_flat_is_atomic(tmp_path, monkeypatch):
    path = tmp_path / 'image.flat'
    make_image().save_flat(path)
    before = path.read_bytes()

    def fail(src, dst):
        raise OSError('simulated failure before the rename')
    monkeypatch.setattr(os, 'replace', fail)
    with pytest.raises(OSError, match='simulated'):
        v1.Image(b'\x90' * 64).save_flat(path)
    assert path.exists() and path.read_bytes() == before, 'the existing file was lost or modified by a failed save'
    assert sorted(p.name for p in tmp_path.iterdir()) == ['image.flat'], 'a temporary file was left behind'


def test_save_flat_replaces_an_existing_unmapped_file(tmp_path):
    path = tmp_path / 'image.flat'
    v1.Image(b'\x01' * 32).save_flat(path)
    v1.Image(b'\x02' * 48).save_flat(path)
    with v1.Image.open_flat(path) as opened:
        assert bytes(opened.data) == b'\x02' * 48, 'the second save did not replace the first'


def test_close_releases_the_mapping(flat):
    opened = v1.Image.open_flat(flat)
    mapping = opened._mapping
    opened.close()
    assert mapping.closed, 'close() left the mmap open'
    assert opened.closed
    with pytest.raises(ValueError, match='closed'):
        opened.data
    opened.close()   # idempotent
    with v1.Image.open_flat(flat) as again:
        held = again._mapping
    assert held.closed, 'leaving the with block left the mmap open'


def test_close_reports_views_the_caller_still_holds(flat):
    opened = v1.Image.open_flat(flat)
    held = opened.data[0:16]
    with pytest.raises(BufferError):
        opened.close()
    assert opened.closed, 'the image must be unusable even if the mapping outlives it'
    held.release()


def test_close_reports_an_export_held_on_data_itself(flat):
    opened = v1.Image.open_flat(flat)
    mapping = opened._mapping
    iterator = re.finditer(b'x', opened.data)   # holds its own export of the data buffer
    with pytest.raises(BufferError):
        opened.close()
    assert opened.closed and not mapping.closed, 'the mapping cannot be closed while an export is alive'
    del iterator


def test_close_is_a_no_op_for_in_memory_images():
    image = make_image()
    image.close()
    with image as same:
        assert same is image
    assert not image.closed and len(image.data) == 0x400, 'closing an in-memory image must not disable it'
    assert v1.Pattern('C3').count(image) == 2
