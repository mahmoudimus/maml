"""MAML v1: explicit semantic patterns, typed captures, and locator pipelines.

Importing this module selects the ``maml-v1`` dialect. No syntax guessing occurs.
All pattern/pipeline parsing and binary execution run in the C++ frontend.
"""
import mmap
import os
import secrets
import struct
import sys
import zlib
from array import array
from ._containers import Function, validate_functions
from dataclasses import dataclass
from types import MappingProxyType
from maml._core import NativePattern, NativePipeline, instruction_decoder_available, native_instruction_token

DIALECT = "maml-v1"

class CompileError(ValueError):
    def __init__(self, code, message, position=0):
        self.code = code
        self.position = position
        super().__init__(message)

class SchemaError(CompileError):
    pass

class CardinalityError(ValueError):
    pass

class ExecutionError(ValueError):
    def __init__(self, code, message, position=0):
        self.code = code
        self.position = position
        super().__init__(message)


def _native(call, *args, **kwargs):
    try:
        return call(*args, **kwargs)
    except ValueError as exc:
        if len(exc.args) != 3:
            raise
        code, message, position = exc.args
        if code == 'UnknownCapture':
            raise SchemaError(code, message, position) from exc
        if code == 'Cardinality':
            raise CardinalityError(message) from exc
        if code in {'MissingMetadata', 'ResourceLimit', 'NotFunctionEntry', 'InvalidAddress'}:
            raise ExecutionError(code, message, position) from exc
        raise CompileError(code, message, position) from exc


def _u64(value):
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 0xffffffffffffffff:
        raise ValueError('Expected an unsigned 64-bit integer')
    return value


@dataclass(frozen=True)
class CaptureValue:
    """A typed capture. ``site`` is the instruction address a displacement was
    decoded from (``disp(name)`` in an instruction token); ``None`` otherwise."""
    value: int
    kind: str
    space: str
    site: object = None

    def _key(self):
        # None sorts before every integer site, so ordering never compares None to int.
        return (self.value, self.kind, self.space, self.site is not None, self.site or 0)

    def __lt__(self, other):
        if not isinstance(other, CaptureValue):
            return NotImplemented
        return self._key() < other._key()

    def __le__(self, other):
        if not isinstance(other, CaptureValue):
            return NotImplemented
        return self._key() <= other._key()

    def __gt__(self, other):
        if not isinstance(other, CaptureValue):
            return NotImplemented
        return self._key() > other._key()

    def __ge__(self, other):
        if not isinstance(other, CaptureValue):
            return NotImplemented
        return self._key() >= other._key()

    def __post_init__(self):
        if self.site is not None:
            _u64(self.site)
        if self.kind == 'DisplacementValue':
            if (not isinstance(self.value, int) or isinstance(self.value, bool)
                    or not -(1 << 63) <= self.value < (1 << 63) or self.space != 'scalar'):
                raise ValueError('Expected a signed 64-bit displacement scalar')
        else:
            _u64(self.value)


@dataclass(frozen=True)
class Match:
    offset: int
    schema: tuple
    captures: object

    def __post_init__(self):
        _u64(self.offset)
        object.__setattr__(self, 'schema', tuple(self.schema))
        object.__setattr__(self, 'captures', MappingProxyType(dict(self.captures)))

    def capture(self, name):
        if name not in self.schema:
            raise SchemaError('UnknownCapture', f'Unknown capture: {name}')
        return self.captures.get(name)


def project(schema, matches, name, *, unique=False):
    if name not in schema:
        raise SchemaError('UnknownCapture', f'Unknown capture: {name}')
    values = sorted({m.captures[name] for m in matches if name in m.captures})
    if unique and len(values) != 1:
        raise CardinalityError('unique requires exactly one value')
    return values


def unique_matches(matches):
    if len(matches) != 1:
        raise CardinalityError('unique requires exactly one match')
    return matches[0]


def _matches(raw, schema):
    return [Match(offset, schema, {n:CaptureValue(*v) for n,v in captures.items()})
            for offset,captures in raw]


def _snapshot(data):
    """Return a buffer nobody can mutate, copying only when that takes a copy.

    ``bytes`` and any read-only buffer (for example a memoryview over an
    ``ACCESS_READ`` mmap) are kept as they are. A writable buffer, or a
    read-only view whose exporter is a ``bytearray`` (``toreadonly()`` does not
    stop the owner writing), is copied. Anything that is not a C-contiguous
    buffer falls back to ``bytes(data)``, as it always did.
    """
    if isinstance(data, bytes):
        return data
    try:
        view = memoryview(data)
    except TypeError:
        return bytes(data)
    root = view
    while isinstance(root, memoryview):
        root = root.obj
    if view.readonly and not isinstance(root, bytearray) and view.c_contiguous:
        if view.format == 'B' and view.ndim == 1:
            return view
        try:
            return view.cast('B')
        except TypeError:   # for example a multidimensional view with a zero-length axis
            pass
    return bytes(view)


_FLAT_MAGIC = b'MAMLFLAT'
_FLAT_VERSION = 1
_FLAT_HEADER = struct.Struct('<8sIIQQQQQII')   # 64 bytes; the last field covers the first 60
_FLAT_ALIGN = 4096
_FLAT_RANGE_FIELDS = ('code', 'rodata', 'data_ranges', 'instructions')


def _le_bytes(values):
    arr = values if isinstance(values, array) else array('Q', values)
    if sys.byteorder == 'big':
        arr = array('Q', arr)
        arr.byteswap()
    return arr.tobytes()


def _le_array(buffer):
    arr = array('Q')
    arr.frombytes(buffer)
    if sys.byteorder == 'big':
        arr.byteswap()
    return arr


def _flat_error(path, message):
    return ValueError(f'{path}: not a valid MAML flat image: {message}')


class Image:
    """Immutable byte snapshot with logical base, explicit pointer map, and RVA ranges.

    ``data`` may be ``bytes`` or any read-only C-contiguous buffer, kept without
    copying. A writable buffer is copied so a caller cannot change a live image.
    ``Image.open_flat`` returns an image whose ``data`` is a view of a read-only
    file mapping; ``close()`` (or ``with``) releases that mapping.
    """
    _mapping = None
    _mapped_view = None
    _closed = False

    def __init__(self, data, *, base=0, pointer_map=None, code=(), rodata=(), functions=(), instructions=(), data_ranges=()):
        self._data = _snapshot(data)
        self.base = _u64(base)
        self.pointer_map = {_u64(k):_u64(v) for k,v in (pointer_map or {}).items()}
        def ranges(items):
            result=[]
            for item in items:
                begin,end = (item.begin,item.end) if hasattr(item,'begin') else item
                _u64(begin); _u64(end)
                if not begin <= end <= len(self._data):
                    raise ValueError('Ranges must be half-open offsets within the image')
                result.append((begin,end))
            return tuple(result)
        self.code, self.rodata = ranges(code), ranges(rodata)
        self.data_ranges = ranges(data_ranges)
        self.instructions = ranges(instructions)
        self.functions = validate_functions(functions, len(self._data))

    @property
    def data(self):
        if self._closed:
            raise ValueError('Image is closed')
        return self._data

    @classmethod
    def from_file(cls, path, **kwargs):
        with open(path, 'rb') as f:
            return cls(f.read(), **kwargs)

    @classmethod
    def from_pe(cls, path, **kwargs):
        from ._containers import flatten_pe
        loaded = flatten_pe(path, base=kwargs.pop('base', 0), pointer_map=kwargs.pop('pointer_map', None), loaded_base=kwargs.pop('loaded_base', None))
        return cls(loaded.data, base=loaded.base, pointer_map=loaded.pointer_map,
                   code=loaded.code, rodata=loaded.rodata, functions=loaded.functions,
                   data_ranges=loaded.data_ranges, **kwargs)

    def save_flat(self, path):
        """Write this image as one versioned flat file that ``open_flat`` can map.

        The file is written next to ``path`` and moved into place with
        ``os.replace``, so a reader never sees a partial file. On Windows a
        mapped file cannot be replaced: ``path`` must not be mapped by any
        process (including this one) or ``os.replace`` raises ``PermissionError``.
        """
        path = os.fspath(path)
        data = self.data
        keys, values = array('Q'), array('Q')
        for k, v in self.pointer_map.items():
            keys.append(k)
            values.append(v)
        range_lists = [array('Q', [x for pair in getattr(self, name) for x in pair])
                       for name in _FLAT_RANGE_FIELDS]
        entries, span_counts, spans = array('Q'), array('Q'), array('Q')
        for f in self.functions:
            entries.append(f.entry)
            span_counts.append(len(f.spans))
            for lo, hi in f.spans:
                spans.append(lo)
                spans.append(hi)
        counts = [len(keys)] + [len(r) // 2 for r in range_lists] + [len(entries), len(spans) // 2]
        meta = b''.join(_le_bytes(block) for block in
                        (counts, keys, values, *range_lists, entries, span_counts, spans))
        meta_offset = _FLAT_HEADER.size
        data_offset = -(-(meta_offset + len(meta)) // _FLAT_ALIGN) * _FLAT_ALIGN
        head = _FLAT_HEADER.pack(_FLAT_MAGIC, _FLAT_VERSION, 0, self.base, meta_offset, len(meta),
                                 data_offset, len(data), zlib.crc32(meta), 0)
        head = head[:-4] + struct.pack('<I', zlib.crc32(head[:-4]))
        tmp = f'{path}.{os.getpid()}.{secrets.token_hex(4)}.tmp'
        try:
            with open(tmp, 'xb') as f:
                f.write(head)
                f.write(meta)
                f.write(bytes(data_offset - meta_offset - len(meta)))
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    @classmethod
    def open_flat(cls, path):
        """Map a file written by ``save_flat`` read-only and return an Image over it.

        ``data`` is a zero-copy view of the mapping, so processes opening the
        same file share its pages. Raises ValueError for a bad magic, an
        unsupported version, a truncated or oversized file, or damaged
        metadata. Only the header and metadata are checksummed: the data
        section is not read at open time, so damage inside it is not detected.
        """
        path = os.fspath(path)
        with open(path, 'rb') as f:
            size = os.fstat(f.fileno()).st_size
            if size < _FLAT_HEADER.size:
                raise _flat_error(path, f'truncated ({size} bytes, header needs {_FLAT_HEADER.size})')
            mapping = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        view = memoryview(mapping)
        try:
            return cls._from_flat(path, mapping, view)
        except BaseException:
            view.release()
            mapping.close()
            raise

    @classmethod
    def _from_flat(cls, path, mapping, view):
        size = len(view)
        (magic, version, _flags, base, meta_offset, meta_size,
         data_offset, data_size, meta_crc, head_crc) = _FLAT_HEADER.unpack_from(view, 0)
        if magic != _FLAT_MAGIC:
            raise _flat_error(path, f'bad magic {magic!r}')
        if version != _FLAT_VERSION:
            raise _flat_error(path, f'unsupported format version {version} (this build reads {_FLAT_VERSION})')
        if zlib.crc32(view[:_FLAT_HEADER.size - 4]) != head_crc:
            raise _flat_error(path, 'header checksum mismatch')
        if (meta_offset != _FLAT_HEADER.size or meta_offset + meta_size > data_offset
                or data_offset % _FLAT_ALIGN or data_offset + data_size != size):
            raise _flat_error(path, f'truncated or inconsistent layout (file is {size} bytes, '
                                    f'header describes {data_offset + data_size})')
        meta = view[meta_offset:meta_offset + meta_size]
        try:
            if zlib.crc32(meta) != meta_crc:
                raise _flat_error(path, 'metadata checksum mismatch')
            if meta_size % 8 or meta_size < 8 * 7:
                raise _flat_error(path, 'metadata size is not a whole number of 64-bit words')
            words = _le_array(meta)
        finally:
            meta.release()
        n_ptr, n_code, n_rodata, n_data, n_ins, n_func, n_spans = words[:7]
        expected = 7 + 2 * n_ptr + 2 * (n_code + n_rodata + n_data + n_ins) + 2 * n_func + 2 * n_spans
        if expected != len(words):
            raise _flat_error(path, f'metadata counts describe {expected} words, found {len(words)}')
        at = 7
        def take(n):
            nonlocal at
            block = words[at:at + n]
            at += n
            return block
        keys, values = take(n_ptr), take(n_ptr)
        def pairs(n):
            flat = take(2 * n)
            result = tuple(zip(flat[0::2], flat[1::2]))
            if any(not b <= e <= data_size for b, e in result):
                raise _flat_error(path, 'a range lies outside the image')
            return result
        ranges = [pairs(n) for n in (n_code, n_rodata, n_data, n_ins)]
        entries, span_counts = take(n_func), take(n_func)
        flat_spans = take(2 * n_spans)
        spans = list(zip(flat_spans[0::2], flat_spans[1::2]))
        if (sum(span_counts) != n_spans
                or any(not lo < hi <= data_size for lo, hi in spans)):
            raise _flat_error(path, 'function spans are inconsistent')
        functions, i = [], 0
        new, put = Function.__new__, object.__setattr__
        for entry, n in zip(entries, span_counts):
            fn = new(Function)
            put(fn, 'entry', entry)
            put(fn, 'spans', tuple(spans[i:i + n]))
            functions.append(fn)
            i += n
        image = cls.__new__(cls)
        image._mapping, image._mapped_view = mapping, view
        image._data = view[data_offset:data_offset + data_size]
        image.base = base
        image.pointer_map = dict(zip(keys, values))
        image.code, image.rodata, image.data_ranges, image.instructions = ranges
        image.functions = tuple(functions)
        return image

    def close(self):
        """Release the file mapping of an ``open_flat`` image; a no-op otherwise.

        The image is unusable afterwards (``data`` raises ValueError). If the
        caller still holds views of ``data`` the mapping stays open until they
        are dropped and BufferError is raised; on Windows that keeps the file
        locked.
        """
        if self._mapping is None:
            return
        mapping, view, data = self._mapping, self._mapped_view, self._data
        self._closed = True
        self._mapping = self._mapped_view = None
        self._data = b''
        data.release()
        view.release()
        mapping.close()

    @property
    def closed(self):
        return self._closed

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class Pattern:
    dialect = DIALECT
    def __init__(self, text):
        self._native = _native(NativePattern, text)

    @property
    def schema(self):
        return self._native.schema

    def match_at(self, image, start_offset=0):
        raw = _native(self._native.scan, image.data, image.base, image.pointer_map,
                      start=_u64(start_offset), instructions=image.instructions)
        hits = _matches(raw, self.schema)
        return hits[0] if hits else None

    def find_all(self, image, *, limit=0, exhaustive=False):
        _u64(limit)
        raw = _native(self._native.scan, image.data, image.base, image.pointer_map,
                      limit=limit, exhaustive=exhaustive, instructions=image.instructions)
        return _matches(raw, self.schema)

    def find_offsets(self, image, *, limit=0, exhaustive=False):
        """Return ascending buffer offsets as an owned array('Q'), including overlaps."""
        return _native(self._native.find_offsets, image.data, image.base, image.pointer_map,
                       limit=_u64(limit), exhaustive=exhaustive, instructions=image.instructions)

    def count(self, image, *, limit=0, exhaustive=False):
        """Count matching starts without storing results. A zero limit means all."""
        return _native(self._native.count, image.data, image.base, image.pointer_map,
                       limit=_u64(limit), exhaustive=exhaustive, instructions=image.instructions)

    def contains(self, image, *, exhaustive=False):
        """Stop at the first successful match and return a bool."""
        return _native(self._native.contains, image.data, image.base, image.pointer_map,
                       exhaustive=exhaustive, instructions=image.instructions)

    def find(self, image):
        hits = self.find_all(image, limit=1)
        return hits[0] if hits else None


@dataclass(frozen=True)
class StageResult:
    stage: str
    into: int
    out: int
    pointer_stats: object


@dataclass(frozen=True)
class PipelineResult:
    kind: str
    schema: tuple
    matches: tuple
    values: tuple
    trace: tuple

    @property
    def ok(self):
        return bool(self.matches if self.kind == 'matches' else self.values)


class Pipeline:
    dialect = DIALECT
    def __init__(self, source):
        self._native = _native(NativePipeline, source)

    def run(self, image):
        is_matches,schema,raw,values,trace = _native(
            self._native.run, image.data, image.base, image.pointer_map,
            image.code, image.rodata, image.functions, image.instructions, image.data_ranges)
        return PipelineResult('matches' if is_matches else 'values',schema,
                              tuple(_matches(raw,schema)),tuple(CaptureValue(*v) for v in values),
                              tuple(StageResult(*t) for t in trace))

@dataclass(frozen=True)
class InstructionToken:
    """An instruction token rendered from the instruction it matches."""
    text: str
    length: int


def instruction_token(image, offset, *, capture=None, generalize_registers=False,
                      any_immediate=False, any_displacement=False):
    """Render the instruction at ``offset`` as a token that matches it.

    ``capture`` names the memory displacement, pinned to its encoded width
    (``disp8(name)`` / ``disp32(name)``), or the RIP-relative or branch target
    (``rel(name)``). ``generalize_registers`` writes register classes and
    ``nonstack`` for a 64-bit memory base other than rsp/rbp;
    ``any_immediate`` writes ``imm``; ``any_displacement`` writes other
    displacements as ``disp8`` / ``disp32``. The token is checked against
    the instruction before it is returned.
    """
    text, length = _native(native_instruction_token, image.data, image.base, _u64(offset),
                           capture or '', bool(generalize_registers), bool(any_immediate),
                           bool(any_displacement))
    return InstructionToken(text, length)


# Keep generation under the same explicit dialect entry point.
from . import v1_generate as generate


def _quote_pipeline_argument(value):
    if not isinstance(value, str):
        raise TypeError('Pipeline arguments must be strings')
    out = ['"']
    for char in value:
        if char in ('"', '\\'):
            out.append('\\' + char)
        elif char == '\n':
            out.append('\\n')
        elif char == '\t':
            out.append('\\t')
        elif ord(char) < 32 or ord(char) == 127:
            out.append(f'\\x{ord(char):02X}')
        else:
            out.append(char)
    out.append('"')
    return ''.join(out)


@dataclass(frozen=True)
class PipelineBuilder:
    """Immutable fluent builder; build() uses the same compiler as pipeline text.

    Reuse a prefix safely: each stage method returns a new builder. Arguments
    are quoted, not interpreted as stage text. Validation occurs at build().
    """
    _stages: tuple = ()

    @property
    def source(self):
        return ' -> '.join(self._stages)

    def _append(self, stage):
        return PipelineBuilder(self._stages + (stage,))

    def str(self, text, *, match_mode='exact'):
        return self._append('str(' + _quote_pipeline_argument(text) + ', match=' + _quote_pipeline_argument(match_mode) + ')')

    def bytes(self, pattern):
        return self._append('bytes(' + _quote_pipeline_argument(pattern) + ')')

    def find(self, pattern):
        return self._append('find(' + _quote_pipeline_argument(pattern) + ')')

    def before(self, pattern, *, within):
        return self._append('before(' + _quote_pipeline_argument(pattern) + f', within={_u64(within)})')

    def after(self, pattern, *, within):
        return self._append('after(' + _quote_pipeline_argument(pattern) + f', within={_u64(within)})')

    def capture(self, name):
        return self._append('capture(' + _quote_pipeline_argument(name) + ')')

    def xrefs(self):
        return self._append('xrefs')

    def callers(self):
        return self._append('callers')

    def func(self, *, strict=None):
        if strict is not None and not isinstance(strict, bool):
            raise TypeError('strict must be True, False, or None')
        return self._append('func' if strict is None else 'func:strict' if strict else 'func:loose')

    def all(self):
        return self._append('all')

    def nth(self, index):
        return self._append(f'nth({_u64(index)})')

    def limit(self, count):
        return self._append(f'limit({_u64(count)})')

    def ptrrefs(self):
        return self._append('ptrrefs')

    def read_ptr(self):
        return self._append('read_ptr')

    def offset(self, displacement):
        if isinstance(displacement, bool) or not isinstance(displacement, int) or not -(1 << 63) <= displacement < (1 << 63):
            raise ValueError('offset requires a signed 64-bit integer')
        return self._append(f'offset({displacement})')

    def read(self, width):
        return self._append(f'read({_u64(width)})')

    def build(self):
        return Pipeline(self.source)
