# cython: language_level=3
"""Native execution bridge for the explicit MAML v1 dialect."""
from cpython cimport array as carray
from libc.stdint cimport uint8_t, uint64_t, int64_t
from libcpp cimport bool as cbool
from libcpp.string cimport string
from libcpp.vector cimport vector
from libcpp.map cimport map
from libcpp.optional cimport optional

cdef extern from *:
    """
    #include <Python.h>
    #include "maml/v1_pipeline.hpp"
    static void maml_v1_error() {
        try { throw; }
        catch (const maml::v1::Error& e) {
            PyObject* args = Py_BuildValue("(ssK)", e.code.c_str(), e.what(),
                static_cast<unsigned long long>(e.position));
            if (args) { PyErr_SetObject(PyExc_ValueError, args); Py_DECREF(args); }
        }
        catch (const std::exception& e) { PyErr_SetString(PyExc_RuntimeError, e.what()); }
        catch (...) { PyErr_SetString(PyExc_RuntimeError, "Unknown native error"); }
    }
    static maml::v1::Image maml_v1_image(const uint8_t* bytes, size_t size, uint64_t base,
            const std::map<uint64_t,uint64_t>& mapper, const std::map<uint64_t,uint64_t>* instructions = nullptr) {
        return {std::span<const uint8_t>(bytes,size),base,mapper,instructions};
    }
    static std::vector<maml::v1::Match> maml_v1_match_at(const maml::v1::Pattern& pattern,
            const maml::v1::Image& image, uint64_t start) {
        auto hit=pattern.match_at(image,start);
        if (hit) return {*hit};
        return {};
    }
    static maml::v1::PipelineResult maml_v1_pipeline_run(const maml::v1::Pipeline& pipeline,
            const maml::v1::Image& image, const std::vector<maml::generate::Range>& code,
            const std::vector<maml::generate::Range>& rodata, const std::vector<maml::generate::Function>& functions, const std::vector<maml::generate::Range>& instructions, const std::vector<maml::generate::Range>& data) {
        return pipeline.run(image,code,rodata,functions,instructions,data);
    }
    """
    void maml_v1_error()
    CImage maml_v1_image(const uint8_t*, size_t, uint64_t, const map[uint64_t,uint64_t]&) except +maml_v1_error nogil
    CImage maml_v1_image(const uint8_t*, size_t, uint64_t, const map[uint64_t,uint64_t]&, const map[uint64_t,uint64_t]*) except +maml_v1_error nogil
    vector[CMatch] maml_v1_match_at(const CPattern&, const CImage&, uint64_t) except +maml_v1_error nogil
    CResult maml_v1_pipeline_run(const CPipeline&, const CImage&, const vector[CRange]&, const vector[CRange]&, const vector[GenFunction_t]&, const vector[CRange]&, const vector[CRange]&) except +maml_v1_error nogil

cdef extern from "maml/v1_pipeline.hpp" namespace "maml::v1" nogil:
    cdef cppclass CValue "maml::v1::Value":
        uint64_t value
        string kind
        string space
        optional[uint64_t] site
        cbool is_signed()
        int64_t as_signed() except +maml_v1_error
    cdef cppclass CCapture "maml::v1::NamedCapture":
        string name
        CValue data
    cdef cppclass CMatch "maml::v1::Match":
        uint64_t offset
        vector[string] schema
        vector[CCapture] captures
    cdef cppclass CImage "maml::v1::Image":
        CImage()
    cdef cppclass CPattern "maml::v1::Pattern":
        CPattern(const string&) except +maml_v1_error
        const vector[string]& schema()
        vector[CMatch] find_all(const CImage&, size_t, cbool) except +maml_v1_error
        vector[uint64_t] find_offsets(const CImage&, size_t, cbool) except +maml_v1_error
        size_t count(const CImage&, size_t, cbool) except +maml_v1_error
        cbool contains(const CImage&, cbool) except +maml_v1_error
    cdef cppclass CTrace "maml::v1::Trace":
        string stage
        size_t into
        size_t out
        cbool pointer_stats
        vector[GenRange_t] searched_ranges
        size_t candidates
        size_t mapped
        size_t unmapped
        size_t invalid
    cdef cppclass CResult "maml::v1::PipelineResult":
        CResult()
        cbool is_matches
        vector[string] schema
        vector[CMatch] matches
        vector[CValue] values
        vector[CTrace] trace
    cdef cppclass CPipeline "maml::v1::Pipeline":
        CPipeline(const string&) except +maml_v1_error

cdef extern from "maml/decode.hpp" namespace "maml::decode":
    const cbool available

cdef extern from "maml/v1_token.hpp" namespace "maml::v1" nogil:
    cdef cppclass CTokenOptions "maml::v1::TokenOptions":
        CTokenOptions()
        string capture
        cbool generalize_registers
        cbool any_immediate
        cbool any_displacement
    cdef cppclass CToken "maml::v1::Token":
        string text
        unsigned length
    CToken c_instruction_token "maml::v1::instruction_token"(const CImage&, uint64_t, const CTokenOptions&) except +maml_v1_error

def instruction_decoder_available():
    return bool(available)

cdef extern from "maml/generate.hpp" namespace "maml::generate" nogil:
    cdef cppclass CRange "maml::generate::Range":
        CRange()
        uint64_t begin
        uint64_t end

cdef object value(const CValue& v):
    site = v.site.value() if v.site.has_value() else None
    if v.is_signed():
        return (v.as_signed(), v.kind.decode(), v.space.decode(), site)
    return (v.value, v.kind.decode(), v.space.decode(), site)

cdef list matches(const vector[CMatch]& items):
    return [(items[i].offset, {items[i].captures[j].name.decode():value(items[i].captures[j].data)
             for j in range(items[i].captures.size())}) for i in range(items.size())]

cdef vector[CRange] ranges(object items):
    cdef vector[CRange] out
    cdef CRange r
    for begin,end in items:
        r.begin=begin
        r.end=end
        out.push_back(r)
    return out

# Image bytes arrive as any C-contiguous buffer, read-only or not: bytes, a
# memoryview over an ACCESS_READ mmap, a bytearray. `const uint8_t[::1]` takes
# the buffer without copying it. An empty buffer has no element to take the
# address of, hence the explicit NULL.
cdef inline const uint8_t* _buffer_ptr(const uint8_t[::1] data) noexcept:
    return &data[0] if data.shape[0] else NULL

# The caller keeps both the byte buffer and instruction map alive during the scan.
cdef CImage _pattern_image(const uint8_t[::1] data, uint64_t base, mapping, instructions,
                           map[uint64_t,uint64_t]& bounds) except *:
    cdef map[uint64_t,uint64_t] mapper=mapping
    cdef const uint8_t* buf=_buffer_ptr(data)
    if instructions:
        # The same checks Pipeline.run applies to instruction ranges.
        for begin,end in instructions:
            if begin >= end or end > data.shape[0]:
                raise ValueError('InvalidArgument', 'Invalid instruction range', 0)
            if bounds.count(begin) and bounds[begin] != end:
                raise ValueError('InvalidArgument', 'Conflicting instruction lengths', 0)
            bounds[begin]=end
    return maml_v1_image(buf,data.shape[0],base,mapper,&bounds if instructions else NULL)

cdef class NativePattern:
    cdef CPattern* ptr
    def __cinit__(self, str text):
        self.ptr = new CPattern(text.encode())
    def __dealloc__(self):
        del self.ptr
    @property
    def schema(self):
        return tuple(s.decode() for s in self.ptr.schema())
    def scan(self, const uint8_t[::1] data, uint64_t base, mapping, start=None, size_t limit=0, cbool exhaustive=False, instructions=None):
        cdef map[uint64_t,uint64_t] bounds
        cdef CImage image = _pattern_image(data, base, mapping, instructions, bounds)
        cdef vector[CMatch] result
        cdef uint64_t at=0 if start is None else start
        if start is None:
            with nogil:
                result=self.ptr.find_all(image,limit,exhaustive)
        else:
            with nogil:
                result=maml_v1_match_at(self.ptr[0],image,at)
        return matches(result)

    def find_offsets(self, const uint8_t[::1] data, uint64_t base, mapping, size_t limit=0, cbool exhaustive=False, instructions=None):
        cdef map[uint64_t,uint64_t] bounds
        cdef CImage image = _pattern_image(data, base, mapping, instructions, bounds)
        cdef vector[uint64_t] offsets
        with nogil:
            offsets = self.ptr.find_offsets(image, limit, exhaustive)
        # Copy once into Python-owned storage without boxing each offset.
        cdef carray.array result = carray.array('Q')
        if not offsets.empty():
            carray.extend_buffer(result, <char*>offsets.data(), offsets.size())
        return result

    def count(self, const uint8_t[::1] data, uint64_t base, mapping, size_t limit=0, cbool exhaustive=False, instructions=None):
        cdef map[uint64_t,uint64_t] bounds
        cdef CImage image = _pattern_image(data, base, mapping, instructions, bounds)
        cdef size_t result
        with nogil:
            result = self.ptr.count(image, limit, exhaustive)
        return result

    def contains(self, const uint8_t[::1] data, uint64_t base, mapping, cbool exhaustive=False, instructions=None):
        cdef map[uint64_t,uint64_t] bounds
        cdef CImage image = _pattern_image(data, base, mapping, instructions, bounds)
        cdef cbool result
        with nogil:
            result = self.ptr.contains(image, exhaustive)
        return result

cdef class NativePipeline:
    cdef CPipeline* ptr
    def __cinit__(self, str text):
        self.ptr=new CPipeline(text.encode())
    def __dealloc__(self):
        del self.ptr
    def run(self, const uint8_t[::1] data, uint64_t base, mapping, code, rodata, functions, instructions, data_ranges):
        cdef map[uint64_t,uint64_t] mapper=mapping
        cdef const uint8_t* buf=_buffer_ptr(data)
        cdef CImage image=maml_v1_image(buf,data.shape[0],base,mapper)
        cdef vector[CRange] c=ranges(code), r=ranges(rodata), ins=ranges(instructions), d=ranges(data_ranges)
        cdef vector[GenFunction_t] fn = _functions_to_vec(functions)
        cdef CResult result
        with nogil:
            result=maml_v1_pipeline_run(self.ptr[0],image,c,r,fn,ins,d)
        return (result.is_matches, tuple(s.decode() for s in result.schema),
                matches(result.matches), [value(v) for v in result.values],
                [(t.stage.decode(),t.into,t.out,
                  {"searched_ranges": [(span.begin,span.end) for span in t.searched_ranges],
                   "candidates": t.candidates, "mapped": t.mapped, "unmapped": t.unmapped,
                   "invalid": t.invalid, "output": t.out} if t.pointer_stats else None)
                 for t in result.trace])

def native_instruction_token(const uint8_t[::1] data, uint64_t base, uint64_t offset, str capture,
                             cbool generalize_registers, cbool any_immediate, cbool any_displacement):
    cdef map[uint64_t,uint64_t] mapper
    cdef const uint8_t* buf=_buffer_ptr(data)
    cdef CImage image=maml_v1_image(buf,data.shape[0],base,mapper)
    cdef CTokenOptions options
    options.capture=capture.encode()
    options.generalize_registers=generalize_registers
    options.any_immediate=any_immediate
    options.any_displacement=any_displacement
    cdef CToken token
    with nogil:
        token=c_instruction_token(image,offset,options)
    return (token.text.decode(), token.length)
