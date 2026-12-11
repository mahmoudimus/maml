"""Every pipeline yields exactly one value unless it ends in `all`."""
from maml import Function, v1
import pytest

needs_decoder = pytest.mark.skipif(not v1.instruction_decoder_available(), reason="decoder not built")


def _image(hex_bytes, **kwargs):
    return v1.Image(bytes.fromhex(hex_bytes), **kwargs)


def test_capture_value_site_defaults_to_none_and_validates():
    value = v1.CaptureValue(1, 'CursorAddress', 'image')
    assert value.site is None
    assert v1.CaptureValue(1, 'CursorAddress', 'image', 7).site == 7
    for bad in (-1, 1 << 64, True, 'x'):
        with pytest.raises(ValueError):
            v1.CaptureValue(1, 'CursorAddress', 'image', bad)
    with pytest.raises(Exception):
        value.site = 3  # frozen


def test_capture_values_sort_without_comparing_none_to_int():
    plain = v1.CaptureValue(5, 'DisplacementValue', 'scalar')
    at3 = v1.CaptureValue(5, 'DisplacementValue', 'scalar', 3)
    at0 = v1.CaptureValue(5, 'DisplacementValue', 'scalar', 0)
    low = v1.CaptureValue(-1, 'DisplacementValue', 'scalar', 9)
    assert sorted([at3, plain, low, at0]) == [low, plain, at0, at3]
    assert plain < at0 < at3 and at3 > plain and plain <= plain and at3 >= at0
    assert sorted({at3, plain, at0}) == [plain, at0, at3]


def test_all_returns_every_match_and_marks_the_result_as_matches():
    image = _image('E8 05 00 00 00 E8 00 00 00 00 CC')
    result = v1.Pipeline('bytes("E8 ?? ?? ?? ??") -> all').run(image)
    assert result.kind == 'matches' and [m.offset for m in result.matches] == [0, 5]
    assert result.ok
    built = v1.PipelineBuilder().bytes('E8 ?? ?? ?? ??').all().build().run(image)
    assert built == result
    assert v1.PipelineBuilder().bytes('AA').all().source == 'bytes("AA") -> all'


def test_all_is_terminal_and_unique_and_insn_are_gone():
    for text in ('bytes("AA") -> all -> nth(0)', 'bytes("AA") -> all -> all', 'all'):
        with pytest.raises(v1.CompileError):
            v1.Pipeline(text)
    for text in ('bytes("AA") -> unique', 'bytes("AA") -> insn("read disp(d)")'):
        with pytest.raises(v1.CompileError):
            v1.Pipeline(text)
    assert not hasattr(v1.PipelineBuilder(), 'unique') and not hasattr(v1.PipelineBuilder(), 'insn')


def test_all_after_values_keeps_every_value():
    image = _image('AA 01 AA 02')
    with pytest.raises(v1.CardinalityError):
        v1.Pipeline('bytes("AA rel8(t)") -> capture("t")').run(image)
    result = v1.Pipeline('bytes("AA rel8(t)") -> capture("t") -> all').run(image)
    assert result.kind == 'values' and [v.value for v in result.values] == [3, 6]


def test_final_pattern_without_capture_yields_match_start_addresses():
    image = _image('90 AA 90', base=0x1000)
    result = v1.Pipeline('bytes("AA")').run(image)
    assert result.kind == 'values'
    assert result.values == (v1.CaptureValue(0x1001, 'CursorAddress', 'image'),)
    assert result.values[0].site is None
    two = _image('AA 90 AA')
    with pytest.raises(v1.CardinalityError, match='exactly one result'):
        v1.Pipeline('bytes("AA")').run(two)


def test_final_pattern_with_one_capture_yields_that_capture():
    image = _image('AA 01 90 90')
    result = v1.Pipeline('bytes("AA rel8(t)")').run(image)
    assert result.kind == 'values' and [v.value for v in result.values] == [3]
    # Equal captures from different matches are deduplicated before the cardinality check.
    same = _image('E8 05 00 00 00 E8 00 00 00 00')
    assert [v.value for v in v1.Pipeline('bytes("E8 rel32(t)")').run(same).values] == [10]


def test_final_pattern_with_two_captures_is_ambiguous():
    with pytest.raises(v1.CompileError, match='ambiguous') as error:
        v1.Pipeline('bytes("@(a) AA @(b)")')
    assert error.value.code == 'InvalidSyntax'
    # Ending in capture(...) or all resolves the ambiguity.
    image = _image('AA')
    assert [v.value for v in v1.Pipeline('bytes("@(a) AA @(b)") -> capture("b")').run(image).values] == [1]
    assert len(v1.Pipeline('bytes("@(a) AA @(b)") -> all').run(image).matches) == 1


def test_zero_results_are_a_miss_not_an_error():
    result = v1.Pipeline('bytes("FF")').run(_image('AA'))
    assert not result.ok and result.values == () and result.kind == 'values'


@needs_decoder
def test_displacement_site_round_trips_on_a_token_capture():
    # 0: mov eax,[rcx+0x10]   3: ret
    image = v1.Image(bytes.fromhex('8B 41 10 C3'), base=0x400000,
                     functions=[Function(0, [(0, 4)])], instructions=[(0, 3), (3, 4)])
    result = v1.Pipeline('bytes("C3") -> func -> find("<mov gpr32, [rcx+disp(d)]>")').run(image)
    assert result.values == (v1.CaptureValue(0x10, 'DisplacementValue', 'scalar', 0x400000),)
    hit = v1.Pipeline('bytes("C3") -> func -> find("<mov gpr32, [rcx+disp(d)]>") -> all').run(image)
    assert hit.matches[0].capture('d').site == 0x400000
    # Only disp(name) carries a site; other captures in the same token do not.
    mixed = v1.Pipeline('bytes("C3") -> func -> find("<mov gpr32, [rcx+disp(d)]> @(end)") -> capture("end")').run(image)
    assert mixed.values[0].site is None


@needs_decoder
def test_equal_displacements_at_two_instructions_raise_cardinality():
    image = v1.Image(bytes.fromhex('8B 41 20 8B 51 20 C3'), functions=[Function(0, [(0, 7)])],
                     instructions=[(0, 3), (3, 6), (6, 7)])
    query = v1.Pipeline('bytes("C3") -> func -> find("<mov gpr32, [rcx+disp(d)]>")')
    with pytest.raises(v1.CardinalityError, match='found 2'):
        query.run(image)
    both = v1.Pipeline('bytes("C3") -> func -> find("<mov gpr32, [rcx+disp(d)]>") -> capture("d") -> all').run(image)
    assert [(v.value, v.site) for v in both.values] == [(0x20, 0), (0x20, 3)]
