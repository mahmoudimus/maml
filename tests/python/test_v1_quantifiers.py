from maml import v1
import pytest


def test_indexed_captures_round_trip_through_python():
    img = v1.Image(bytes.fromhex("CC AA 01 AA 02 AA 03 BB"))
    p = v1.Pattern("CC (AA rel8(fn)){3} BB")
    assert p.schema == ("fn[0]", "fn[1]", "fn[2]")
    r = v1.Pipeline('bytes("CC (AA rel8(fn)){3} BB") -> capture("fn[2]")').run(img)
    assert [v.value for v in r.values] == [10]  # AA at 5, rel8 03 ends at 7


def test_capture_names_are_indexed_only_when_the_atom_can_repeat():
    assert v1.Pattern("(AA rel8(fn))?").schema == ("fn",)
    assert v1.Pattern("(AA rel8(fn)){1}").schema == ("fn",)
    assert v1.Pattern("(AA rel8(fn)){0..1}").schema == ("fn",)
    assert v1.Pattern("(AA rel8(fn)){1..2}").schema == ("fn[0]", "fn[1]")
    assert v1.Pattern("((AA rel8(x)){2} BB){2}").schema == ("x[0][0]", "x[0][1]", "x[1][0]", "x[1][1]")
    with pytest.raises(v1.CompileError):
        v1.Pattern("(AA rel8(fn)){2} @(fn)")  # the base name stays reserved


@pytest.mark.parametrize("text", ["(AA){0}", "(AA){2..1}", "(AA) ?", "(AA){1..x}"])
def test_invalid_quantifiers_are_rejected(text):
    with pytest.raises(v1.CompileError):
        v1.Pattern(text)


def test_question_mark_after_a_group_is_a_quantifier_but_before_a_nibble_is_a_byte():
    assert v1.Pattern("(BB)? AA").match_at(v1.Image(bytes.fromhex("AA"))) is not None
    assert v1.Pattern("(AA)??").match_at(v1.Image(bytes.fromhex("AA"))) is None  # `??` needs a byte
    assert v1.Pattern("(AA)??").match_at(v1.Image(bytes.fromhex("AA BB"))) is not None


@pytest.mark.skipif(not v1.instruction_decoder_available(), reason="decoder not built")
def test_instruction_tokens_from_python():
    img = v1.Image(bytes.fromhex("48 8B 0D 00 00 00 00 90 48 85 C9 8B 49 10"))
    r = v1.Pipeline('bytes("48 8B 0D rel32(j) <*>{0..4} <test %a, %a> <mov gpr32, [%a+disp(f)]>")'
                    ' -> capture("f")').run(img)
    assert [v.value for v in r.values] == [0x10]
