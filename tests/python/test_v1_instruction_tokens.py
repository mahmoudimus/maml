"""Instruction tokens (`<mov gpr32, [rcx+disp(d)]>`) driven through Python pipelines."""
from maml import Function, v1
import pytest

pytestmark = pytest.mark.skipif(not v1.instruction_decoder_available(), reason="decoder not built")


def _image(code, boundaries=None, **kwargs):
    data = bytes.fromhex(code)
    return v1.Image(data, functions=[Function(0, [(0, len(data))])],
                    instructions=boundaries or [], **kwargs)


def _find(token, code, boundaries=None, tail=''):
    """Search every instruction start of the function holding the final `ret`."""
    return v1.Pipeline(f'bytes("C3") -> func -> find("{token}"){tail}').run(_image(code, boundaries))


def _values(result):
    return [v.value for v in result.values]


READS = "0F 10 81 28 02 00 00 F3 0F 10 81 11 01 00 00 C3"
READS_BOUNDARIES = [(0, 7), (7, 15), (15, 16)]


def test_mnemonic_and_operand_size_select_the_right_read():
    # movups xmm0,[rcx+0x228] (16-byte read); movss xmm0,[rcx+0x111] (4-byte read); ret
    assert _values(_find('<movups vec, [gpr64+disp(d)]>', READS, READS_BOUNDARIES)) == [0x228]
    assert _values(_find('<movss vec, dword [gpr64+disp(d)]>', READS, READS_BOUNDARIES)) == [0x111]


def test_size_and_mnemonic_filters_are_strict():
    assert not _find('<movups vec, dword [gpr64+disp(d)]>', READS, READS_BOUNDARIES).ok
    assert not _find('<movaps vec, [gpr64+disp(d)]>', READS, READS_BOUNDARIES).ok
    both = _find('(<movups vec, [rcx+disp(a)]> | <movss vec, [rcx+disp(b)]>)',
                 READS, READS_BOUNDARIES, ' -> all')
    assert [m.offset for m in both.matches] == [0, 7]


def test_window_after_an_anchor_uses_after_within():
    code = ("8B 81 10 00 00 00 "        # 0:  mov   eax, [rcx+0x10]
            "E8 00 00 00 00 "           # 6:  call  +0  (anchor)
            "F3 0F 10 81 68 01 00 00 "  # 11: movss xmm0, [rcx+0x168]
            "8B 81 64 01 00 00 "        # 19: mov   eax, [rcx+0x164]
            "C3")                       # 25: ret
    image = _image(code, [(0, 6), (6, 11), (11, 19), (19, 25), (25, 26)])
    near = v1.Pipeline('bytes("E8 ?? ?? ?? ??") -> after("<movss vec, dword [rcx+disp(d)]>", within=0)').run(image)
    assert _values(near) == [0x168]
    assert [v.site for v in near.values] == [11]
    both = v1.Pipeline('bytes("E8 ?? ?? ?? ??") -> after("<*>{0..2} <mov gpr32, [rcx+disp(d)]>", within=0)').run(image)
    assert _values(both) == [0x164]


def test_displacements_keep_sign_and_zero():
    r = _find('<mov gpr32, [rcx+disp(d)]>', '8B 41 F8 C3', [(0, 3), (3, 4)])
    assert r.values[0] == v1.CaptureValue(-8, 'DisplacementValue', 'scalar', 0)
    assert _values(_find('<mov gpr32, [rcx+disp(d)]>', '8B 01 C3', [(0, 2), (2, 3)])) == [0]
    # A bare [rcx] needs a zero displacement; the same operand with disp(d) does too.
    assert _find('<mov gpr32, [rcx]>', '8B 41 20 C3', [(0, 3), (3, 4)]).values == ()


def test_base_and_index_must_be_spelled():
    stack = ('8B 44 24 20 C3', [(0, 4), (4, 5)])
    indexed = ('8B 44 88 10 C3', [(0, 4), (4, 5)])
    assert _values(_find('<mov gpr32, [rsp+disp(d)]>', *stack)) == [32]
    assert _values(_find('<mov gpr32, [rax+rcx*4+disp(d)]>', *indexed)) == [16]
    assert not _find('<mov gpr32, [rax+disp(d)]>', *indexed).ok      # index present
    assert not _find('<mov gpr32, [rax+rcx*2+disp(d)]>', *indexed).ok  # wrong scale
    assert _find('<mov gpr32, [*]>', *indexed).values[0].kind == 'CursorAddress'
    assert not _find('<mov gpr32, [rsp+rcx*1+disp(d)]>', *stack).ok


def test_register_and_mnemonic_filters():
    code, boundaries = '8B 41 20 C3', [(0, 3), (3, 4)]
    assert _values(_find('<mov eax, [rcx+disp(d)]>', code, boundaries)) == [32]
    for token in ('<mov eax, [rdx+disp(d)]>', '<mov ecx, [rcx+disp(d)]>', '<add gpr32, [rcx+disp(d)]>',
                  '<mov gpr64, [rcx+disp(d)]>', '<mov gpr32>'):
        assert not _find(token, code, boundaries).ok, token


def test_push_and_cmpxchg_operands():
    assert _find('<push rax>', '50 C3', [(0, 1), (1, 2)]).values[0].value == 0
    assert _values(_find('<cmpxchg [rcx+disp(d)], eax>', '0F B1 41 20 C3', [(0, 4), (4, 5)])) == [32]


def test_vex_and_evex_compressed_displacements():
    # vmovups zmm0, [rcx+64]: encoded disp8=1, semantic displacement=64.
    evex = _find('<vmovups *, *, [rcx+disp(d)]>', '62 F1 7C 48 10 41 01 C3', [(0, 7), (7, 8)])
    assert _values(evex) == [64]
    vex = _find('<vmovups *, [rcx+disp(d)]>', 'C5 F8 10 41 40 C3', [(0, 5), (5, 6)])
    assert _values(vex) == [64]


def test_boundaries_prevent_decoding_inside_an_immediate():
    # movabs rax, imm64: the bytes 8B 41 20 sit inside the immediate.
    code = '48 B8 8B 41 20 00 00 00 00 00 C3'
    token = '<mov gpr32, [rcx+disp(d)]>'
    assert not _find(token, code, [(0, 10), (10, 11)]).ok
    # Without instruction metadata a token decodes at every cursor, so it also matches inside.
    hit = _find(token, code)
    assert _values(hit) == [32] and hit.values[0].site == 2


def test_recorded_length_must_match_the_decoded_length():
    code = '8B 41 20 C3'
    token = '<mov gpr32, [rcx+disp(d)]>'
    assert not _find(token, code, [(0, 2), (2, 4)]).ok
    assert _values(_find(token, code, [(0, 3), (3, 4)])) == [32]
    with pytest.raises(v1.CompileError, match='Conflicting instruction'):
        _find(token, code, [(0, 3), (0, 2)])


@pytest.mark.parametrize('token', [
    '<mov a|b>', '<mov gpr32, ptr [rcx]>', '<mov %a:vec, *>', '<mov *, ...>',
    '<mov gpr32, [rcx+disp(d)+disp(e)]>', '<mov gpr32, [rcx+rel(x)]>', '<mov gpr32, [rax*3]>',
    '<mov gpr32, [rcx+disp(d)] ?>',
])
def test_removed_and_invalid_token_forms_are_compile_errors(token):
    with pytest.raises(v1.CompileError):
        v1.Pipeline(f'bytes("C3") -> find("{token}")')


def test_equal_displacements_at_two_instructions_are_two_results():
    code, boundaries = '8B 41 20 8B 51 20 C3', [(0, 3), (3, 6), (6, 7)]
    with pytest.raises(v1.CardinalityError, match='found 2'):
        _find('<mov gpr32, [gpr64+disp(d)]>', code, boundaries)
    with pytest.raises(v1.CardinalityError):
        _find('<mov gpr32, [gpr64+disp(d)]>', code, boundaries, ' -> capture("d")')
    # Narrowing to one instruction yields one result.
    one = _find('<mov edx, [gpr64+disp(d)]>', code, boundaries)
    assert [(v.value, v.site) for v in one.values] == [(32, 3)]


def test_windows_stop_at_function_spans():
    code = bytes.fromhex('8B 41 10 90 8B 41 20 90 8B 41 30 C3')
    image = v1.Image(code, functions=[Function(0, [(0, 3), (8, 12)])],
                     instructions=[(0, 3), (4, 7), (8, 11), (11, 12)])
    result = v1.Pipeline('bytes("C3") -> func -> find("<mov gpr32, [rcx+disp(d)]>") -> all').run(image)
    assert [m.offset for m in result.matches] == [0, 8]


def test_cli_preserves_signed_values(tmp_path, cli_executable):
    import subprocess
    image = tmp_path / 'field.bin'
    image.write_bytes(bytes.fromhex('8B 41 F8 C3'))
    manifest = tmp_path / 'ranges.txt'
    manifest.write_text('size 4\nfunction 0 0 4\ninstruction 0 3\ninstruction 3 4\n')
    query = 'bytes("C3") -> func -> find("<mov gpr32, [rcx+disp(field)]>")'
    command = [cli_executable('mamlpipe'), str(image), '--ranges', str(manifest), query, '--trace']
    result = subprocess.run(command, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert '-8:DisplacementValue:scalar' in result.stdout
    assert 'find 1 -> 1' in result.stderr


def test_signed_values_order_like_python_projection():
    code = '8B 41 F8 8B 01 8B 41 20 C3'
    image = _image(code, [(0, 3), (3, 5), (5, 8), (8, 9)])
    token = '<mov gpr32, [rcx+disp(d)]>'
    matches = v1.Pipeline(f'bytes("C3") -> func -> find("{token}") -> all').run(image)
    projected = v1.Pipeline(f'bytes("C3") -> func -> find("{token}") -> capture("d") -> all').run(image)
    assert list(projected.values) == v1.project(matches.schema, matches.matches, 'd')
    assert [v.value for v in projected.values] == [-8, 0, 32]
    assert [v.site for v in projected.values] == [0, 3, 5]


def test_pattern_scans_honour_image_instruction_boundaries():
    # mov rax, fs:[0x28] ; ret -- without boundaries the token decodes at 1.
    data = bytes.fromhex("64488B042528000000C3")
    pattern = v1.Pattern("<mov rax, qword [0x28]>")
    assert [m.offset for m in pattern.find_all(v1.Image(data))] == [1]
    bounded = v1.Image(data, instructions=[(0, 9), (9, 10)])
    assert pattern.find_all(bounded) == []
    assert not pattern.find_offsets(bounded)
    assert pattern.count(bounded) == 0
    assert not pattern.contains(bounded)
    assert list(pattern.find_offsets(v1.Image(data))) == [1]
    assert pattern.match_at(bounded, 1) is None
    assert v1.Pattern("<mov rax, qword fs:[0x28]>").match_at(bounded, 0).offset == 0


@pytest.mark.parametrize('ranges, message', [
    ([(0, 2), (0, 3)], 'Conflicting instruction lengths'),
    ([(0, 0)], 'Invalid instruction range'),
])
def test_pattern_scans_validate_instruction_ranges_like_pipelines(ranges, message):
    image = v1.Image(bytes.fromhex('8B4120C3'), instructions=ranges)
    pattern = v1.Pattern('<mov gpr32, dword [rcx+disp(d)]>')
    for call in (lambda: pattern.find_all(image), lambda: pattern.match_at(image, 0)):
        with pytest.raises(v1.CompileError, match=message):
            call()
    with pytest.raises(v1.CompileError, match=message):
        v1.Pipeline('bytes("<mov gpr32, dword [rcx+disp(d)]>")').run(image)


def test_mnemonic_alternatives_match_either_mnemonic():
    image = v1.Image(bytes.fromhex('0FB64310' '0FBE4320' 'C3'))
    found = v1.Pattern('<movzx|movsx gpr32, byte [rbx+disp(d)]>').find_all(image)
    assert [(m.offset, m.captures['d'].value) for m in found] == [(0, 0x10), (4, 0x20)]
    assert v1.Pattern('<movzx gpr32, byte [rbx+disp(d)]>').find_all(image)[0].offset == 0
    for bad in ('<movzx|movzx gpr32, *>', '<movzx| gpr32, *>', '<*|mov gpr32, *>'):
        with pytest.raises(v1.CompileError):
            v1.Pattern(bad)


def test_register_variable_class_constrains_each_use():
    # mov rax,[rbx+8] ; mov ecx,[rax+0x10]  and  mov rsp,[rbx+8] ; mov ecx,[rsp+0x10]
    ok = v1.Image(bytes.fromhex('488B4308' '8B4810'))
    stack = v1.Image(bytes.fromhex('488B6308' '8B4C2410'))
    pattern = v1.Pattern('<mov %o:nonstack, qword [rbx+8]> <mov ecx, dword [%o+disp(d)]>')
    assert pattern.match_at(ok, 0).captures['d'].value == 0x10
    assert pattern.match_at(stack, 0) is None
    for bad in ('<mov %o:vec, *>', '<mov %o:rax, *>'):
        with pytest.raises(v1.CompileError):
            v1.Pattern(bad)


def test_displacement_width_pins_the_encoding():
    # f2 0f 11 81 0c020000 = movsd [rcx+0x20c],xmm0; one byte in it decodes as movups disp32
    movsd_tail = v1.Image(bytes.fromhex('F20F11810C020000'))
    disp8 = v1.Image(bytes.fromhex('0F114128'))
    any_width = v1.Pattern('<movups xmmword [rcx+disp(f)], xmm0>')
    pinned = v1.Pattern('<movups xmmword [rcx+disp8(f)], xmm0>')
    assert any_width.match_at(movsd_tail, 1) is not None
    assert pinned.match_at(movsd_tail, 1) is None
    assert pinned.match_at(disp8, 0).captures['f'].value == 0x28
    assert v1.Pattern('<movups xmmword [rcx+disp32(f)], xmm0>').match_at(movsd_tail, 1).captures['f'].value == 0x20C


def test_instruction_token_renders_a_pinned_token_that_matches():
    image = v1.Image(bytes.fromhex('0F114128' '0F11810C020000' 'E800000000'))
    token = v1.instruction_token(image, 0, capture='f')
    assert token == v1.InstructionToken('<movups xmmword [rcx+disp8(f)], xmm0>', 4)
    assert v1.instruction_token(image, 4, capture='f').text == '<movups xmmword [rcx+disp32(f)], xmm0>'
    assert v1.instruction_token(image, 11, capture='t').text == '<call rel(t)>'
    # The rendered token matches its own instruction and captures the field.
    assert v1.Pattern(token.text).match_at(image, 0).captures['f'].value == 0x28
    general = v1.instruction_token(image, 0, generalize_registers=True, any_displacement=True)
    assert general.text == '<movups xmmword [nonstack+disp8], vec>'


def test_instruction_token_errors():
    image = v1.Image(bytes.fromhex('90'))
    with pytest.raises(v1.CompileError) as nothing:
        v1.instruction_token(image, 0, capture='f')
    assert nothing.value.code == 'InvalidArgument'
    with pytest.raises(v1.ExecutionError) as outside:
        v1.instruction_token(image, 1)
    assert outside.value.code == 'InvalidAddress'


def test_v1_token_cli(tmp_path, capsys):
    from maml import v1_token
    flat = tmp_path / 'flat.bin'
    flat.write_bytes(bytes.fromhex('CC' '8B4110' 'C3'))
    assert v1_token.main([str(flat), '0x1', '--flat', '--count', '2', '--capture', 'field']) == 0
    assert capsys.readouterr().out.strip() == '<mov eax, dword [rcx+disp8(field)]> <ret>'
    assert v1_token.main([str(flat), '0x0', '--flat', '--capture', 'field']) == 1
    assert 'InvalidArgument' in capsys.readouterr().err
