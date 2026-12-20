# Changelog

All notable user-visible changes to this project are documented here. The format is based on [Keep a Changelog](https://keepachangelog.com/), and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- **Flat image files.** `Image.save_flat(path)` writes a versioned, checksummed
  single file atomically; `Image.open_flat(path)` maps it read-only and returns an
  `Image` whose `data` is a zero-copy view, so many processes share one copy and
  skip `from_pe`. `Image.close()` / `with` release the mapping. The native
  pattern, pipeline and instruction-token entry points now accept any
  one-dimensional C-contiguous unsigned-byte buffer instead of `bytes`; `Image` keeps
  read-only buffers without copying and copies writable ones.
- **Quantifiers.** `X{n}`, `X{m..n}` (maximum 256) and `(...)?` / `<...>?` repeat
  an operation, group or instruction token. The quantifier attaches with no
  whitespace; `?` is recognized only after `)` or `>` and not before a hex
  nibble or `?`. Captures inside an atom that can repeat are declared once per
  iteration (`fn[0]`, `fn[1]`, ...; outer index first), so `capture("fn[46]")`
  selects one entry of a registration run. The base name stays reserved. Names
  under `?`, `{0..1}` and `{1}` are not indexed.
- **Instruction tokens.** `<mov gpr32, [rcx+disp(field)]>`, `<mov>` (any
  operands), `<call rel(f)>` and `<*>` match decoded x86-64 instructions inside
  byte patterns, replacing the `insn` stage. Operands are those Intel syntax
  displays. Forms: `*`, register names, classes (`gpr gpr8 gpr16 gpr32 gpr64
  vec`, and `nonstack`: a 64-bit GPR other than `rsp`/`rbp`, replacing the insn
  stage's `base=nonstack` default), `%name` general-purpose register variables (pattern-global, at most
  64; `%name:class`, written without whitespace, also requires that class at this use), mnemonic
  alternatives (`<movzx|movsx ...>`), `imm` or a literal compared at operand width (a literal that does not
  fit never matches), `rel` / `rel(name)`, and memory operands with optional
  size prefix and `fs:` / `gs:` segment (matched only when spelled).
  `disp8` / `disp32` (and `disp8(name)` / `disp32(name)`) also require the
  encoded displacement width; the insn stage had no width filter. `?` names
  are not indexed. Requires `MAML_ENABLE_INSN`; otherwise `UnsupportedFeature`.
- **`all` pipeline stage.** Last stage only; returns the previous stage's
  records or values without the implicit result or cardinality check.
- **Instruction boundaries.** When instruction ranges are supplied
  (`Image(instructions=...)`, `Image::instructions`, `Pipeline::run`), tokens
  match only at a known instruction start with the recorded length. Python
  `Pattern.match_at` / `find_all` honour `Image(instructions=...)`, and `after`
  reads either source. `Pattern::match_at` and `find_all` take an optional
  `boundaries` argument. `Image::instructions` is a non-owning pointer: the map
  must outlive the image and its copies. Without boundaries a token can match
  inside a prefixed or longer instruction (`48 8B 00` at offset 1).
- **`Value.site`** (`CaptureValue.site` in Python): the image address of the
  instruction for a `DisplacementValue` captured by a token's `disp(name)`;
  otherwise none. It takes part in ordering and equality.
- Conformance vectors for implicit results, `all`, cardinality, quantifiers and
  instruction tokens (115 vectors).
- **`instruction_token`** (`<maml/v1_token.hpp>`, Python `v1.instruction_token`,
  CLI `python -m maml.v1_token`) renders the instruction at an offset as a token
  that matches it. A `capture` lands on the displacement pinned to its encoded
  width (`disp8(name)` / `disp32(name)`) or on a RIP-relative or branch target
  (`rel(name)`); options generalize registers (`nonstack` for a 64-bit memory
  base other than `rsp`/`rbp`), immediates and other displacements. The token
  is checked against its own instruction before it is returned.
- **`maml::memory` instruction boundaries.** `memory::scan` takes an optional
  boundary map and `memory::Section` an optional `instructions` pointer, so an
  in-process token scan can be limited to known instruction starts.

### Changed

- **Every pipeline yields exactly one value.** Values are deduplicated first.
  Zero values is an empty result (`ok` false), not an error. Two or more raise
  `Cardinality` ("pipeline requires exactly one result (found N)").
- **Implicit result.** If the last stage is `bytes`, `find`, `before` or `after`,
  a pattern with one capture yields that capture, and a pattern with none yields
  each match's start address (`CursorAddress`, image space). A pattern with
  several captures is a compile error (`InvalidSyntax`); end with
  `capture("name")`. After `run` the result is values, except with `all`.
- Migrate `... -> capture("x") -> unique` to `... -> capture("x")`, or drop the
  capture when it is the pattern's only one.
- **Quantifier lowering and pruning.** Optional iterations lower flat (one
  Split to a common exit each), so leaving a quantifier costs one step, and a
  long match attempt in a pattern without `%` variables skips (pattern
  position, cursor) states it already explored. `(AA){0..256} (AA){0..256} CC`
  over 600 `AA` now takes 133,885 steps instead of exhausting the budget.
- `Pattern::operation_count()` reports compiled program size. Define
  `MAML_MEMO_AFTER_STEPS` (default 4096) to change when a match attempt starts
  pruning explored states.
- **One expansion budget per pipeline.** The patterns of one pipeline share the
  262,144-operation limit (`ResourceLimit`).
- **`%` variables keep `ah`/`bh`/`ch`/`dh` apart from `al`/`bl`/`cl`/`dl`.**
- Whitespace before `:follow` is accepted again; `:follow` after a non-reference
  is `InvalidModifier`.
- Token memory sizes include `tbyte` and `zmmword`.
- **Scan seeding.** An exact byte run after instruction tokens or bounded gaps
  (`[m..n]`) still seeds the scan when its offset from the match start varies
  by at most 64 bytes; each hit tries every start in that window. Patterns that
  open with a token or a bounded gap no longer scan every offset.

- **Source-incompatible API changes.** `maml::v1::Value` has a fourth member
  (`site`), so four-element structured bindings are required; `Value` and
  Python `CaptureValue` equality, ordering and hashing include `site`
  (`astuple` has four fields; raw `_core` value tuples are 4-tuples).
  `Pattern::match_at` / `find_all` gained a trailing parameter.
  `PipelineResult.kind` is `values` for a pipeline ending in a match stage.
  Adapter JSON captures may carry `site`. Instruction ranges that disagree with
  the decoded length are a non-match, no longer `InvalidInstructionMetadata`.
- A capture under `?` that did not participate gives no implicit result:
  `bytes("90 (E8 rel32(c))?")` over a lone `90` is an empty result.

### Removed

- **The `unique` stage.** The cardinality check is built in; use `nth(n)` to
  pick one, or end with `all` (`limit(n) -> all`) to keep several. `PipelineBuilder.unique()` is gone
  and `PipelineBuilder.all()` is new.
- **The `insn` stage**, with `InsnSpec`, `InstructionDecode`, `decode="linear"`
  and the `within=` / `decode=` insn options, and `v1_insn.hpp`. Use instruction
  tokens in `bytes`, `find`, `before` or `after` patterns. `before(..., within=N)`
  and `after(..., within=N)` are unchanged. The insn filters `disp_addr`,
  read/write/lea access and `base=stack` have no token equivalent (tokens
  name mnemonics, registers and classes instead; `base=nonstack` is the
  `nonstack` class), and a cardinality
  check in the middle of a pipeline can no longer be written.
- **`decode.hpp` decoder fields used only by the insn stage**: `Visibility`,
  `known_register`, `Instruction::memory`, and `MemoryOperand::index`,
  `visibility`, `base_is_gpr`, `base_is_stack`, `reads`, `writes`,
  `disp_offset`. `disp_size` (bytes) is now `disp_bits` (bits). `decode_one` returns the visible operands, now as
  `Operand` / `OperandKind` with `RegisterClass`, `RegisterInfo`,
  `lookup_register`, `known_mnemonic` and `Instruction::operand_width`.
  `MemoryOperand::segment` is `""` without a segment override (was `"none"`),
  and `scale` is 0 without an index.
- The `InvalidInstructionBoundary` and `InvalidInstructionMetadata` errors.
- **The unversioned pattern and pipeline dialect is gone.** `maml.Pattern`,
  `maml.Pipeline`, `mamlscan`, and `mamlpipe` are v1 only. There is no
  `--dialect` switch. Pipelines use `str("text")` / `xrefs`, not `str "text"`
  / `xref`.

## [0.1.0] - 2026-09-11

### Added

- **First public release of MAML (Mahmoud's Address Matching Language).** Byte-oriented patterns describe bytes, gaps, captures, and references. Pipelines transform matches and address sets. The unversioned runtime grammar is unchanged; there is no automatic dialect detection.
- **Semantic v1 matching, generation, and pipeline APIs.** Select the dialect with `maml::v1`, `maml.v1`, or `--dialect maml-v1`. Matching and pipeline execution run in C++ with the GIL released. The implementation passes the 60 supplied v1 conformance vectors; those finite cases do not establish complete language coverage.
- **Python distribution `maml-python` on PyPI.** The import package remains `maml` (`maml` on PyPI is an unrelated project). A `vX.Y.Z` tag builds through `.github/workflows/wheels.yml` and publishes with trusted publishing from `.github/workflows/deploy.yml`.
- **C++ scanner and pipeline CLIs** (`mamlscan`, `mamlpipe`) plus SIMD seed scanning on NEON and SSE2, with a correct memchr fallback when no vector path is selected.

[Unreleased]: https://github.com/mahmoudimus/maml/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/mahmoudimus/maml/releases/tag/v0.1.0
