# Export MAML v1 patterns and locators from IDA SigMaker

**Implementation brief for the ida-sigmaker agent** · Proposed, 2026-12-16

Reviewed against `ida-sigmaker@2929465` and `maml@90790b8`. The proposed SigMaker
interfaces below are new. The MAML calls in the examples exist today.

## Intent

A user picks a location in IDA, adjusts a signature and copies a locator that
recovers the intended address outside IDA. The preview must distinguish the
**anchor** where the bytes match from the **target** the caller wants back.
A unique call site can still identify the wrong function.

**Build the first release in SigMaker.** Keep SigMaker's indexed search and
wildcard policy. Use MAML v1 to compile and verify the exported result. No MAML
grammar, matcher, Cython or generator change is a prerequisite.

```mermaid
flowchart LR
    A[IDA analysis] --> B[SigMaker search and editor]
    B --> C[Edited bytes and mask]
    C --> D[Copy MAML pattern]
    A --> E[Reference evidence]
    B --> F[Requested target and actual strategy]
    C --> G[Locator exporter]
    E --> G
    F --> G
    G --> H[Check matching starts]
    H --> I[Run pipeline and compare target]
    I --> J[Copy verified locator]
```

## Goals and scope

Ship byte export and a useful semantic path together. Support the existing
architectures for byte export. Start semantic references with **x86-64 direct
near calls encoded as E8 plus a signed four-byte displacement**. Support
function-body locators where function metadata is available. Expose the same
behavior to the editor and headless clients.

Keep the existing search syntax, Project storage and rename logic unchanged.
Exclude automatic reference following, general instruction lifting, arbitrary
pipeline synthesis, new CPU decoders and automatic cross-build correspondence
from this release. Never send a semantic locator through SigMaker's byte parser.

## Round-trip invariant

**Every automatically generated locator must be human-readable, editable, and
executable through the same public language available to human authors.**

The exported MAML v1 source must specify both the anchor and the result to
return. For example, `E8 rel32(target) 48 85 C0` describes a match at the call
site. To return the callee, export the complete locator
`bytes("E8 rel32(target) 48 85 C0") -> capture("target")`.
Given the same image, scan scope and declared metadata, a C++ or Python
consumer must be able to compile and run the source without IDA, a generator
candidate, or private matcher state. If the selection rule cannot be expressed
faithfully, offer only the pattern and explain what is missing.

**First release.** Verify the exact exported source through the public compiler
as specified in §4. Keep explanations of mask choices and per-build verification
evidence separate from executable text. A consumer can run the text alone with
the declared inputs. It must repeat verification to establish uniqueness on a
new build.

**Later editor integration.** Importing and re-exporting a generated locator
without edits must preserve behavior. Formatting may change. On each supplied
build, compare matching starts, named captures and their kinds, and the final
typed result, miss or ambiguity. Preserve unsupported source verbatim in
read-only mode or decline the import. Never silently reduce a reference to
wildcards. An edit invalidates prior verification. Recompile and rerun §4 for
each build before reporting that the edited locator still recovers its target.

## 1. Two explicit export operations

| Operation | Input | Contract |
| --- | --- | --- |
| **Copy MAML pattern** | Current working signature | Preserve the selected bytes and masks. Return the matching start. Works without MAML installed. |
| **Copy MAML locator** | Working signature, generation intent, IDA facts, verification scope | Produce an executable pipeline with the requested result. Enable verified copy only after the checks in §4. |

### Byte formatting

Append `SignatureType.MAML = "maml"`. Keep existing enum order, settings,
format strings and defaults. Register the label and formatter, update the
preferred-format radio group and exercise both the editor and quick-copy path.
Reuse the whole-byte spelling already implemented by `X64DbgFormatter`.
Formatting must be deterministic, independent of the active database and free
of imports of MAML or UI services.

```python
# Proposed SigMaker API
format(result.signature, "maml")  # "E8 ?? ?? ?? ?? 48 85 C0"
```

| Comparison mask | Example for byte AB |
| --- | --- |
| FF | `AB` |
| F0 | `A?` |
| 0F | `?B` |
| 00 | `??` |

Emit uppercase tokens separated by one space. Each token consumes one byte.
Keep the existing generation model of exact bytes and whole-byte wildcards.
Preserve nibble masks when the input actually carries them, such as imported
search text. A boolean `SignatureByte.is_wildcard` cannot reconstruct them.
Reject unrepresentable masks. Preserve explicit trailing wildcards in the
working selection. Never infer references from a run of question marks.

### Locator selection

| User action and actual source | Example output | Expected value |
| --- | --- | --- |
| At cursor | `bytes("48 85 C0 74 ??")` | Anchor address |
| Copy selection | `bytes("AA BB ?? DD")` | Selection start, only after explicit verification |
| In function, body hit | `bytes("48 85 C0 74 ??") -> func` | Entry owning the matched span |
| From xrefs, direct call | `bytes("E8 rel32(target) 48 85 C0") -> capture("target")` | Referenced address |
| In function, fallback to xrefs | Same capture pipeline | Originally requested function entry |

Use `func` for an interior hit. `func:strict` would reject it. Never apply
`func` to the caller's match to recover the callee. Do not bake the current
distance from the prologue into the default locator. If ownership is unavailable,
offer a byte pattern and explain that entry recovery is unavailable.

Use `PipelineBuilder` and copy its `.source`. Use ASCII `->` and explicit
`capture("target")` for clarity. Current v1 checks final cardinality implicitly.
Do not emit a `unique` or `insn` stage. Do not use `nth(0)` to hide ambiguity.

## 2. Carry intent through generation and editing

Keep `Signature`, `GeneratedSignature`, `XrefGeneratedSignature` and existing
method signatures compatible. A separate immutable context can travel beside
each generated result. All fields below describe required information, not a
prescribed class layout.

| Information | Source and meaning |
| --- | --- |
| Requested result | Start, containing function entry, or selected reference target. Retain the original requested EA even when generation falls back. |
| Actual strategy | Cursor, range, function body or xref. Record per result and per xref row before rendering strings. |
| Anchor | Actual start EA, original bytes, current mask, instruction boundaries and selection limits. |
| Analysis | Architecture and mode, exact operand field, reference kind and destination evidence, owning function entry and disjoint spans where relevant. |
| Scope | Database identity and revision or snapshot digest, image base, eligible readable spans and requested segment restriction. |
| Result | Dialect, byte pattern, optional semantic pattern and pipeline, requirements, anchor count capped at two, observed anchor and target, status and diagnostic. |

Capture the target at the action boundary. `XrefFinder` currently retains the
source address on each result. The selected xref target cannot be recovered
reliably from a formatted row. The function workflow must carry its original
entry through the fallback path. Retain structured results until copy time.

The exporter consumes the **current** editor mask. Invalidate verification
after edits, undo, reset, row or scope changes, reanalysis, patching or rebasing.
Discard stale asynchronous results. Before copying a verified locator, ensure
the snapshot, bytes and analysis still agree. Preserve existing cancellation,
partial-result, clipboard and Recent behavior. A cancelled or unchecked result
must never gain a verified badge through formatting.

## 3. Promote a reference only with evidence

The analysis adapter owns IDA-specific types. For each eligible field record
the instruction start and length, operand identity, field offset and width,
encoding, base rule, observed target and evidence source. Unknown facts stay
unknown. The editor's operand highlights and `OperandProcessor.get_operand()`
are useful hints. The latter can cover everything from the first selected
operand to the end of the instruction, including a separate immediate.

For the first release, require all of the following for direct-call promotion.

1. IDA identifies a complete five-byte x86-64 direct call at the selected
   instruction boundary. The opcode is exact `E8` and the four field bytes
   are present and wildcarded. The selected code reference belongs to this
   operand. Exclude fall-through edges, indirect calls and partial selections.
2. The signed little-endian displacement resolves from the instruction end to
   the requested address. Compare in a single declared address space.
3. Replace precisely those four bytes with `rel32(target)`. Consume the
   operand and continue sequentially. Leave all other edits intact. Additional
   wildcarded references remain ordinary wildcards.
4. Reject a conflict with pinned exact bytes or an incomplete field. If
   generation trimmed required bytes, preserve them during a fresh generation
   attempt or decline the semantic export. Never silently extend an edited
   selection or change the requested result to the anchor.

Use the plain byte export as the explicit fallback. Give a reason when the
locator is unavailable. A pasted pattern without a trustworthy origin can
still be formatted.

## 4. Verify the exact artifact

**Count matching starts before projecting results.** Two sites can produce one
deduplicated capture or one enclosing entry. Both are ambiguous for this export
contract, even if running the pipeline alone returns one value.
This guarantee belongs to the verifier. A consumer requiring unique starts
must repeat the check on each new build before trusting the projected value.

1. Compile the emitted semantic pattern and the exact pipeline being copied.
   On an unchanged byte-only path use the byte pattern itself.
2. Verify the selected start with `Pattern.match_at`. For a reference, check
   capture presence, kind, address space and value against the requested target.
3. Require exactly one matching start across the entire selected scope, and
   require it to be the original anchor. Use `find_offsets(image, limit=2)`
   when positions suffice or `find_all(image, limit=2)` when captures are
   needed. A count-only preview may use `count(image, limit=2)`. Avoid running
   all three. `contains()` proves existence only.
4. Execute the copied pipeline on the same snapshot with the declared metadata.
   Require exactly one image address equal to the requested result. An empty
   result, error, unexpected value type or wrong target fails verification.
5. Show scope, count (`0`, `1`, `2+`), resolved address and required metadata
   separately. Distinguish unavailable, unchecked, ambiguous, wrong target,
   cancelled and verified. Include diagnostics for compilation and missing facts.
   Only report cross-build verification after repeating these checks against
   independent full scopes with known corresponding targets.

### Address and scope rules

- For a contiguous snapshot use `Image(data, base=first_ea)` in EA mode.
  `match.offset` is buffer-relative. Compare `image.base + match.offset`
  to the anchor EA. Relative captures and pipeline addresses already include
  the base. Convert IDA function entries, spans and instruction ranges to
  buffer-relative offsets exactly once. Ranges are half-open.
- A consumer may instead use an RVA-indexed image with base zero. Convert
  expected addresses consistently. Record the model. Generated text must
  contain no build-specific addresses. MAML generation APIs use base zero.
- SigMaker's segment buffer packs disjoint segments together. Never run
  relative arithmetic against packed offsets, search across a hole, or count
  matches in synthetic zero padding. MAML's `bytes` source scans the supplied
  buffer. Setting `Image.code` alone does not restrict its search scope.
- For disjoint spans, scan each eligible readable span independently with its
  own base, aggregate matching EAs up to two, then run the supported pipeline
  on the unique owning span. Supply complete local function metadata where
  required. If the entry lies outside that span, ownership conflicts, bytes
  are missing, or execution needs a different span, withhold verified status
  unless an equivalent address-preserving execution is available. A relative
  capture alone can point outside the source span.
- A segment-only proof stays segment-only. Scope is an invocation requirement,
  not encoded in `bytes("...")`. Display it beside copied text. Never claim
  whole-image uniqueness without checking that scope.

### Executable examples against current MAML

```python
from maml import Function, v1

# The matching instruction is at +1. The direct call targets +10.
image = v1.Image(bytes.fromhex("90 E8 04 00 00 00 48 85 C0 90 C3"), base=0x1000)
text = "E8 rel32(target) 48 85 C0"
hits = v1.Pattern(text).find_all(image, limit=2)
assert len(hits) == 1 and image.base + hits[0].offset == 0x1001
target = hits[0].capture("target")
assert target.kind == "ResolvedRelativeTarget"
assert target.space == "image" and target.value == 0x100A
builder = v1.PipelineBuilder().bytes(text).capture("target")
assert v1.Pipeline(builder.source).run(image).values[0].value == 0x100A

# Two distinct calls resolve to the same address. Reject this export.
duplicate = v1.Image(bytes.fromhex(
    "E8 0B 00 00 00 48 85 C0 E8 03 00 00 00 48 85 C0 C3"))
assert v1.Pattern(text).count(duplicate, limit=2) == 2
assert [v.value for v in builder.build().run(duplicate).values] == [16]

# A body anchor in a detached fragment belongs to the same entry.
body = v1.Image(bytes.fromhex("55 C3 00 00 48 85 C0 74 01 C3"),
                base=0x2000, functions=[Function(0, [(0, 2), (4, 10)])])
text = "48 85 C0 74 ??"
assert list(v1.Pattern(text).find_offsets(body, limit=2)) == [4]
assert v1.PipelineBuilder().bytes(text).func().build().run(body).values[0].value == 0x2000
```

## 5. Compatibility and delivery

Preserve single-file `sigmaker.py` installation and package imports. Expose
a top-level exporter or equivalent entry point available in both. Do not
require a `sigmaker.maml` submodule. Keep IDA UI probes and clipboard calls
out of the headless exporter. New configuration must be additive with safe
defaults. Keep existing formatter labels and indices stable.

Lazy-load `from maml import v1` for verification. The distribution is
`maml-python`. Detect the actual required API surface and report missing or
incompatible native extensions. Do not install packages at runtime. Basic
byte rendering remains available when verification is unavailable. Existing
SigMaker search, Project and batch exports must keep working.

## 6. Done looks like

| Fixture or action | Required observation |
| --- | --- |
| Single-file and package imports without MAML | Four existing formats unchanged. New byte formatter works. No import-time UI or installation attempt. |
| Edit, undo, reset and copy | Export reflects every working mask change. A stale verification cannot enable copy. Full text is copied even when preview is abbreviated. |
| Direct call and detached body above | Exact anchor and target are recovered. Repeat with a different image base. |
| Export and replay outside IDA | Compile the copied text in a fresh consumer with only the declared inputs. Recover the same anchor and target after discarding the generation record. |
| In-function fallback to a caller | Return the requested callee, never the caller entry. Selecting another xref row uses its own source. |
| Two calls, same captured target | Reject as `2+` matching starts even when the pipeline deduplicates to one value. |
| Negative displacement, truncation, edited field, wrong xref | Correct backward resolution. No promotion of partial, pinned or contradictory fields. |
| Unchecked range, cancelled operation, all wildcards | No false uniqueness or automatic verified copy. |
| Segment boundary and duplicate in another segment | No cross-hole hit. Segment proof can pass while the whole-image check fails. |
| Unsupported architecture, unavailable decoder or missing function spans | Byte export survives. Disable only the unsupported semantic action with a reason. |
| Search and Project regression | Existing byte parsers and saved projects round-trip unchanged. Semantic locator text stays separate. |

Deliver unit tests for rendering and intent, editor and embedding regressions,
and an integration lane using a real MAML build and synthetic images. Include
one IDALib fixture exercising actual xref discovery and the selected operand.
Report which tests used IDA, which used MAML and which were mocked or skipped.
Document the two copy actions, scope requirements and one runnable consumer.

## 7. MAML-side decisions and follow-ups

| Priority | MAML work | Why |
| --- | --- | --- |
| First release | No required source changes. Provide a tested compatible build of `maml-python` for the target interpreter and platform when enabling verification. | Existing `Image`, `Function`, `Pattern` and `PipelineBuilder` cover the bounded export. |
| First reusable addition | Consider a public decoder query returning instruction length and exact encoded operand field offsets, widths, signedness, relative base and operand identity through C++, Cython and Python. | Avoid separate byte-layout inference when adding general RIP-relative and branch support. The current token renderer returns text and length. |
| If cross-span execution becomes necessary | Design a sparse image or scoped execution API with distinct readable ranges and allowed match starts. | Preserve logical addresses, holes and noncontiguous function ownership while running one pipeline. |
| If several adapters need constrained discovery | Implement the proposed normalized analysis and constraint interfaces in MAML. | Allow the generator to consume required exact masks, allowed masks, reference policies and required fields without importing IDA. |

No new stage or dialect is needed for these follow-ups. Keep any decoder query
optional. For instruction-aware editing, first evaluate existing
`v1.instruction_decoder_available()` and `v1.instruction_token()`. A token
can match more encodings than the original byte mask. Require opt-in and fresh
verification. For RIP-relative operands with a trailing immediate, derive
`target_add = instruction_end - operand_end` from trusted field bounds.
A reference to a pointer slot identifies that slot. Reading its contents is
a separate operation.

### Later SigMaker milestones

| Capability | Condition for enabling it |
| --- | --- |
| Import and re-export | Round-trip a generated locator on two builds with different target addresses. Check equivalent results without edits. Then edit a mask to introduce a second hit on one build and require verification to flag that build as ambiguous. |
| Operand-level editing | Keep semantic annotations separate from comparison masks. Support undo, reset and fresh validation when switching between exact, wildcard, reference and instruction token. |
| More reference encodings | Prove the field's identity and width before emitting `rel8`, adjusted `rel32` or `ptr64`. Keep absolute pointer values distinct from image addresses. |
| Follow a reference | Require explicit selection, mapped destination and a destination-side pattern. `:follow` continues there without returning. |
| Cross-build ranking | Require supplied target correspondence and full scan scopes. Report evidence per build. Pasted excerpts can show agreement but cannot establish image-wide uniqueness. |

## Repository pointers and implementation discretion

Start in `ida-sigmaker/src/sigmaker/__init__.py`. Look for `SignatureType`,
`FORMATTER_MAP`, `_FORMAT_LABELS`, `SettingsForm`, `_SignatureEditor`,
`_action_create_xrefs`, `_run_find_function_sig`, `_validated_trimmed_signature`
and `InMemoryBuffer`. Protect `tests/unit_test_embedder.py` and existing
editor, Qt and IDALib contracts. The implementer chooses internal types, UI
placement and caching, provided the above behavior survives either install mode.

In MAML, consult the [current language and API](../../README.md),
[Python API](../../python/maml/v1.py), [function ranges](../../python/maml/_containers.py)
and [pipeline implementation](../../include/maml/v1_pipeline.hpp).
The [analysis adapter design](../generation-design.md) is a future proposal.
Use current v1 syntax when historical examples differ.
