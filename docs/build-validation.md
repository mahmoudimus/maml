# Build validation, 2026-09-07

Host: macOS arm64, AppleClang 21, CPython 3.13.15. Package version: 0.1.0.

Function-modifier follow-up: the rebuilt native extension passes 572 Python
tests and 210 C++ cases (1,957 assertions), plus the 60 conformance vectors.
CLI checks confirm that `func:strict` rejects a mixed entry/interior input and
`func:loose` maps it to the enclosing entry. Package and sanitizer results below
are from the preceding generator validation, before this modifier change.

| Check | Result |
| --- | --- |
| CMake build, including scanner, pipeline, and durability tools | Passed |
| C++ suite | 209 cases, 1,949 assertions passed |
| Python suite, editable installation | 557 passed, no skips |
| Python suite, installed wheel rebuilt from the source distribution | 557 passed, no skips |
| MAML v1 JSONL adapter | All 60 unchanged conformance vectors passed in both environments |
| Native v1 tests under AddressSanitizer and UndefinedBehaviorSanitizer | 6 cases, 275 assertions passed |
| Installed wheel verification from `/tmp` | `site-packages` import, matching version, NEON, scanning and named-capture pipeline passed |
| README Python examples | Passed |
| README C++ examples against installed headers | Compiled and ran |
| GitHub workflows, `actionlint` | Passed |
| Distribution layout | One native extension; semantic headers, Python module, adapter, and Cython include shipped |
| Private file exclusion | No `_gitless` or `docs/spec` entries in distributions |

Commands used:

```sh
cmake --build build --parallel 4
ctest --test-dir build --output-on-failure
build/maml_tests --reporter compact
.venv/bin/python -m pytest tests/python -q
.venv/bin/python tools/check_conformance.py --adapter .venv/bin/python -m maml.v1_adapter
uv build --offline --out-dir /tmp/maml-v1-dist
uv pip install --offline --python /tmp/maml-v1-wheel-env/bin/python /tmp/maml-v1-dist/maml-0.1.0.tar.gz pytest lief
cmake --install build --prefix /tmp/maml-v1-install
actionlint .github/workflows/*.yml
```

The artifact environment ran `tools/verify_wheel.py --expect-simd neon`, the
full Python suite with `-o pythonpath=`, and the conformance adapter from `/tmp`.
That checks the installed artifact rather than the editable source package.

The conformance vectors exercise the semantic frontend through the native
extension. Separate tests cover complete pipelines, CLI dialect selection,
and seeded/exhaustive equivalence. These are bounded correctness checks;
they do not establish complete language coverage or real-image durability.
Semantic generation, named target selection, and paired-build nibble inference
are covered by the generator tests. Both nibble positions are tested for all
16 masks against all 256 byte values, with and without fixed literal seeds. Remote Windows/Linux CI and
cross-build durability runs were not executed during this change.

Pipeline builder follow-up: Python and C++ fluent builders use the existing v1
compiler. After rebuilding the C++ targets and Cython extension, all 580 Python
tests, 212 C++ cases (1969 assertions), and 60 conformance vectors passed.
CLI smoke checks resolved a followed reference with a nibble wildcard through
`mamlscan --dialect maml-v1`, and ran builder-generated and multiline source
through `mamlpipe --dialect maml-v1` with named projection and `func:strict`.
The installed-package and sanitizer results above predate this builder addition.

## Directional pipelines

On the checkout based on `e972280`, after rebuilding C++ tools and the Cython
extension, directional pipeline verification passed: 205 Python tests, 129 C++
cases (788 assertions), and all 60 existing conformance vectors. The 12 dedicated
Python directional tests cover both window directions, exact boundaries,
multiple results, base addresses, capture schemas, gap/alternative backtracking,
followed-reference endpoints, large-image bounded searches, invalid arguments,
and instruction metadata. CLI smoke checks returned two `after` matches and one
adjacent `before` match using an `instruction A B` manifest entry.

The conformance JSONL vectors still cover the existing matcher/projection
protocol; directional pipeline behavior is covered by the C++ and Python tests,
not those 60 vectors. Older test totals above predate removal of the unversioned
dialect. Installed-wheel and sanitizer verification were not repeated for this
change.

## String contains mode

After rebuilding C++ targets and the Cython extension, all 213 Python tests,
130 C++ cases (794 assertions), and 60 existing conformance vectors passed.
The added string-mode tests verify enclosing starts, repeated substring
occurrences, case sensitivity, explicit/default exact mode, builder parity,
invalid modes, rejection of empty contains needles, preserved exact empty needles,
keyword-only Python match_mode, typed C++ StringMatch, unchanged indexing requirements, and a
substring-to-xref pipeline. A `mamlpipe` smoke check returned the enclosing
start at offset zero for `str("ClearScripts", match="contains")`.
The existing JSONL vectors do not cover pipeline operations; those are tested
through the C++ and Python suites. No installed-wheel or sanitizer rerun was
performed for this change.

## Contiguous PE chained-unwind coverage

All 223 Python tests passed after adding 10 chained-coverage regressions. The
fixtures include the reported 69893 parent `[0x28292D0, 0x2829305)`, chained
fragment `[0x2829305, 0x282A2A6)`, and xref `0x2829B93`. The parser now yields
the single contiguous parent range through `0x282A2A6`. Separate execution
fixtures verify `func`, `func:strict`, and `find` within the extended tail.
Odd/even unwind-code padding, nested chains, table ordering, duplicates, bad
links, cycles, truncation, incompatible flags, executable coverage, and
conflicting primary entries are tested. Disconnected coverage is deliberately
not coalesced across gaps. These are synthetic fixtures; the actual 69893 PE
was not supplied or executed. No C++ runtime or binding changes were needed.

## Noncontiguous function coverage (initial validation)

Entry-plus-spans metadata passed all 238 Python tests and 131 C++ cases
(804 assertions), plus the existing 60 matcher/projection conformance vectors.
The 15 new Python tests cover separated tails, gap functions, strict entries,
full-metadata precedence, malformed ownership, a fragment before its entry,
generator string anchors and span-boundary clamping, and an actual synthetic PE
written to disk and loaded through both Python image interfaces.

The rebuilt CLI returned both parent entries for distinct matching functions and
searched only the selected parent's starts when a matching neighbor occupied the
gap. A wheel built from this checkout was installed into an isolated environment;
`tools/verify_wheel.py --expect-simd neon` passed, including a split-function
pipeline through the packaged native binding. No actual 69893 PE was supplied
and no live IDA integration was tested. The previous contiguous-only limitation
was superseded by this initial implementation. The compatibility projection in
that initial validation has since been removed; see the canonical API below.


## Canonical function metadata API

The final API uses `Function(entry, spans)` / `functions` throughout C++, Cython,
Python, the CLI, and generation. Range-only function input and the old CLI
`func BEGIN END` record are removed. `flatten_pe` returns five items, with full
function records as the fifth; native consumers must rebuild.

Validation passed 252 Python tests, 131 C++ cases (804 assertions), and the
existing 60 matcher/projection vectors. A middle-of-function signature in the
last of 12 chained chunks resolves to the outermost entry with a nonzero image
base, for unwind-code counts 0 through 6. Cycles, bad links, invalid primary
headers, and truncated unwind data never promote fragments to entries. The
pipeline searches all owned spans while leaving intervening functions distinct.
The CLI rejects the removed manifest format and accepts the full span format.

The rebuilt macOS arm64 wheel passed the installed-package smoke test outside
the checkout, including the split-function pipeline and NEON backend check.
These are synthetic layout and packaged execution tests, not a live test of
`GetEffectivePosition`, `wow_call_spoof`, or the supplied game's calling ABI.


## Absolute-pointer table traversal

Implemented `ptrrefs`, signed `offset(N)`, and `read_ptr` in the shared pipeline
executor and both typed builders. Python/Cython, C++, CLI manifests/trace,
PE loading, durability export, and JSONL conformance use the same explicit
pointer mapping semantics. `flatten_pe` now returns named `PEImage` metadata;
the five-item loader interface described above is superseded.

Validation: 285 Python tests, 132 C++ cases (811 assertions), and all 65
conformance vectors passed on macOS arm64. A rebuilt wheel installed into an
isolated environment passed scanning, split-function ownership, pointer-table
traversal, pointer trace, and NEON checks. Windows/Linux CI has not been run for
this change. The original 60 conformance vectors remain unchanged.

Real-image acceptance used `WowB-1.60.1.69893-devirt.exe` from build
1.60.1.69893, SHA-256 `d805f9302657ab15b51157fcbfa845447f62aabf32aa12bf0866148e1a1bf18d`. The disk PE preferred/source base
was `0x7ff722da0000` and the logical output base was zero. Mappings
were derived from full-width pointer slots in initialized non-code sections to
mapped section addresses; no base guessing or pointer truncation was used.

| String | Verified record RVA | Verified callback RVA |
| --- | ---: | ---: |
| `PitchUpStart` | `0x5727720` | `0x2232530` |
| `PitchUpStop` | `0x5727730` | `0x22328d0` |
| `PitchDownStart` | `0x5727740` | `0x2232c60` |
| `PitchDownStop` | `0x5727750` | `0x2233000` |

Each string produced one matching pointer slot, and `func:strict` accepted the
selected callback. Both the Python API and `mamlpipe` using exported manifests
returned the expected results. Each `ptrrefs` run inspected 63,885,984 complete
slots, mapped 283,244, and emitted one matching storage address. The tests locate
addresses; they do not invoke callbacks or rename an analysis database.

## Instruction-stage hardening, 2026-10-01

The x86-64 instruction stage now uses validated instruction metadata by default,
with explicit speculative linear decoding that stops on failure. Signed `disp`
captures, encoded-byte `disp_addr` captures, normalized memory operands, strict
constraints, and both builders are covered by regressions. Decoder-enabled
packages statically bundle pinned Zydis decoder sources and Zycore headers;
core profiles need none.

| Check | Result |
| --- | --- |
| macOS ARM64 C++ tools and full suite | 137 cases / 857 assertions passed |
| macOS ARM64 core-only C++ suite | 133 cases / 812 assertions passed |
| macOS ARM64 Python suite | 342 passed, no skips |
| Installed wheel built from the source distribution | 342 passed, no skips; 81 conformance vectors passed |
| AddressSanitizer and UndefinedBehaviorSanitizer | Full 137-case native suite passed |
| Core-only installed Python wheel | Decoder absent, byte/pointer pipelines work, instruction tokens reject with `UnsupportedFeature` |
| Installed CMake core and decoder consumers | Configure, link and execute on macOS ARM64 and Linux ARM64 |
| Isolated Linux ARM64 / GCC 14.2 / CPython 3.13 | C++ suite, 342 Python tests, 81 vectors, installed-package verifier passed |
| Distribution dependency inspection | One extension, original license notices, no external decoder dylib |
| Workflow lint | `actionlint` passed |

Boundary tests reject a window anchored inside a `movabs` immediate, mismatched
decoded lengths, overlapping instruction ranges, and cross-span encodings.
Operand tests distinguish stack/indexed/hidden accesses, conditional writes,
zero and negative displacements, and scaled AVX-512 disp8 encodings. Native and
Python projection order agree for signed values. CLI output retains negative
signs and requires explicit boundary metadata unless linear mode is requested.
Incremental enabled/disabled/enabled Python builds retain the requested
capability each time. Installed CMake profiles also pass strict C11 builds with
C extensions disabled, including Linux installations using `lib64`.

These are synthetic regression, sanitizer, and packaging checks. No real-game
field identities or data-flow relationships were certified. Windows runners
and the remote GitHub CI matrix have not been executed for this working-tree
change; the configured jobs build the bundled decoder without system packages.
