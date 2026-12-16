#include <array>
#include <catch.hpp>
#include <maml/v1_generate.hpp>
#include <maml/v1_pipeline.hpp>
#include <maml/v1_token.hpp>
#include <random>
#include <string>

TEST_CASE("v1 pipeline cardinality: none is a miss, several are an error", "[v1][pipeline]") {
    const std::array<uint8_t, 2> bytes{ 0xAA, 0xAA };
    const maml::v1::Image image{ bytes };
    const auto error_message = [&](const std::string& source) {
        try {
            (void)maml::v1::Pipeline(source).run(image);
        } catch (const maml::v1::Error& error) {
            REQUIRE(error.code == "Cardinality");
            return std::string(error.what());
        }
        FAIL("a result count above one should be rejected");
        return std::string{};
    };

    const auto none = maml::v1::Pipeline("bytes(\"BB\")").run(image);
    REQUIRE_FALSE(none.ok());
    REQUIRE_FALSE(none.is_matches);
    REQUIRE(none.values.empty());
    REQUIRE(error_message("bytes(\"AA\")") == "pipeline requires exactly one result (found 2)");

    // `all` keeps every result and skips the cardinality check.
    const auto all = maml::v1::Pipeline("bytes(\"AA\") -> all").run(image);
    REQUIRE(all.is_matches);
    REQUIRE(all.matches.size() == 2);
    REQUIRE(maml::v1::Pipeline("bytes(\"AA\") -> limit(1)").run(image).values.size() == 1);
    REQUIRE_THROWS_AS(maml::v1::Pipeline("bytes(\"AA\") -> all -> limit(1)"), maml::v1::Error);
    REQUIRE_THROWS_AS(maml::v1::Pipeline("bytes(\"AA\") -> unique"), maml::v1::Error);
    REQUIRE_THROWS_AS(maml::v1::Pipeline("bytes(\"AA\") -> insn(\"read disp(d)\")"), maml::v1::Error);
}

TEST_CASE("v1 preserves reference values and continuation", "[v1]") {
    const std::array<uint8_t, 7> bytes{ 0xE8, 1, 0, 0, 0, 0x90, 0xCC };
    maml::v1::Image image{ bytes };
    const auto a = maml::v1::Pattern("E8 rel32(x) 90").find(image);
    REQUIRE(a);
    REQUIRE(a->offset == 0);
    REQUIRE(a->capture("x")->value == 6);
    REQUIRE(a->capture("x")->kind == "ResolvedRelativeTarget");
    REQUIRE(maml::v1::Pattern("E8 rel32(x):follow CC").match_at(image, 0));
    const maml::v1::Pattern follow("E8 rel32(x):follow CC");
    for (bool exhaustive : { false, true }) {
        REQUIRE(follow.find_offsets(image, 0, exhaustive) == std::vector<uint64_t>{ 0 });
        REQUIRE(follow.count(image, 0, exhaustive) == 1);
        REQUIRE(follow.contains(image, exhaustive));
    }
    REQUIRE_THROWS_AS(a->capture("typo"), maml::v1::Error);
}

TEST_CASE("v1 capture rollback covers failed branches and gap retries", "[v1]") {
    const std::array<uint8_t, 4> bytes{ 0xAA, 0xBB, 0xCC, 0xDD };
    maml::v1::Image image{ bytes };
    auto match = maml::v1::Pattern("AA (BB @(bad) EE | BB @(good) CC)").find(image);
    REQUIRE(match);
    REQUIRE_FALSE(match->capture("bad"));
    REQUIRE(match->capture("good")->value == 2);
    auto gap = maml::v1::Pattern("AA [0..2] @(here) DD").find(image);
    REQUIRE(gap->capture("here")->value == 3);
}

TEST_CASE("v1 checked arithmetic and explicit pointer mapping", "[v1]") {
    const std::array<uint8_t, 9> bytes{ 8, 0, 0, 0, 0, 0, 0, 0, 0xCC };
    maml::v1::Image image{ bytes };
    auto pointer = maml::v1::Pattern("ptr64(p)").match_at(image, 0);
    REQUIRE(pointer->capture("p")->value == 8);
    REQUIRE_FALSE(maml::v1::Pattern("ptr64(p):follow CC").match_at(image, 0));
    image.pointer_map[8] = 8;
    REQUIRE(maml::v1::Pattern("ptr64(p):follow CC").match_at(image, 0));
    image.base = UINT64_MAX;
    REQUIRE_FALSE(maml::v1::Pattern("rel8(p)").match_at(image, 0));
    REQUIRE_THROWS_AS(maml::v1::Reference(maml::v1::Encoding::AbsolutePointer64LE, 1), maml::v1::Error);
    REQUIRE_THROWS_AS(maml::v1::Reference(static_cast<maml::v1::Encoding>(99)), maml::v1::Error);
}

TEST_CASE("v1 pipeline distinguishes matches from projected targets", "[v1]") {
    const std::array<uint8_t, 11> bytes{ 0xE8, 5, 0, 0, 0, 0xE8, 0, 0, 0, 0, 0xCC };
    maml::v1::Image image{ bytes };
    auto result = maml::v1::Pipeline("bytes(\"E8 rel32(x)\") -> capture(\"x\")").run(image);
    REQUIRE(result.values.size() == 1);
    REQUIRE(result.values[0].value == 10);
    // The implicit result of a final match stage is its only capture ...
    REQUIRE(maml::v1::Pipeline("bytes(\"E8 rel32(x)\")").run(image).values == result.values);
    REQUIRE_FALSE(result.is_matches);
    // ... or its start address when it declares none; two starts are ambiguous.
    REQUIRE(maml::v1::Pipeline("bytes(\"CC\")").run(image).values[0].value == 10);
    try {
        (void)maml::v1::Pipeline("bytes(\"E8\")").run(image);
        FAIL("two match starts should be a Cardinality error");
    } catch (const maml::v1::Error& e) {
        REQUIRE(e.code == "Cardinality");
    }
    // Two captures with no explicit choice cannot name a result.
    try {
        (void)maml::v1::Pipeline("bytes(\"E8 rel32(x) @(y)\")");
        FAIL("two captures should be ambiguous");
    } catch (const maml::v1::Error& e) {
        REQUIRE(e.code == "InvalidSyntax");
    }
    REQUIRE_NOTHROW(maml::v1::Pipeline("bytes(\"E8 rel32(x) @(y)\") -> all"));
    REQUIRE_THROWS_AS(maml::v1::Pipeline("bytes(\"FF @(x)\") -> capture(\"typo\")"), maml::v1::Error);
}

TEST_CASE("v1 seeded execution agrees with exhaustive search", "[v1]") {
    std::mt19937 rng(42);
    for (auto text : { "AA ?? BB", "AA [0..3] @(x) CC", "AA rel8(x):follow CC", "AA rel8(x) BB", "(AA | BB) @(x)" }) {
        const maml::v1::Pattern pattern(text);
        for (size_t trial = 0; trial < 50; ++trial) {
            std::array<uint8_t, 64> bytes;
            for (auto& byte : bytes)
                byte = std::array<uint8_t, 6>{ 0xAA, 0xBB, 0xCC, 0, 1, 0xFF }[rng() % 6];
            const maml::v1::Image image{ bytes };
            REQUIRE(pattern.find_all(image) == pattern.find_all(image, 0, true));
        }
    }
}

TEST_CASE("v1 masked searches agree with exhaustive starts across lanes, tails and limits", "[v1][masked]") {
    using namespace maml::v1;
    std::mt19937 rng(413);
    std::vector<uint8_t> bytes(168, 0xAB);
    for (const auto text : { "AB AB", "?? A? ?? ?B ??", "?B AB A?", "?? ??", "?? A? ??", "AB", "?? 0? AB ?C ??" }) {
        const Pattern pattern(text);
        for (size_t n = 0; n < bytes.size(); ++n) {
            // Dense, overlapping hits, including the last legal start. Then
            // change interior bytes so anchor hits also include false positives.
            std::fill(bytes.begin(), bytes.end(), 0xAB);
            for (int trial = 0; trial < 2; ++trial) {
                if (trial)
                    for (auto& b : bytes)
                        b = std::array<uint8_t, 4>{ 0xAB, 0x0B, 0xAC, 0xAB }[rng() % 4];
                const Image image{ std::span<const uint8_t>(bytes).subspan(1, n), 0x140000000 };
                auto expected = pattern.find_all(image, 0, true);
                REQUIRE(pattern.find_all(image) == expected);
                REQUIRE(pattern.contains(image) == !expected.empty());
                REQUIRE(pattern.count(image) == expected.size());
                const size_t limit = 1 + n % 70;
                if (expected.size() > limit)
                    expected.resize(limit);
                REQUIRE(pattern.find_all(image, limit) == expected);
                std::vector<uint64_t> offsets;
                for (const auto& hit : expected)
                    offsets.push_back(hit.offset);
                REQUIRE(pattern.find_offsets(image, limit) == offsets);
                REQUIRE(pattern.count(image, limit) == offsets.size());
            }
        }
    }
}

TEST_CASE("v1 masked scans retain checked end addresses and skip unconstrained edges", "[v1][masked]") {
    using namespace maml::v1;
    std::vector<uint8_t> bytes(260, 0);
    const Pattern pattern("?? A? FF ?B ??");
    for (size_t offset : { 15, 32, 63, 80, 127, 255 }) {
        bytes[offset + 1] = 0xAF;
        bytes[offset + 2] = 0xFF;
        bytes[offset + 3] = 0x1B;
    }
    const Image image{ bytes, UINT64_MAX - 132 };
    const auto hits = pattern.find_all(image);
    REQUIRE(hits == pattern.find_all(image, 0, true));
    REQUIRE(hits.size() == 5);
    REQUIRE(hits.back().offset == 127);
    REQUIRE(pattern.find_all(Image{ bytes }).back().offset == 255);
    REQUIRE(pattern.find_all(Image{ bytes, UINT64_MAX }).empty());
}

TEST_CASE("v1 generator emits and verifies nibble masks", "[v1][generate]") {
    using namespace maml::v1;
    std::array<uint8_t, 128> a, b;
    a.fill(0xCC);
    b.fill(0xCC);
    const std::array<uint8_t, 9> calla{ 0xE8, 0xDB, 0xFF, 0xFF, 0xFF, 0x4C, 0x8B, 0xD1, 0x48 };
    const std::array<uint8_t, 9> callb{ 0xE8, 0xCB, 0xFF, 0xFF, 0xFF, 0x4C, 0x8B, 0xD7, 0x48 };
    std::copy(calla.begin(), calla.end(), a.begin() + 64);
    std::copy(callb.begin(), callb.end(), b.begin() + 96);
    const std::array<maml::generate::Range, 1> code{ { { 0, 128 } } };
    const std::array<maml::generate::Function, 1> fa{ { { 64, { { 64, 73 } } } } }, fb{ { { 96, { { 96, 105 } } } } };
    maml::v1::generate::Options options;
    options.prefer_short = false;
    const auto candidates = maml::v1::generate::verified({ a, code, {}, fa }, 32, { b, code, {}, fb }, 48, options);
    auto found = std::find_if(candidates.begin(), candidates.end(), [](const auto& c) {
        return c.pattern.find("D?") != std::string::npos;
    });
    REQUIRE(found != candidates.end());
    REQUIRE(found->target_capture == "target");
    REQUIRE(found->dialect == "maml-v1");
    REQUIRE(maml::v1::generate::resolve_consensus(a, { *found })[0].address == 32);
    REQUIRE(maml::v1::generate::resolve_consensus(b, { *found })[0].address == 48);
}

TEST_CASE("v1 strict function mapping checks each input", "[v1][pipeline]") {
    const std::array<uint8_t, 3> bytes{ 0xAA, 0xAA, 0xBB };
    const maml::v1::Image image{ bytes, 0x1000 };
    const std::array<maml::generate::Function, 1> functions{ { { 0, { { 0, 2 } } } } };
    auto loose = maml::v1::Pipeline("bytes(\"AA\") -> func:loose").run(image, {}, {}, functions);
    REQUIRE(loose.values.size() == 1);
    REQUIRE(loose.values[0].value == 0x1000);
    REQUIRE(loose.trace.back().stage == "func:loose");
    REQUIRE_THROWS_AS(maml::v1::Pipeline("bytes(\"AA\") -> func:strict").run(image, {}, {}, functions), maml::v1::Error);
    REQUIRE_THROWS_AS(maml::v1::Pipeline("bytes(\"BB\") -> func:strict").run(image, {}, {}, functions), maml::v1::Error);
    auto strict = maml::v1::Pipeline("bytes(\"AA AA\") -> func:strict").run(image, {}, {}, functions);
    REQUIRE(strict.values[0].value == 0x1000);
    REQUIRE(strict.trace.back().stage == "func:strict");
    REQUIRE_THROWS_AS(maml::v1::Pipeline("bytes(\"AA\") -> func:strict:loose"), maml::v1::Error);
}

TEST_CASE("v1 pipeline builder shares parsing and preserves prefixes", "[v1][pipeline]") {
    using namespace maml::v1;
    const std::array<uint8_t, 7> data{ 0xE8, 1, 0, 0, 0, 0x90, 0xCC };
    const Image image{ data };
    const std::array<maml::generate::Function, 2> functions{ { { 0, { { 0, 6 } } }, { 6, { { 6, 7 } } } } };
    const auto prefix = PipelineBuilder().bytes("E8 rel32(target):follow CC");
    const auto query = prefix.capture("target").func(FunctionMode::Strict);
    REQUIRE(prefix.source() == "bytes(\"E8 rel32(target):follow CC\")");
    const auto result = query.build().run(image, {}, {}, functions);
    const auto text = Pipeline("bytes(\"E8 rel32(target):follow CC\")\n -> capture(\"target\")\n -> func:strict").run(image, {}, {}, functions);
    REQUIRE(result.values.size() == 1);
    REQUIRE(result.values[0].value == text.values[0].value);
    REQUIRE(result.values[0].value == 6);
    REQUIRE_THROWS_AS(prefix.capture("typo").build(), Error);
    REQUIRE_THROWS_AS(prefix.read(3).build(), Error);
    REQUIRE_THROWS_AS(PipelineBuilder().build(), Error);
    REQUIRE_THROWS_AS(prefix.func(static_cast<FunctionMode>(99)), Error);
}

TEST_CASE("v1 pipeline builder quotes strings as data", "[v1][pipeline]") {
    using namespace maml::v1;
    const std::string text = "say \"hello\" -> unique \\ end";
    const auto bytes = std::span(reinterpret_cast<const uint8_t*>(text.data()), text.size() + 1);
    const std::array<maml::generate::Range, 1> rodata{ { { 0, text.size() + 1 } } };
    const auto result = PipelineBuilder().str(text).build().run(Image{ bytes }, {}, rodata);
    REQUIRE(result.values.size() == 1);
    REQUIRE(result.values[0].value == 0);
    REQUIRE(result.trace.size() == 1);
    REQUIRE_NOTHROW(PipelineBuilder().str("\n\t\x01").build());
}

TEST_CASE("v1 directional pipeline windows and builders", "[v1][pipeline]") {
    using namespace maml::v1;
    const std::array<uint8_t, 5> data{ 0xAA, 0x90, 0xCC, 0x90, 0xCC };
    const Image image{ data };
    const std::array<maml::generate::Range, 1> instructions{ { { 0, 2 } } };
    auto before = PipelineBuilder().bytes("CC").before("AA [0..4]", 0).all().build().run(image);
    REQUIRE(before.matches.size() == 1);
    REQUIRE(before.matches[0].offset == 0);
    auto query = PipelineBuilder().bytes("AA").after("CC", 2).all().build();
    REQUIRE_THROWS_AS(query.run(image), Error);
    auto after = query.run(image, {}, {}, {}, instructions);
    REQUIRE(after.matches.size() == 2);
    REQUIRE(after.matches[0].offset == 2);
    REQUIRE(after.matches[1].offset == 4);
    REQUIRE_THROWS_AS(Pipeline("bytes(\"AA\") -> before(\"CC\", within=-1)"), Error);
}

TEST_CASE("v1 string contains returns indexed string starts", "[v1][pipeline]") {
    using namespace maml::v1;
    const std::string text = "PrefixNeedleNeedle";
    const Image image{ std::span(reinterpret_cast<const uint8_t*>(text.c_str()), text.size() + 1) };
    const std::array<maml::generate::Range, 1> rodata{ { { 0, text.size() + 1 } } };
    auto result = PipelineBuilder().str("Needle", StringMatch::Contains).build().run(image, {}, rodata);
    REQUIRE(result.values.size() == 1);
    REQUIRE(result.values[0].value == 0);
    REQUIRE_FALSE(PipelineBuilder().str("Needle").build().run(image, {}, rodata).ok());
    REQUIRE_THROWS_AS(PipelineBuilder().str("Needle", static_cast<StringMatch>(99)).build(), Error);
    REQUIRE_FALSE(PipelineBuilder().str("").build().run(image, {}, rodata).ok());
    REQUIRE_THROWS_AS(PipelineBuilder().str("", StringMatch::Contains).build(), Error);
}

TEST_CASE("function spans preserve entries and exclude gaps", "[v1][pipeline]") {
    using namespace maml;
    std::array<uint8_t, 32> bytes{};
    bytes[0] = 0xAA;
    bytes[12] = bytes[24] = 0xBB;
    const std::array<generate::Function, 2> functions{ { { 0, { { 0, 4 }, { 24, 28 } } }, { 8, { { 8, 16 } } } } };
    v1::Image image{ bytes };
    auto result = v1::Pipeline("bytes(\"BB\") -> func -> all").run(image, {}, {}, functions);
    REQUIRE(result.values.size() == 2);
    REQUIRE(result.values[0].value == 0);
    REQUIRE(result.values[1].value == 8);
    result = v1::Pipeline("bytes(\"AA\") -> find(\"BB\") -> all").run(image, {}, {}, functions);
    REQUIRE(result.matches.size() == 1);
    REQUIRE(result.matches[0].offset == 24);
    REQUIRE_THROWS_AS(v1::Pipeline("bytes(\"BB\") -> func:strict").run(image, {}, {}, functions), v1::Error);
    generate::Image indexed{ bytes, {}, {}, functions };
    REQUIRE(generate::clamp_to_func(indexed, 25, 64) == 3);
    REQUIRE(generate::enclosing_function(indexed, 25)->entry == 0);
    REQUIRE_FALSE(generate::enclosing_function(indexed, 20));
    const std::array<generate::Function, 2> invalid{ { { 0, { { 0, 4 } } }, { 2, { { 2, 8 } } } } };
    REQUIRE_THROWS_AS(v1::Pipeline("bytes(\"AA\") -> func").run(image, {}, {}, invalid), v1::Error);
}

TEST_CASE("absolute pointer table traversal uses explicit address mappings", "[v1][pipeline][pointers]") {
    using namespace maml;
    std::vector<uint8_t> bytes(128, 0);
    const std::string name = "PitchUpStart";
    std::copy(name.begin(), name.end(), bytes.begin() + 16);
    auto store = [&](size_t at, uint64_t value) {
        for (int k = 0; k < 8; ++k)
            bytes[at + k] = uint8_t(value >> (8 * k));
    };
    constexpr uint64_t base = 0x140000000;
    store(48, base + 16);
    store(56, base + 96);
    v1::Image image{ bytes, base, { { base + 16, base + 16 }, { base + 96, base + 96 } } };
    std::array<generate::Range, 1> rodata{ { { 16, 32 } } }, data{ { { 48, 64 } } };
    std::array<generate::Function, 1> functions{ { { 96, { { 96, 112 } } } } };
    auto query = v1::PipelineBuilder().str(name).ptrrefs().offset(8).read_ptr().func(v1::FunctionMode::Strict).build();
    auto result = query.run(image, {}, rodata, functions, {}, data);
    REQUIRE(result.values.size() == 1);
    REQUIRE(result.values[0].value == base + 96);
    REQUIRE(result.trace[1].candidates == 18);
    REQUIRE(result.trace[1].mapped == 2);
    REQUIRE(result.trace[1].out == 1);
    image.pointer_map.erase(base + 96);
    REQUIRE_THROWS_AS(query.run(image, {}, rodata, functions, {}, data), v1::Error);
    REQUIRE_THROWS_AS(v1::Pipeline("str(\"PitchUpStart\") -> offset(-17)").run(image, {}, rodata), v1::Error);
}


namespace {
    std::vector<uint8_t> hex_bytes(std::string_view text) {
        std::vector<uint8_t> out;
        for (size_t i = 0; i < text.size();) {
            if (text[i] == ' ') {
                ++i;
                continue;
            }
            out.push_back(uint8_t(std::stoul(std::string(text.substr(i, 2)), nullptr, 16)));
            i += 2;
        }
        return out;
    }
    std::string capture_error(std::string_view pattern) {
        try {
            (void)maml::v1::Pattern(pattern);
        } catch (const maml::v1::Error& e) {
            return e.code;
        }
        return "";
    }
    // Does `pattern` match `hex` at offset 0 of a fresh image?
    bool matches_at_zero(std::string_view pattern, std::string_view hex) {
        const auto bytes = hex_bytes(hex);
        return maml::v1::Pattern(pattern).match_at(maml::v1::Image{ bytes }, 0).has_value();
    }
} // namespace

#if MAML_ENABLE_INSN
TEST_CASE("v1 instruction tokens match by access size and capture displacement", "[v1][pipeline][token]") {
    using namespace maml::v1;
    const std::vector<uint8_t> bytes{
        0x0F, 0x10, 0x81, 0x28, 0x02, 0x00, 0x00, // 0:  movups xmm0, [rcx+0x228]  (16-byte read)
        0xF3, 0x0F, 0x10, 0x81, 0x11, 0x01, 0x00, 0x00, // 7:  movss  xmm0, [rcx+0x111]  (4-byte read)
        0xC3 // 15: ret
    };
    const Image image{ bytes };
    const std::array<maml::generate::Function, 1> functions{ { { 0, { { 0, bytes.size() } } } } };
    const std::array<maml::generate::Range, 3> instructions{ { { 0, 7 }, { 7, 15 }, { 15, 16 } } };
    const auto run = [&](const std::string& source) {
        return Pipeline(source).run(image, {}, {}, functions, instructions);
    };

    // A 16-byte read resolves to the movups displacement, not the movss.
    auto r16 = run("bytes(\"C3\") -> func -> find(\"<movups vec, xmmword [gpr64+disp(d)]>\")");
    REQUIRE(r16.ok());
    REQUIRE(r16.values.size() == 1);
    REQUIRE(r16.values[0].value == 0x228);
    REQUIRE(r16.values[0].kind == "DisplacementValue");
    REQUIRE(r16.values[0].site == 0);

    // A 4-byte read resolves to the movss displacement instead.
    auto r4 = run("bytes(\"C3\") -> func -> find(\"<movss vec, dword [gpr64+disp(d)]>\")");
    REQUIRE(r4.ok());
    REQUIRE(r4.values[0].value == 0x111);
    REQUIRE(r4.values[0].site == 7);

    // The size is strict: neither read is a 2-byte access.
    REQUIRE_FALSE(run("bytes(\"C3\") -> func -> find(\"<movss vec, word [gpr64+disp(d)]>\")").ok());

    // Without a size both reads match: two distinct results.
    const std::string either = "bytes(\"C3\") -> func -> find(\"<* vec, [gpr64+disp(d)]>\")";
    try {
        (void)run(either);
        FAIL("two displacements should be a Cardinality error");
    } catch (const Error& e) {
        REQUIRE(e.code == "Cardinality");
    }
    REQUIRE(run(either + " -> all").matches.size() == 2);

    // Two captures in the final pattern need an explicit capture().
    REQUIRE_THROWS_AS(Pipeline("bytes(\"C3\") -> func -> find(\"<* vec, [gpr64+disp(a)]> <* vec, [gpr64+disp(b)]>\")"), Error);
}

TEST_CASE("v1 after(within=N) searches an instruction window", "[v1][pipeline][token]") {
    using namespace maml::v1;
    const std::vector<uint8_t> bytes{
        0x8B, 0x81, 0x10, 0x00, 0x00, 0x00, // 0:  mov   eax, [rcx+0x10]
        0xE8, 0x00, 0x00, 0x00, 0x00, // 6:  call  +0           (anchor)
        0xF3, 0x0F, 0x10, 0x81, 0x68, 0x01, 0x00, 0x00, // 11: movss xmm0, [rcx+0x168]
        0x8B, 0x81, 0x64, 0x01, 0x00, 0x00, // 19: mov   eax, [rcx+0x164]
        0xC3 // 25: ret
    };
    const Image image{ bytes };
    const std::array<maml::generate::Function, 1> functions{ { { 0, { { 0, bytes.size() } } } } };
    const std::array<maml::generate::Range, 5> instructions{ { { 0, 6 }, { 6, 11 }, { 11, 19 }, { 19, 25 }, { 25, 26 } } };
    const std::string read4 = "<* *, dword [gpr64+disp(d)]>";

    // Whole-function form sees all three 4-byte reads.
    auto whole = Pipeline("bytes(\"C3\") -> func -> find(\"" + read4 + "\") -> all").run(image, {}, {}, functions, instructions);
    REQUIRE(whole.matches.size() == 3);

    // The window starts after the anchor instruction. The mov at 19 starts 8
    // bytes after the call ends (11), so within=7 stops at the movss.
    auto near = Pipeline("bytes(\"E8 ?? ?? ?? ??\") -> after(\"" + read4 + "\", within=7)").run(image, {}, {}, {}, instructions);
    REQUIRE(near.values.size() == 1);
    REQUIRE(near.values[0].value == 0x168);
    REQUIRE(near.values[0].site == 11);

    // within is inclusive: 8 admits the mov at 19, and results stay in address order.
    auto wide = Pipeline("bytes(\"E8 ?? ?? ?? ??\") -> after(\"" + read4 + "\", within=8) -> all").run(image, {}, {}, {}, instructions);
    REQUIRE(wide.matches.size() == 2);
    REQUIRE(wide.matches[0].offset == 11);
    REQUIRE(wide.matches[1].offset == 19);

    // within=0 admits only the instruction right after the anchor.
    auto edge = Pipeline("bytes(\"E8 ?? ?? ?? ??\") -> after(\"" + read4 + "\", within=0)").run(image, {}, {}, {}, instructions);
    REQUIRE(edge.values[0].value == 0x168);

    // after needs the anchor to be a known instruction; find needs function metadata.
    REQUIRE_THROWS_AS(Pipeline("bytes(\"E8 ?? ?? ?? ??\") -> after(\"<*>\", within=7)").run(image), Error);
    REQUIRE_THROWS_AS(Pipeline("bytes(\"C3\") -> find(\"<*>\")").run(image), Error);

    // Builder spelling matches the parsed form.
    REQUIRE(PipelineBuilder().bytes("C3").after("<nop>", 7).all().source() == "bytes(\"C3\") -> after(\"<nop>\", within=7) -> all");
    REQUIRE_THROWS_AS(Pipeline("bytes(\"C3\") -> after(\"<nop>\", within=)"), Error);
    REQUIRE_THROWS_AS(Pipeline("bytes(\"C3\") -> after(\"<nop>\", span=4)"), Error);
}

TEST_CASE("v1 instruction boundaries prevent embedded-opcode matches", "[v1][token]") {
    using namespace maml;
    // movabs rax, 0x...20418B  -- the immediate hides `8B 41 20` (mov eax,[rcx+0x20]).
    const std::vector<uint8_t> bytes{ 0x48, 0xB8, 0x8B, 0x41, 0x20, 0, 0, 0, 0, 0, 0xC3 };
    const std::string query = "bytes(\"<mov gpr32, [gpr64+disp(d)]>\")";
    const std::array<generate::Range, 2> instructions{ { { 0, 10 }, { 10, 11 } } };

    // Without trusted boundaries a token decodes at every offset, so it finds the embedded one.
    REQUIRE(v1::Pipeline(query + " -> all").run(v1::Image{ bytes }).matches.size() == 1);

    // Instruction ranges passed to run() restrict tokens to real instruction starts.
    REQUIRE(v1::Pipeline(query + " -> all").run(v1::Image{ bytes }, {}, {}, {}, instructions).matches.empty());
    REQUIRE_FALSE(v1::Pipeline(query).run(v1::Image{ bytes }, {}, {}, {}, instructions).ok());

    // So does Image::instructions, and the recorded length must equal the decoded length.
    std::map<uint64_t, uint64_t> trusted{ { 0, 10 }, { 10, 11 } };
    v1::Image image{ bytes };
    image.instructions = &trusted;
    REQUIRE(v1::Pipeline(query + " -> all").run(image).matches.empty());
    trusted = { { 0, 2 }, { 2, 5 }, { 5, 11 } };
    REQUIRE(v1::Pipeline(query + " -> all").run(image).matches.size() == 1);
    trusted = { { 0, 2 }, { 2, 4 }, { 4, 11 } };
    REQUIRE(v1::Pipeline(query + " -> all").run(image).matches.empty());
    const v1::Pattern pattern("<mov gpr32, [gpr64+disp(d)]>");
    REQUIRE_FALSE(pattern.match_at(v1::Image{ bytes }, 2, 1000000, 0, UINT64_MAX, &trusted));
    const std::map<uint64_t, uint64_t> exact{ { 2, 5 } };
    REQUIRE(pattern.match_at(v1::Image{ bytes }, 2, 1000000, 0, UINT64_MAX, &exact));
    REQUIRE(pattern.find_all(v1::Image{ bytes }, 0, false, &exact).size() == 1);

    // after anchors must be recorded instructions; an anchor inside another one is rejected.
    REQUIRE_THROWS_AS(v1::Pipeline("bytes(\"8B 41 20\") -> after(\"<*>\", within=0)").run(v1::Image{ bytes }, {}, {}, {}, instructions), v1::Error);
    REQUIRE_THROWS_AS(v1::Pipeline("bytes(\"C3\") -> after(\"<*>\", within=0)").run(v1::Image{ bytes }), v1::Error);

    // An undecodable byte (06 is invalid in 64-bit mode) never matches <*>.
    REQUIRE_FALSE(matches_at_zero("<*>", "06 8B 41 20 C3"));
}

TEST_CASE("v1 displacement scalars are signed and carry their instruction site", "[v1][token]") {
    using namespace maml;
    const std::vector<uint8_t> bytes{ 0x8B, 0x41, 0xF8, 0x8B, 0x01, 0xC3 };
    const std::array<generate::Function, 1> functions{ { { 0, { { 0, 6 } } } } };
    const std::array<generate::Range, 3> instructions{ { { 0, 3 }, { 3, 5 }, { 5, 6 } } };
    const v1::Image image{ bytes, 0x140000000 };
    const std::string find = "bytes(\"C3\") -> func -> find(\"<mov gpr32, [gpr64+disp(d)]>\")";
    auto result = v1::Pipeline(find + " -> all").run(image, {}, {}, functions, instructions);
    REQUIRE(result.matches.size() == 2);
    REQUIRE(result.matches[0].capture("d")->as_signed() == -8);
    REQUIRE(result.matches[0].capture("d")->site == 0x140000000);
    // Zero is a field offset like any other.
    REQUIRE(result.matches[1].capture("d")->as_signed() == 0);
    REQUIRE(result.matches[1].capture("d")->site == 0x140000003);
    REQUIRE_THROWS_AS(v1::Value{}.as_signed(), v1::Error);
    REQUIRE_FALSE(v1::Value{}.site);

    // Other captures (a rip-relative target) carry no site.
    const auto call = hex_bytes("E8 05 00 00 00");
    const auto target = v1::Pattern("<call rel(f)>").match_at(v1::Image{ call }, 0);
    REQUIRE_FALSE(target->capture("f")->site);

    // Equal displacements at two instructions are two results, not one.
    const std::vector<uint8_t> twin{ 0x8B, 0x41, 0x10, 0x8B, 0x51, 0x10, 0xC3 };
    const std::array<generate::Function, 1> twin_functions{ { { 0, { { 0, 7 } } } } };
    const std::array<generate::Range, 3> twin_instructions{ { { 0, 3 }, { 3, 6 }, { 6, 7 } } };
    try {
        (void)v1::Pipeline(find).run(v1::Image{ twin }, {}, {}, twin_functions, twin_instructions);
        FAIL("equal displacements at two sites should be a Cardinality error");
    } catch (const v1::Error& e) {
        REQUIRE(e.code == "Cardinality");
    }
    auto both = v1::Pipeline(find + " -> all").run(v1::Image{ twin }, {}, {}, twin_functions, twin_instructions);
    REQUIRE(both.matches.size() == 2);
    REQUIRE(both.matches[0].capture("d")->value == both.matches[1].capture("d")->value);
    REQUIRE(both.matches[0].capture("d") != both.matches[1].capture("d"));
}

TEST_CASE("v1 instruction operands describe encoding facts, not object identity", "[v1][token]") {
    REQUIRE(matches_at_zero("<push rax>", "50"));
    REQUIRE(matches_at_zero("<push gpr64>", "50"));
    REQUIRE(matches_at_zero("<push>", "50"));           // mnemonic only: any operands
    REQUIRE_FALSE(matches_at_zero("<push rax, *>", "50")); // exact operand count
    REQUIRE_FALSE(matches_at_zero("<push rcx>", "50"));
    REQUIRE(matches_at_zero("<movsb>", "A4"));
    REQUIRE(matches_at_zero("<cmpxchg dword [gpr64+0x20], gpr32>", "0F B1 41 20"));
    REQUIRE_FALSE(matches_at_zero("<cmpxchg qword [gpr64+0x20], gpr32>", "0F B1 41 20"));
    // mov eax, [rax+rcx*4+0x10]
    REQUIRE(matches_at_zero("<mov eax, [rax+rcx*4+disp(d)]>", "8B 44 88 10"));
    REQUIRE(matches_at_zero("<mov eax, [%b+%i*4+0x10]>", "8B 44 88 10"));
    REQUIRE_FALSE(matches_at_zero("<mov gpr32, [gpr64+disp(d)]>", "8B 44 88 10")); // index must be absent
    REQUIRE_FALSE(matches_at_zero("<mov eax, [rax+rcx*8+0x10]>", "8B 44 88 10"));
    REQUIRE_FALSE(matches_at_zero("<mov eax, [rax+rcx*4+0x11]>", "8B 44 88 10"));
}

TEST_CASE("v1 instruction tokens regression: operands, literals and variables", "[v1][token][regression]") {
    // The accumulator is a visible operand of the short encodings.
    REQUIRE(matches_at_zero("<add rax, 0x400>", "48 05 00 04 00 00"));
    REQUIRE(matches_at_zero("<shl eax, cl>", "D3 E0"));
    REQUIRE(matches_at_zero("<cmp eax, imm>", "3D 10 00 00 00"));
    // Literals compare at the instruction's operand width.
    REQUIRE_FALSE(matches_at_zero("<add gpr64, 0x1234>", "48 83 C0 34"));
    REQUIRE(matches_at_zero("<add gpr64, 0x34>", "48 83 C0 34"));
    REQUIRE_FALSE(matches_at_zero("<push 0xFF>", "6A FF"));
    REQUIRE(matches_at_zero("<push -1>", "6A FF"));
    REQUIRE(matches_at_zero("<cmp eax, 0xFFFFFFFF>", "83 F8 FF"));
    REQUIRE(matches_at_zero("<cmp eax, -1>", "83 F8 FF"));
    REQUIRE_FALSE(matches_at_zero("<mov gpr8, 0x101>", "B3 01")); // does not fit: never matches
    REQUIRE(matches_at_zero("<mov gpr8, 0x01>", "B3 01"));
    REQUIRE(matches_at_zero("<nop>", "0F 1F 40 00"));
    // rip is not a general-purpose register, so it cannot bind a variable.
    REQUIRE_FALSE(matches_at_zero("<mov gpr, [%a+disp]>", "48 8B 05 10 00 00 00"));
    REQUIRE(matches_at_zero("<mov gpr, [rip+disp]>", "48 8B 05 10 00 00 00"));
    // fs/gs memory only matches when spelled.
    REQUIRE_FALSE(matches_at_zero("<mov gpr, [0x28]>", "64 48 8B 04 25 28 00 00 00"));
    REQUIRE(matches_at_zero("<mov rax, qword fs:[0x28]>", "64 48 8B 04 25 28 00 00 00"));
    // Variables are pattern-global: the second pop must reuse the push's register.
    REQUIRE_FALSE(matches_at_zero("(<push %a>){2} (<pop %a>){2}", "50 53 59 5A"));
    REQUIRE(matches_at_zero("(<push %a>){2} (<pop %a>){2}", "50 50 58 58"));
}

TEST_CASE("v1 register variable limit is 64", "[v1][token][regression]") {
    const auto pairs = [](int count) {
        std::string text;
        for (int k = 0; k < count; ++k)
            text += "<xchg %v" + std::to_string(2 * k) + ", %v" + std::to_string(2 * k + 1) + "> ";
        return text;
    };
    REQUIRE(capture_error(pairs(32)) == "");
    REQUIRE(capture_error(pairs(32) + "<nop>") == "");
    REQUIRE(capture_error(pairs(32) + "<mov %v0, %v63>") == "");
    REQUIRE(capture_error(pairs(32) + "<mov %v0, %extra>") == "ResourceLimit");
    REQUIRE(capture_error(pairs(33)) == "ResourceLimit");
}

TEST_CASE("v1 register variables bind the enclosing register", "[v1][token]") {
    // mov rcx,[rip+0]; test rcx,rcx; mov ecx,[rcx+0x10]
    const auto good = hex_bytes("48 8B 0D 00 00 00 00 48 85 C9 8B 49 10");
    const auto bad = hex_bytes("48 8B 0D 00 00 00 00 48 85 D2 8B 49 10");
    const maml::v1::Pattern p("<mov %a, [rip+rel(g)]> <test %a, %a> <mov gpr32, [%a+disp(f)]>");
    const auto m = p.match_at(maml::v1::Image{ good }, 0);
    REQUIRE(m);
    REQUIRE(m->capture("g")->value == 7);
    REQUIRE(m->capture("g")->kind == "ResolvedRelativeTarget");
    REQUIRE(m->capture("f")->value == 0x10);
    REQUIRE(m->capture("f")->kind == "DisplacementValue");
    REQUIRE(m->capture("f")->site == 10);
    REQUIRE_FALSE(p.match_at(maml::v1::Image{ bad }, 0));
    // A variable binds the 64-bit root: eax and rax are the same variable.
    REQUIRE(matches_at_zero("<mov %a, 1> <add %a, 2>", "B8 01 00 00 00 83 C0 02"));
    REQUIRE_FALSE(matches_at_zero("<mov %a, 1> <add %a, 2>", "B8 01 00 00 00 83 C1 02"));
}

TEST_CASE("v1 instruction tokens match register classes", "[v1][token]") {
    const maml::v1::Pattern p("<movzx gpr32, gpr8>");
    const auto sil = hex_bytes("44 0F B6 C6");
    const auto bpl = hex_bytes("44 0F B6 C5");
    const auto wide = hex_bytes("44 0F B7 C6"); // movzx r8d, si
    REQUIRE(p.match_at(maml::v1::Image{ sil }, 0));
    REQUIRE(p.match_at(maml::v1::Image{ bpl }, 0));
    REQUIRE_FALSE(p.match_at(maml::v1::Image{ wide }, 0));
    REQUIRE_FALSE(maml::v1::Pattern("<movzx r8d, sil>").match_at(maml::v1::Image{ bpl }, 0));
    REQUIRE(maml::v1::Pattern("<movzx r8d, bpl>").match_at(maml::v1::Image{ bpl }, 0));
}

TEST_CASE("v1 <*>{m..n} skips a bounded number of instructions", "[v1][token][quantifier]") {
    // mov rcx,[rip+0]; nop; xor eax,eax; test rcx,rcx
    const auto bytes = hex_bytes("48 8B 0D 00 00 00 00 90 31 C0 48 85 C9");
    const maml::v1::Image image{ bytes };
    REQUIRE(maml::v1::Pattern("48 8B 0D rel32(j) <*>{0..3} 48 85 C9").match_at(image, 0));
    REQUIRE(maml::v1::Pattern("48 8B 0D rel32(j) <*>{2} 48 85 C9").match_at(image, 0));
    REQUIRE_FALSE(maml::v1::Pattern("48 8B 0D rel32(j) <*>{0..1} 48 85 C9").match_at(image, 0));
    REQUIRE_FALSE(maml::v1::Pattern("48 8B 0D rel32(j) <*>{3} 48 85 C9").match_at(image, 0));
    // <...>? is optional too, with no whitespace before the quantifier.
    REQUIRE(maml::v1::Pattern("48 8B 0D rel32(j) <nop>? <xor>? 48 85 C9").match_at(image, 0));
}

TEST_CASE("v1 instruction tokens resolve relative operands and literals", "[v1][token]") {
    const auto call = hex_bytes("E8 05 00 00 00");
    const auto m = maml::v1::Pattern("<call rel(f)>").match_at(maml::v1::Image{ call, 0x1000 }, 0);
    REQUIRE(m);
    REQUIRE(m->capture("f")->value == 0x100A);
    const auto line = hex_bytes("41 B9 97 21 00 00 83 F8 FF");
    const maml::v1::Image li{ line };
    REQUIRE(maml::v1::Pattern("<mov r9d, 0x2197> <cmp eax, -1>").match_at(li, 0));
    REQUIRE(maml::v1::Pattern("<mov r9d, imm> <cmp eax, imm>").match_at(li, 0));
    REQUIRE_FALSE(maml::v1::Pattern("<mov r9d, 0x2198>").match_at(li, 0));
    REQUIRE_FALSE(maml::v1::Pattern("<mov r9d, rel>").match_at(li, 0));
    // A mnemonic alone matches any operands; <*> matches any instruction.
    REQUIRE(maml::v1::Pattern("<mov> <cmp>").match_at(li, 0));
    REQUIRE_FALSE(maml::v1::Pattern("<mov> <mov>").match_at(li, 0));
    REQUIRE(maml::v1::Pattern("<* r9d, *>").match_at(li, 0));
    REQUIRE(maml::v1::Pattern("<*> <*>").match_at(li, 0));
}

TEST_CASE("v1 memory operands check base, index, scale, size and displacement", "[v1][token]") {
    const auto bytes = hex_bytes("41 8B 8C 81 44 33 22 11"); // mov ecx,[r9+rax*4+0x11223344]
    const maml::v1::Image image{ bytes };
    const auto m = maml::v1::Pattern("<mov gpr32, dword [r9+rax*4+disp(field)]>").match_at(image, 0);
    REQUIRE(m);
    REQUIRE(m->capture("field")->value == 0x11223344);
    REQUIRE(maml::v1::Pattern("<mov ecx, [gpr64+%i*4+0x11223344]>").match_at(image, 0));
    REQUIRE(maml::v1::Pattern("<mov ecx, [*]>").match_at(image, 0));
    REQUIRE_FALSE(maml::v1::Pattern("<mov ecx, [r9+rax*8+disp]>").match_at(image, 0));
    REQUIRE_FALSE(maml::v1::Pattern("<mov ecx, [r9+disp]>").match_at(image, 0));      // index must be absent
    REQUIRE_FALSE(maml::v1::Pattern("<mov ecx, [r9+rax*4]>").match_at(image, 0));     // displacement must be zero
    REQUIRE_FALSE(maml::v1::Pattern("<mov ecx, qword [*]>").match_at(image, 0));
}

TEST_CASE("v1 variables are pattern-global, not per iteration", "[v1][token][quantifier]") {
    // lea rax,[rip+1]; mov [rip+0],rax; lea RCX/RAX,[rip+2]; mov [rip+0],RCX/RAX
    const auto other = hex_bytes("48 8D 05 01 00 00 00 48 89 05 00 00 00 00 48 8D 0D 02 00 00 00 48 89 0D 00 00 00 00");
    const auto same = hex_bytes("48 8D 05 01 00 00 00 48 89 05 00 00 00 00 48 8D 05 02 00 00 00 48 89 05 00 00 00 00");
    const maml::v1::Pattern p("(<lea %r, [rip+rel(fn)]> <mov [rip+disp], %r>){2}");
    REQUIRE_FALSE(p.match_at(maml::v1::Image{ other }, 0)); // %r stays rax for both iterations
    const auto m = p.match_at(maml::v1::Image{ same }, 0);
    REQUIRE(m);
    REQUIRE(m->capture("fn[0]")->value == 8);
    REQUIRE(m->capture("fn[1]")->value == 23);
}

TEST_CASE("v1 instruction token syntax errors", "[v1][token]") {
    REQUIRE(capture_error("<notamnemonic>") == "InvalidArgument");
    REQUIRE(capture_error("<mov foo, eax>") == "InvalidArgument");
    REQUIRE(capture_error("<lea rax, [rbx+rel(x)]>") == "InvalidArgument");
    REQUIRE(capture_error("<mov rax, rbx") == "InvalidSyntax");
    REQUIRE(capture_error("<mov [rax*3], eax>") == "InvalidArgument");
    REQUIRE(capture_error("<call rel(x)> <call rel(x)>") == "DuplicateCapture");
    // Removed forms: ptr, trailing ....
    REQUIRE(capture_error("<mov gpr32, dword ptr [rax]>") == "InvalidSyntax");
    REQUIRE(capture_error("<mov eax, ...>") == "InvalidSyntax");
    REQUIRE(capture_error("<mov ..., rax>") == "InvalidSyntax");
    // Whitespace before a token quantifier is an error: `{2}` is not a byte.
    REQUIRE(capture_error("<nop> {2}") == "InvalidSyntax");
}
#else
TEST_CASE("v1 core rejects instruction tokens without the decoder", "[v1][token]") {
    REQUIRE(capture_error("<nop>") == "UnsupportedFeature");
    REQUIRE_THROWS_AS(maml::v1::Pipeline("bytes(\"<nop>\")"), maml::v1::Error);
}
#endif

TEST_CASE("v1 {n} repeats an atom and indexes captures per iteration", "[v1][quantifier]") {
    const auto bytes = hex_bytes("AA 01 AA 02 AA 03 BB");
    const maml::v1::Image image{ bytes };
    const maml::v1::Pattern p("(AA rel8(x)){3} BB");
    REQUIRE(p.schema() == std::vector<std::string>{ "x[0]", "x[1]", "x[2]" });
    const auto m = p.match_at(image, 0);
    REQUIRE(m);
    REQUIRE(m->capture("x[0]")->value == 3);     // 2 + 1
    REQUIRE(m->capture("x[1]")->value == 6);     // 4 + 2
    REQUIRE(m->capture("x[2]")->value == 9);     // 6 + 3
    REQUIRE_FALSE(maml::v1::Pattern("(AA ??){2} BB").match_at(image, 0)); // exact count fails closed
    REQUIRE(maml::v1::Pattern("(AA ??){2} BB").find(image)->offset == 2);
    REQUIRE(maml::v1::Pattern("AA{1} 01").match_at(image, 0));
}

TEST_CASE("v1 {m..n} is greedy and optional iterations leave captures absent", "[v1][quantifier]") {
    const auto bytes = hex_bytes("AA 01 AA 02 BB");
    const maml::v1::Image image{ bytes };
    const maml::v1::Pattern p("(AA rel8(x)){1..3} BB");
    REQUIRE(p.schema().size() == 3);
    const auto m = p.match_at(image, 0);
    REQUIRE(m);
    REQUIRE(m->capture("x[1]"));
    REQUIRE_FALSE(m->capture("x[2]"));
    REQUIRE(maml::v1::Pattern("(AA ??){0..1} AA 02 BB").match_at(image, 0));
    REQUIRE_FALSE(maml::v1::Pattern("(AA ??){3..4} BB").match_at(image, 0));
}

TEST_CASE("v1 ? makes a group optional and ?? after a group stays a byte", "[v1][quantifier]") {
    const auto with = hex_bytes("48 8D 4B 10 41 B9 85 11 00 00 BA 00 04 00 00");
    const auto without = hex_bytes("48 8D 4B 10 BA 00 04 00 00");
    const maml::v1::Pattern p("48 8D 4B ?? (41 B9 ?? ?? 00 00)? BA 00 04 00 00");
    REQUIRE(p.match_at(maml::v1::Image{ with }, 0));
    REQUIRE(p.match_at(maml::v1::Image{ without }, 0));
    const auto b = hex_bytes("AA 77");
    REQUIRE(maml::v1::Pattern("(AA)??").match_at(maml::v1::Image{ b }, 0)); // byte wildcard, not a quantifier
    REQUIRE(maml::v1::Pattern("(AA)?? ").match_at(maml::v1::Image{ b }, 0));
    REQUIRE_FALSE(maml::v1::Pattern("(AA)??").match_at(maml::v1::Image{ hex_bytes("77 77") }, 0));
}

TEST_CASE("v1 ? and a single repetition keep plain capture names", "[v1][quantifier]") {
    using Names = std::vector<std::string>;
    REQUIRE(maml::v1::Pattern("(AA rel8(x))? BB").schema() == Names{ "x" });
    REQUIRE(maml::v1::Pattern("(AA rel8(x)){0..1} BB").schema() == Names{ "x" });
    REQUIRE(maml::v1::Pattern("(AA rel8(x)){1} BB").schema() == Names{ "x" });
    REQUIRE(maml::v1::Pattern("(AA rel8(x)){0..2} BB").schema() == Names{ "x[0]", "x[1]" });
    const auto bytes = hex_bytes("AA 01 BB");
    const auto m = maml::v1::Pattern("(AA rel8(x))? BB").match_at(maml::v1::Image{ bytes }, 0);
    REQUIRE(m);
    REQUIRE(m->capture("x")->value == 3);
}

TEST_CASE("v1 nested quantifiers index outer iteration first", "[v1][quantifier]") {
    const auto bytes = hex_bytes("AA 00 AA 00 BB AA 00 AA 00 BB");
    const maml::v1::Pattern p("((AA rel8(x)){2} BB){2}");
    REQUIRE(p.schema() == std::vector<std::string>{ "x[0][0]", "x[0][1]", "x[1][0]", "x[1][1]" });
    const auto m = p.match_at(maml::v1::Image{ bytes }, 0);
    REQUIRE(m);
    REQUIRE(m->capture("x[1][0]")->value == 7);
}

TEST_CASE("v1 quantifier errors and limits", "[v1][quantifier]") {
    REQUIRE(capture_error("AA @(c){2}") == "InvalidSyntax");
    REQUIRE(capture_error("(AA){0}") == "InvalidArgument");
    REQUIRE(capture_error("(AA){3..2}") == "InvalidArgument");
    REQUIRE(capture_error("(AA){256}") == "");
    REQUIRE(capture_error("(AA){257}") == "ResourceLimit");
    REQUIRE(capture_error("(AA){1025}") == "ResourceLimit");
    REQUIRE(capture_error("(AA rel8(x)){256}") == "");                                   // 256 captures
    REQUIRE(capture_error("(AA rel8(x) rel8(y)){129}") == "ResourceLimit");               // 258 captures
    REQUIRE(capture_error("((((AA BB CC DD){64}){64}){64})") == "ResourceLimit");         // expansion budget
    // The base name of an indexed capture stays reserved.
    REQUIRE(capture_error("(AA rel8(x)){2} rel8(x)") == "DuplicateCapture");
    REQUIRE(capture_error("rel8(x) (AA rel8(x)){2}") == "DuplicateCapture");
    REQUIRE(capture_error("(AA rel8(x)){2} rel8(y)") == "");
    // A quantifier attaches with no whitespace; `{2}` alone is not a byte.
    REQUIRE(capture_error("(AA) {2}") == "InvalidSyntax");
    REQUIRE(capture_error("AA {2}") == "InvalidSyntax");
    REQUIRE(capture_error("(AA) ? BB") == "InvalidSyntax");
}

TEST_CASE("v1 nested optional repeats stay within the checkpoint budget", "[v1][quantifier]") {
    const std::vector<uint8_t> bytes(600, 0xAA);
    const maml::v1::Image image{ bytes };
    const maml::v1::Pattern miss("(AA){0..256} (AA){0..256} CC");
    std::vector<uint8_t> tail(512, 0xAA);
    tail.push_back(0xCC);
    REQUIRE(miss.match_at(maml::v1::Image{ tail }, 0));
    std::vector<uint8_t> shorter(100, 0xAA);
    shorter.push_back(0xCC);
    REQUIRE(miss.match_at(maml::v1::Image{ shorter }, 0));
    const maml::v1::Pattern bare("(AA){0..256} (AA){0..256}");
    REQUIRE(bare.match_at(image, 0));
}

TEST_CASE("v1 generalize rejects patterns with quantified captures", "[v1][quantifier][generate]") {
    using maml::v1::Pattern;
    REQUIRE_FALSE(Pattern("CC (AA rel8(fn)){2} 11").generalize(Pattern("CC (AA rel8(fn)){2} 22")));
    REQUIRE(Pattern("CC AA 11").generalize(Pattern("CC AA 22")) == "CC AA ??");
}

TEST_CASE("v1 quantified captures project through pipelines", "[v1][quantifier][pipeline]") {
    const auto bytes = hex_bytes("CC AA 01 AA 02 AA 03 BB");
    const maml::v1::Image image{ bytes };
    auto r = maml::v1::Pipeline("bytes(\"CC (AA rel8(fn)){3} BB\") -> capture(\"fn[1]\")").run(image);
    REQUIRE(r.values.size() == 1);
    REQUIRE(r.values[0].value == 7);
    REQUIRE_THROWS_AS(maml::v1::Pipeline("bytes(\"CC (AA rel8(fn)){3} BB\") -> capture(\"fn[3]\")"), maml::v1::Error);
    // The base name is not a capture, and three captures make the implicit result ambiguous.
    REQUIRE_THROWS_AS(maml::v1::Pipeline("bytes(\"CC (AA rel8(fn)){3} BB\") -> capture(\"fn\")"), maml::v1::Error);
    REQUIRE_THROWS_AS(maml::v1::Pipeline("bytes(\"CC (AA rel8(fn)){3} BB\")"), maml::v1::Error);
    REQUIRE(maml::v1::Pipeline("bytes(\"CC (AA rel8(fn)){3} BB\") -> all").run(image).matches.size() == 1);
}

TEST_CASE("v1 seeded search through tokens and gaps agrees with exhaustive search", "[v1][seed]") {
    std::string chunk = "48 8B 41 10 45 33 C0 90 90 45 33 C0 90 8B 01 11 22 33 45 33 C0 ";
    std::string text;
    for (int k = 0; k < 8; ++k)
        text += chunk;
    const auto bytes = hex_bytes(text);
    const maml::v1::Image image{ bytes };
    std::vector<const char*> patterns{ "[0..3] 45 33 C0 90", "8B ?? [1..9] 45 33 C0" };
#if MAML_ENABLE_INSN
    patterns.push_back("<mov gpr, [gpr64+disp]> 45 33 C0");
    patterns.push_back("<*> <*> 45 33 C0");
#endif
    for (auto text_pattern : patterns) {
        const maml::v1::Pattern pattern(text_pattern);
        const auto seeded = pattern.find_all(image);
        INFO(text_pattern);
        REQUIRE_FALSE(seeded.empty());
        REQUIRE(seeded == pattern.find_all(image, 0, true));
    }
}

TEST_CASE("v1 stacked quantifiers miss within the default budget", "[v1][quantifier]") {
    // Flat lowering plus pruning of explored states: this used to need 8.7M steps.
    std::vector<uint8_t> bytes(600, 0xAA);
    const maml::v1::Image image{ bytes };
    const maml::v1::Pattern pattern("(AA){0..256} (AA){0..256} CC");
    REQUIRE_FALSE(pattern.match_at(image, 0));
    REQUIRE_FALSE(pattern.match_at(image, 0, 200000));
    bytes.push_back(0xCC);
    const auto hits = pattern.find_all(maml::v1::Image{ bytes });
    REQUIRE(hits.size() == 513); // starts 88..600 reach CC within 512 bytes
    REQUIRE(hits.front().offset == 88);
    REQUIRE(hits.back().offset == 600);
}

TEST_CASE("v1 pruning keeps first-match captures", "[v1][quantifier]") {
    // A long failing prefix forces pruning before the successful path.
    std::vector<uint8_t> bytes(300, 0xAA);
    bytes.insert(bytes.end(), { 0xBB, 0x05, 0xCC });
    const maml::v1::Pattern pattern("(AA){0..256} (AA){0..256} @(m) BB rel8(t) CC");
    const auto hit = pattern.match_at(maml::v1::Image{ bytes }, 0);
    REQUIRE(hit);
    REQUIRE(hit->captures.size() == 2);
    REQUIRE(hit->captures[0].data.value == 300);
    REQUIRE(hit->captures[1].data.value == 302 + 5);
}

TEST_CASE("v1 follow modifier accepts whitespace and rejects non-references", "[v1][grammar]") {
    REQUIRE(capture_error("E8 rel32(x) :follow CC") == "");
    REQUIRE(capture_error("E8 rel32(x)\n:follow CC") == "");
    REQUIRE(capture_error("E8 rel32(x):follow{2}") == "");
    REQUIRE(capture_error("(AA):follow") == "InvalidModifier");
    REQUIRE(capture_error("[1]:follow") == "InvalidModifier");
    REQUIRE(capture_error("@(x) :follow") == "InvalidModifier");
    REQUIRE(capture_error("AA:follow") == "InvalidModifier");
    REQUIRE(capture_error("E8 rel32(x):follow :follow") == "InvalidModifier");
    REQUIRE(capture_error("E8 rel32(x) {2}") == "InvalidSyntax");
}

TEST_CASE("v1 pipelines share one expansion budget", "[v1][pipeline][limits]") {
    // Each pattern compiles to 65,537 operations: three fit, four exceed 262,144.
    std::string source = "bytes(\"(AA{256}){256}\")";
    for (int k = 0; k < 2; ++k)
        source += " -> find(\"(AA{256}){256}\")";
    REQUIRE_NOTHROW(maml::v1::Pipeline(source));
    source += " -> find(\"(AA{256}){256}\")";
    try {
        maml::v1::Pipeline pipeline(source);
        FAIL("expected ResourceLimit");
    } catch (const maml::v1::Error& e) {
        REQUIRE(e.code == "ResourceLimit");
    }
}

#if MAML_ENABLE_INSN
TEST_CASE("v1 register variables keep high-byte registers apart", "[v1][token]") {
    REQUIRE_FALSE(matches_at_zero("<xor %a, %a>", "30 E0"));  // xor al, ah
    REQUIRE_FALSE(matches_at_zero("<mov %a, %a>", "88 C4"));  // mov ah, al
    REQUIRE(matches_at_zero("<xor %a, %a>", "30 C0"));        // xor al, al
    REQUIRE(matches_at_zero("<xor %a, %a>", "30 E4"));        // xor ah, ah
    REQUIRE(matches_at_zero("<mov %a, %a>", "48 89 C0"));     // mov rax, rax
}

TEST_CASE("v1 token memory sizes include tbyte and zmmword", "[v1][token]") {
    REQUIRE(matches_at_zero("<fld tbyte [rax]>", "DB 28"));
    // EVEX forms display the opmask register as an operand.
    REQUIRE(matches_at_zero("<vmovaps zmm0, k0, zmmword [rax]>", "62 F1 7C 48 28 00"));
    REQUIRE_FALSE(matches_at_zero("<vmovaps zmm0, k0, ymmword [rax]>", "62 F1 7C 48 28 00"));
}

TEST_CASE("v1 after reads boundaries from Image::instructions", "[v1][pipeline][token]") {
    using namespace maml::v1;
    const auto bytes = hex_bytes("64 48 8B 04 25 28 00 00 00 C3");
    const std::map<uint64_t, uint64_t> ends{ { 0, 9 }, { 9, 10 } };
    Image image{ bytes };
    image.instructions = &ends;
    const auto result = Pipeline("bytes(\"64 48\") -> after(\"C3\", within=4)").run(image);
    REQUIRE(result.values.size() == 1);
    REQUIRE(result.values[0].value == 9);
    REQUIRE_THROWS_AS(Pipeline("bytes(\"64 48\") -> after(\"C3\", within=4)").run(Image{ bytes }), Error);
}
#endif

#if MAML_ENABLE_INSN
TEST_CASE("v1 nonstack class excludes rsp and rbp bases", "[v1][token]") {
    REQUIRE(matches_at_zero("<mov gpr32, dword [nonstack+disp(f)]>", "8B 88 9C 08 00 00"));  // [rax+0x89c]
    REQUIRE_FALSE(matches_at_zero("<mov gpr32, dword [nonstack+disp(f)]>", "8B 4D 18"));     // [rbp+0x18]
    REQUIRE_FALSE(matches_at_zero("<mov gpr32, dword [nonstack+disp(f)]>", "8B 44 24 18"));  // [rsp+0x18]
    REQUIRE(matches_at_zero("<mov gpr32, dword [gpr64+disp(f)]>", "8B 4D 18"));
    REQUIRE(matches_at_zero("<mov gpr32, dword [rax+nonstack*4+disp(f)]>", "8B 84 88 10 00 00 00"));
    REQUIRE_FALSE(matches_at_zero("<mov nonstack, gpr64>", "48 89 E5"));                     // mov rbp, rsp
}
#endif

TEST_CASE("v1 follow after a quantifier is a modifier error", "[v1][grammar]") {
    REQUIRE(capture_error("90{2} :follow") == "InvalidModifier");
    REQUIRE(capture_error("(AA){2}:follow") == "InvalidModifier");
    REQUIRE(capture_error("E8 rel32(x){2} :follow") == "InvalidModifier");
    REQUIRE(capture_error("E8 rel32(x):follow{2}") == "");
}

#if MAML_ENABLE_INSN
TEST_CASE("v1 tokens accept mnemonic alternatives", "[v1][token]") {
    const char* both = "<movzx|movsx gpr32, byte [nonstack+disp(f)]>";
    REQUIRE(matches_at_zero(both, "0F B6 81 10 00 00 00"));       // movzx eax, byte [rcx+0x10]
    REQUIRE(matches_at_zero(both, "0F BE 81 10 00 00 00"));       // movsx eax, byte [rcx+0x10]
    REQUIRE_FALSE(matches_at_zero(both, "8A 81 10 00 00 00"));    // mov al, [rcx+0x10]
    REQUIRE_FALSE(matches_at_zero(both, "3A 81 10 00 00 00"));    // cmp al, [rcx+0x10]
    REQUIRE(matches_at_zero("<mov|lea>", "48 8D 41 08"));
    REQUIRE(capture_error("<mov|mov>") == "InvalidSyntax");
    REQUIRE(capture_error("<mov|nosuchop>") == "InvalidArgument");
    REQUIRE(capture_error("<mov|>") == "InvalidSyntax");
}

TEST_CASE("v1 register variables take a class per use", "[v1][token]") {
    // test byte [%o+0x10], 2 ; mov rax, [%o+0x18]
    const char* tied = "<test byte [%o:nonstack+0x10], 0x2> <mov rax, qword [%o+0x18]>";
    REQUIRE(matches_at_zero(tied, "F6 47 10 02 48 8B 47 18"));          // rdi
    REQUIRE_FALSE(matches_at_zero(tied, "F6 45 10 02 48 8B 45 18"));    // rbp
    REQUIRE_FALSE(matches_at_zero(tied, "F6 47 10 02 48 8B 46 18"));    // rdi then rsi
    REQUIRE(matches_at_zero("<mov %a:gpr32, %a:gpr32>", "89 C0"));
    REQUIRE_FALSE(matches_at_zero("<mov %a:gpr64, %a>", "89 C0"));
    REQUIRE(capture_error("<mov %a:vec, eax>") == "InvalidArgument");
    REQUIRE(capture_error("<mov %a:rax, eax>") == "InvalidArgument");
    REQUIRE(capture_error("<mov %a: gpr32, eax>") == "InvalidSyntax");
}
TEST_CASE("v1 disp8 and disp32 pin the encoded displacement width", "[v1][token]") {
    // movups [rcx+0x28],xmm0 (disp8) vs movups [rcx+0x20c],xmm0 (disp32)
    REQUIRE(matches_at_zero("<movups xmmword [rcx+disp8(f)], xmm0>", "0F 11 41 28"));
    REQUIRE_FALSE(matches_at_zero("<movups xmmword [rcx+disp8(f)], xmm0>", "0F 11 81 0C 02 00 00"));
    REQUIRE(matches_at_zero("<movups xmmword [rcx+disp32(f)], xmm0>", "0F 11 81 0C 02 00 00"));
    REQUIRE_FALSE(matches_at_zero("<movups xmmword [rcx+disp32(f)], xmm0>", "0F 11 41 28"));
    // a small value in the disp32 form is still disp32
    REQUIRE(matches_at_zero("<mov eax, dword [rcx+disp32]>", "8B 81 10 00 00 00"));
    REQUIRE_FALSE(matches_at_zero("<mov eax, dword [rcx+disp8]>", "8B 81 10 00 00 00"));
    REQUIRE(matches_at_zero("<mov eax, dword [rcx+disp]>", "8B 41 10"));
    REQUIRE_FALSE(matches_at_zero("<mov eax, dword [rcx+disp8]>", "8B 01"));  // no displacement
    REQUIRE(capture_error("<mov eax, dword [rcx+disp8+0x10]>") == "InvalidSyntax");
    REQUIRE(capture_error("<mov eax, dword [rcx+disp16]>") == "InvalidArgument");
    REQUIRE(capture_error("<mov eax, dword [rcx+disp64(f)]>") == "InvalidArgument");
    // [rbp] always encodes a zero disp8; RIP-relative and base-less SIB are disp32
    REQUIRE(matches_at_zero("<mov eax, dword [rbp+disp8]>", "8B 45 00"));
    REQUIRE(matches_at_zero("<mov eax, dword [rbp]>", "8B 45 00"));
    REQUIRE_FALSE(matches_at_zero("<mov eax, dword [rbp+disp32]>", "8B 45 00"));
    REQUIRE(matches_at_zero("<mov eax, dword [r13+disp8]>", "41 8B 45 00"));
    REQUIRE(matches_at_zero("<mov eax, dword [rcx*4+disp32]>", "8B 04 8D 10 00 00 00"));
    REQUIRE_FALSE(matches_at_zero("<mov eax, dword [rcx*4+disp8]>", "8B 04 8D 10 00 00 00"));
    // EVEX compressed disp8: one encoded byte, scaled value
    REQUIRE(matches_at_zero("<vmovups *, *, [rcx+disp8]>", "62 F1 7C 48 10 41 7F"));
    REQUIRE_FALSE(matches_at_zero("<vmovups *, *, [rcx+disp32]>", "62 F1 7C 48 10 41 7F"));
}
namespace {
    std::string render(std::string_view hex, maml::v1::TokenOptions options = {}) {
        const auto bytes = hex_bytes(hex);
        return maml::v1::instruction_token(maml::v1::Image{ bytes }, 0, options).text;
    }
    std::string render_error(std::string_view hex, maml::v1::TokenOptions options = {}, uint64_t at = 0) {
        const auto bytes = hex_bytes(hex);
        try {
            (void)maml::v1::instruction_token(maml::v1::Image{ bytes }, at, options);
        } catch (const maml::v1::Error& e) {
            return e.code;
        }
        return "";
    }
} // namespace
TEST_CASE("v1 instruction_token renders a token that matches its instruction", "[v1][token]") {
    using maml::v1::TokenOptions;
    const TokenOptions field{ "f" };
    // The capture is pinned to the width the instruction encodes.
    CHECK(render("0F 11 41 28", field) == "<movups xmmword [rcx+disp8(f)], xmm0>");
    CHECK(render("0F 11 81 0C 02 00 00", field) == "<movups xmmword [rcx+disp32(f)], xmm0>");
    CHECK(render("8B 01", field) == "<mov eax, dword [rcx+disp(f)]>"); // no displacement byte
    CHECK(render("8B 45 00") == "<mov eax, dword [rbp]>");
    CHECK(render("8B 44 88 10") == "<mov eax, dword [rax+rcx*4+0x10]>");
    CHECK(render("8B 04 8D 10 00 00 00") == "<mov eax, dword [rcx*4+0x10]>");
    CHECK(render("03 04 05 16 06 07 16") == "<add eax, dword [rax*1+0x16070616]>"); // index, no base
    CHECK(render("48 8B 45 F8") == "<mov rax, qword [rbp-0x8]>");
    CHECK(render("48 8D 4C 24 20") == "<lea rcx, [rsp+0x20]>");
    CHECK(render("65 48 8B 04 25 58 00 00 00") == "<mov rax, qword gs:[0x58]>");
    // RIP-relative and branch targets never become literals.
    CHECK(render("48 8B 05 10 00 00 00") == "<mov rax, qword [rip+rel]>");
    CHECK(render("48 8B 05 10 00 00 00", TokenOptions{ "t" }) == "<mov rax, qword [rip+rel(t)]>");
    CHECK(render("E8 00 00 00 00", TokenOptions{ "t" }) == "<call rel(t)>");
    // Immediates are read at operand width.
    CHECK(render("6A FF") == "<push -0x1>");
    CHECK(render("83 E1 F8") == "<and ecx, -0x8>");
    CHECK(render("B8 FF FF FF FF") == "<mov eax, -0x1>");  // signed, compared at 32 bits
    CHECK(render("B8 00 00 00 80") == "<mov eax, -0x80000000>");
    CHECK(render("B0 7F") == "<mov al, 0x7f>");
    TokenOptions any;
    any.any_immediate = true;
    any.any_displacement = true;
    CHECK(render("83 E1 F8", any) == "<and ecx, imm>");
    CHECK(render("8B 81 10 00 00 00", any) == "<mov eax, dword [rcx+disp32]>");
    TokenOptions general;
    general.generalize_registers = true;
    CHECK(render("48 8B 47 18", general) == "<mov gpr64, qword [nonstack+0x18]>");
    CHECK(render("8B 44 24 10", general) == "<mov gpr32, dword [rsp+0x10]>");
    CHECK(render("0F 11 41 28", general) == "<movups xmmword [nonstack+0x28], vec>");
    // EVEX compresses the displacement into one byte; the width follows the encoding.
    CHECK(render("62 F1 7C 48 10 41 01", field).find("[rcx+disp8(f)]") != std::string::npos);
    CHECK(render("C3") == "<ret>");
    CHECK(maml::v1::instruction_token(maml::v1::Image{ hex_bytes("0F 11 81 0C 02 00 00") }, 0).length == 7);
}
TEST_CASE("v1 instruction_token refuses what it cannot render", "[v1][token]") {
    using maml::v1::TokenOptions;
    CHECK(render_error("90", TokenOptions{ "f" }) == "InvalidArgument"); // nothing to capture
    CHECK(render_error("8B 01", TokenOptions{ "1f" }) == "InvalidArgument");
    CHECK(render_error("8B 01", {}, 2) == "InvalidAddress");
    CHECK(render_error("0F") == "InvalidAddress");
    // A relative target below address 0 cannot resolve, captured or not.
    CHECK(render_error("E8 F0 FF FF FF") == "InvalidAddress");
    CHECK(render_error("E8 F0 FF FF FF", TokenOptions{ "t" }) == "InvalidAddress");
    CHECK(render_error("00 35 F0 FF FF FF") == "InvalidAddress"); // add [rip-0x10], dh
}
#endif
