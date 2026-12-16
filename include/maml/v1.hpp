// SPDX-License-Identifier: BSL-1.0 OR MIT
#pragma once
#include "decode.hpp"
#include "mamlscan.hpp"
#include <bit>
#include <functional>
#include <unordered_set>
#ifndef MAML_MEMO_AFTER_STEPS
    // Steps one match attempt runs before it starts pruning revisited states.
    #define MAML_MEMO_AFTER_STEPS 4096
#endif
#include <charconv>
#include <map>
#include <set>
#include <tuple>

namespace maml::v1 {
    inline constexpr std::string_view dialect = "maml-v1";
    struct Error : std::runtime_error {
        std::string code;
        size_t position;
        Error(std::string c, std::string message, size_t p = 0)
            : std::runtime_error(std::move(message)), code(std::move(c)), position(p) {}
    };
    struct Value {
        uint64_t value = 0;
        std::string kind = "CursorAddress", space = "image";
        // The instruction a DisplacementValue was decoded from. Two equal
        // displacements at different instructions are different results.
        std::optional<uint64_t> site;
        // Keep full-width address storage; displacement scalars use signed bits.
        bool is_signed() const {
            return kind == "DisplacementValue";
        }
        int64_t as_signed() const {
            if (!is_signed())
                throw Error("InvalidType", "Value is not a signed displacement");
            return std::bit_cast<int64_t>(value);
        }
        auto operator<=>(const Value& other) const {
            // Numeric ordering agrees with Python while retaining uint64 addresses.
            const bool negative = is_signed() && as_signed() < 0;
            const bool other_negative = other.is_signed() && other.as_signed() < 0;
            return std::tuple{ !negative, value, kind, space, site } <=> std::tuple{ !other_negative, other.value, other.kind, other.space, other.site };
        }
        bool operator==(const Value&) const = default;
    };
    struct NamedCapture {
        std::string name;
        Value data;
        bool operator==(const NamedCapture&) const = default;
    };
    struct Match {
        uint64_t offset = 0;
        std::vector<std::string> schema;
        std::vector<NamedCapture> captures;
        std::optional<Value> capture(std::string_view name) const {
            if (std::find(schema.begin(), schema.end(), name) == schema.end())
                throw Error("UnknownCapture", "Unknown capture: " + std::string(name));
            for (const auto& c : captures)
                if (c.name == name)
                    return c.data;
            return std::nullopt;
        }
        bool operator==(const Match&) const = default;
    };
    struct Image {
        std::span<const uint8_t> bytes;
        uint64_t base = 0;
        std::map<uint64_t, uint64_t> pointer_map;
        // Trusted instruction boundaries (start offset -> end offset). When
        // present, instruction tokens only match at a known start with the
        // recorded length, so a token never decodes from inside another
        // instruction.
        const std::map<uint64_t, uint64_t>* instructions = nullptr;
        std::optional<uint64_t> mapped_pointer(uint64_t raw) const {
            auto it = pointer_map.find(raw);
            if (it == pointer_map.end() || !readable(it->second))
                return std::nullopt;
            return it->second;
        }
        bool readable(uint64_t address) const {
            return address >= base && address - base < bytes.size();
        }
    };
    inline bool add(uint64_t a, uint64_t b, uint64_t& out) {
        if (b > UINT64_MAX - a)
            return false;
        out = a + b;
        return true;
    }
    inline bool add_signed(uint64_t a, int64_t b, uint64_t& out) {
        if (b >= 0)
            return add(a, uint64_t(b), out);
        const uint64_t magnitude = uint64_t(-(b + 1)) + 1;
        if (a < magnitude)
            return false;
        out = a - magnitude;
        return true;
    }
    enum class Encoding { SignedRelative8LE,
        SignedRelative32LE,
        AbsolutePointer64LE };
    enum class Continuation { Sequential,
        Target };
    class Reference {
        Encoding encoding_;
        int64_t adjustment_;

    public:
        Reference(Encoding e, int64_t adjustment = 0) : encoding_(e), adjustment_(adjustment) {
            if (e != Encoding::SignedRelative8LE && e != Encoding::SignedRelative32LE &&
                e != Encoding::AbsolutePointer64LE)
                throw Error("InvalidReferencePolicy", "Unknown reference encoding");
            if (e == Encoding::AbsolutePointer64LE && adjustment)
                throw Error("InvalidReferencePolicy", "ptr64 has no target_add");
        }
        Encoding encoding() const {
            return encoding_;
        }
        int64_t target_add() const {
            return adjustment_;
        }
        size_t width() const {
            switch (encoding_) {
            case Encoding::SignedRelative8LE: return 1;
            case Encoding::SignedRelative32LE: return 4;
            case Encoding::AbsolutePointer64LE: return 8;
            }
            throw Error("InvalidReferencePolicy", "Unknown encoding");
        }
        bool resolve(uint64_t raw, uint64_t end, uint64_t& target) const {
            if (encoding_ == Encoding::AbsolutePointer64LE) {
                target = raw;
                return true;
            }
            const unsigned bits = unsigned(width() * 8);
            const int64_t displacement = (raw & (uint64_t(1) << (bits - 1)))
                                             ? int64_t(raw) - (int64_t(1) << bits)
                                             : int64_t(raw);
            return add_signed(end, displacement, target) && add_signed(target, adjustment_, target);
        }
    };
    namespace detail {
        enum class Op { Byte,
            Gap,
            Capture,
            Reference,
            Split,
            Jump,
            Accept,
            Insn };
        struct Instruction {
            Op op = Op::Accept;
            uint8_t mask = 0, value = 0;
            uint64_t min = 0, max = 0;
            size_t id = 0, target = 0;
            Reference reference{ Encoding::SignedRelative32LE };
            Continuation continuation = Continuation::Sequential;
        };

        // Both scanners report starts in order. Only full matches need the
        // schema and named captures. With no destination we just count hits.
        struct ScanOutput {
            size_t limit;
            std::vector<Match>* matches = nullptr;
            std::vector<uint64_t>* offsets = nullptr;
            size_t count = 0;

            bool emit(uint64_t start, Match* full = nullptr) {
                if (matches)
                    matches->push_back(full ? std::move(*full) : Match{ start, {}, {} });
                else if (offsets)
                    offsets->push_back(start);
                ++count;
                return limit && count == limit;
            }

            void all_starts(size_t starts) {
                const size_t n = limit ? std::min(starts, limit) : starts;
                if (matches)
                    matches->reserve(n);
                else if (offsets)
                    offsets->reserve(n);
                else {
                    count = n;
                    return;
                }
                for (size_t pos = 0; pos < n; ++pos)
                    emit(pos);
            }
        };

        // A flat sequence of byte instructions can be checked without entering
        // the VM. Keep original positions so wildcard edges still consume bytes.
        class MaskedScan {
            struct Byte {
                uint8_t mask, value;
                bool matches(uint8_t input) const {
                    return (input & mask) == value;
                }
            };
            std::vector<Byte> bytes;
            size_t first = 0, last = 0;

            bool verify(const uint8_t* data, size_t start, ScanOutput& out) const {
                for (size_t j = first + 1; j < last; ++j)
                    if (!bytes[j].matches(data[start + j]))
                        return false;
                return out.emit(start);
            }

#if defined(MAML_SIMD_NEON) || defined(MAML_SIMD_SSE2)
#if defined(MAML_SIMD_NEON)
            using Vector = uint8x16_t;
            struct Anchor {
                Vector mask, value;
                explicit Anchor(Byte b) : mask(vdupq_n_u8(b.mask)), value(vdupq_n_u8(b.value)) {}
                Vector compare(const uint8_t* p) const {
                    return vceqq_u8(vandq_u8(vld1q_u8(p), mask), value);
                }
            };
            static Vector both(Vector a, Vector b) { return vandq_u8(a, b); }
            static Vector either(Vector a, Vector b) { return vorrq_u8(a, b); }
            // Compress each matching byte into four adjacent set bits.
            static uint64_t lanes(Vector v) {
                return vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(v), 4)), 0);
            }
            static constexpr unsigned lane_bits = 4;
#else
            using Vector = __m128i;
            struct Anchor {
                Vector mask, value;
                explicit Anchor(Byte b) : mask(_mm_set1_epi8(static_cast<char>(b.mask))),
                                          value(_mm_set1_epi8(static_cast<char>(b.value))) {}
                Vector compare(const uint8_t* p) const {
                    return _mm_cmpeq_epi8(_mm_and_si128(_mm_loadu_si128(reinterpret_cast<const Vector*>(p)), mask), value);
                }
            };
            static Vector both(Vector a, Vector b) { return _mm_and_si128(a, b); }
            static Vector either(Vector a, Vector b) { return _mm_or_si128(a, b); }
            static unsigned lanes(Vector v) { return static_cast<unsigned>(_mm_movemask_epi8(v)); }
            static constexpr unsigned lane_bits = 1;
#endif
            // Leave lane enumeration, verification and Match allocation off
            // the common path. Visit groups and lanes in increasing order.
            template <typename... Groups>
#if defined(__GNUC__) || defined(__clang__)
            [[gnu::cold, gnu::noinline]]
#elif defined(_MSC_VER)
            __declspec(noinline)
#endif
            bool verify_groups(const uint8_t* data, size_t start, ScanOutput& out, Groups... groups) const {
                auto visit = [&](Vector group) {
                    auto bits = lanes(group);
                    while (bits) {
                        const unsigned lane = std::countr_zero(bits) / lane_bits;
                        if (verify(data, start + lane, out))
                            return true;
                        constexpr auto mask = (decltype(bits){ 1 } << lane_bits) - 1;
                        bits &= ~(mask << (lane_bits * lane));
                    }
                    start += 16;
                    return false;
                };
                return (visit(groups) || ...);
            }
#endif

        public:
            void compile(std::span<const Instruction> code) {
                if (code.empty() || !std::all_of(code.begin(), code.end(), [](const auto& i) { return i.op == Op::Byte; }))
                    return;
                bytes.reserve(code.size());
                for (const auto& i : code)
                    bytes.push_back({ i.mask, i.value });
                while (first < bytes.size() && !bytes[first].mask)
                    ++first;
                last = bytes.size() - 1;
                while (last > first && !bytes[last].mask)
                    --last;
            }

            bool available() const { return !bytes.empty(); }

            void scan(const Image& image, ScanOutput& out) const {
                // Accept checks the cursor *after* the last byte as well.
                const size_t size = static_cast<size_t>(std::min<uint64_t>(image.bytes.size(), UINT64_MAX - image.base));
                if (size < bytes.size())
                    return;
                const size_t starts = size - bytes.size() + 1;
                if (first == bytes.size()) {
                    out.all_starts(starts);
                    return;
                }
                auto data = image.bytes.data();
                size_t pos = 0;
#if defined(MAML_SIMD_NEON) || defined(MAML_SIMD_SSE2)
                const Anchor a(bytes[first]), b(bytes[last]);
                auto compare = [&](size_t i) {
                    return both(a.compare(data + i + first), b.compare(data + i + last));
                };
                // Count legal starts, not remaining bytes. Even the last
                // anchor of the fourth load is then inside the image.
                for (; starts - pos >= 64; pos += 64) {
                    const auto g0 = compare(pos), g1 = compare(pos + 16);
                    const auto g2 = compare(pos + 32), g3 = compare(pos + 48);
                    if (lanes(either(either(g0, g1), either(g2, g3))) &&
                        verify_groups(data, pos, out, g0, g1, g2, g3))
                        return;
                }
                for (; starts - pos >= 16; pos += 16) {
                    const auto group = compare(pos);
                    if (lanes(group) && verify_groups(data, pos, out, group))
                        return;
                }
#endif
                for (; pos < starts; ++pos)
                    if (bytes[first].matches(data[pos + first]) && bytes[last].matches(data[pos + last]) &&
                        verify(data, pos, out))
                        break;
            }
        };

        // ---- instruction tokens: <mnemonic operand, ...> ----
        // A token decodes one instruction at the cursor. Without an operand
        // list it matches any operands; with one, it matches every operand
        // Intel syntax displays, in order. Registers match exactly, by class,
        // or through a pattern-wide %variable bound to the 64-bit general
        // purpose register on first use. disp(name) captures a
        // DisplacementValue whose site is the instruction; rel(name) captures
        // a ResolvedRelativeTarget.
        struct RegSpec {
            enum class Kind { Any,
                Exact,
                Class,
                Var } kind = Kind::Any;
            std::string name;
            bool any_gpr = false;
            bool nonstack = false; // gpr64 other than rsp and rbp
            decode::RegisterClass cls = decode::RegisterClass::None;
            size_t var = 0;
            std::optional<decode::RegisterClass> var_cls; // %name:class
            bool var_any_gpr = false;
        };
        struct OperandSpec {
            enum class Kind { Any,
                Register,
                Immediate,
                Relative,
                Memory } kind = Kind::Any;
            RegSpec reg;
            std::optional<int64_t> imm;
            std::optional<size_t> capture;
            unsigned size = 0;
            std::string segment; // "", "fs" or "gs"
            bool any_memory = false;
            std::optional<RegSpec> base, index;
            unsigned scale = 1;
            enum class Disp { None,
                Any,
                Literal,
                Capture,
                Relative } disp = Disp::None;
            int64_t disp_value = 0;
            unsigned disp_bits = 0; // disp8 / disp32: required encoded width; 0: any
        };
        struct InsnToken {
            std::vector<std::string> mnemonics; // empty: any mnemonic
            std::optional<std::vector<OperandSpec>> operands; // nullopt: any operands
            bool has_capture = false;
        };
        inline constexpr size_t max_token_operands = 8;
        inline constexpr size_t max_variables = 64;
        inline bool is_gpr(decode::RegisterClass c) {
            using decode::RegisterClass;
            return c == RegisterClass::Gpr8 || c == RegisterClass::Gpr16 || c == RegisterClass::Gpr32 || c == RegisterClass::Gpr64;
        }
        inline bool reg_matches(const RegSpec& spec, std::string_view reg, std::string_view root, decode::RegisterClass cls,
            std::vector<std::string_view>& vars) {
            switch (spec.kind) {
            case RegSpec::Kind::Any: return true;
            case RegSpec::Kind::Exact: return reg == spec.name;
            case RegSpec::Kind::Class:
                if (spec.any_gpr)
                    return is_gpr(cls);
                return cls == spec.cls && !(spec.nonstack && (root == "rsp" || root == "rbp"));
            case RegSpec::Kind::Var:
                if (!is_gpr(cls))
                    return false;
                if (spec.var_cls) {
                    RegSpec c;
                    c.kind = RegSpec::Kind::Class;
                    c.cls = *spec.var_cls;
                    c.any_gpr = spec.var_any_gpr;
                    c.nonstack = spec.nonstack;
                    if (!reg_matches(c, reg, root, cls, vars))
                        return false;
                }
                // A variable names a register's 64-bit root, except that
                // ah/bh/ch/dh are distinct from al/bl/cl/dl.
                const auto key = reg == "ah" || reg == "bh" || reg == "ch" || reg == "dh" ? reg : root;
                if (vars[spec.var].empty()) {
                    vars[spec.var] = key;
                    return true;
                }
                return vars[spec.var] == key;
            }
            return false;
        }
        // Match one decoded instruction; on success commit captures and bindings.
        inline bool token_matches(const InsnToken& t, const decode::Instruction& di, uint64_t address,
            std::vector<std::optional<Value>>& captures, std::vector<std::string_view>& vars) {
            if (!t.mnemonics.empty() && std::find(t.mnemonics.begin(), t.mnemonics.end(), di.mnemonic) == t.mnemonics.end())
                return false;
            if (!t.operands)
                return true;
            const auto& specs = *t.operands;
            if (di.operands.size() != specs.size())
                return false;
            auto bound = vars;
            std::vector<std::pair<size_t, Value>> taken;
            for (size_t k = 0; k < specs.size(); ++k) {
                const auto& s = specs[k];
                const auto& o = di.operands[k];
                using K = OperandSpec::Kind;
                if (s.kind == K::Any)
                    continue;
                if (s.kind == K::Register) {
                    if (o.kind != decode::OperandKind::Register || !reg_matches(s.reg, o.reg, o.reg_root, o.reg_class, bound))
                        return false;
                } else if (s.kind == K::Immediate) {
                    if (o.kind != decode::OperandKind::Immediate || o.imm_relative)
                        return false;
                    if (s.imm) {
                        // Compare at the instruction's operand width: 6A FF is push -1, not push 0xFF.
                        const unsigned width = di.operand_width ? di.operand_width : 64;
                        const uint64_t mask = width >= 64 ? UINT64_MAX : (uint64_t(1) << width) - 1;
                        const int64_t lit = *s.imm;
                        const bool fits = width >= 64 || (lit >= -(int64_t(1) << (width - 1)) && (lit < 0 || uint64_t(lit) <= mask));
                        if (!fits || (o.imm & mask) != (std::bit_cast<uint64_t>(lit) & mask))
                            return false;
                    }
                } else if (s.kind == K::Relative) {
                    if (o.kind != decode::OperandKind::Immediate || !o.imm_relative)
                        return false;
                    if (s.capture) {
                        uint64_t target;
                        if (!add_signed(address, std::bit_cast<int64_t>(o.imm), target))
                            return false;
                        taken.push_back({ *s.capture, Value{ target, "ResolvedRelativeTarget", "image" } });
                    }
                } else {
                    if (o.kind != decode::OperandKind::Memory)
                        return false;
                    const auto& m = o.mem;
                    if (s.size && m.size_bytes != s.size)
                        return false;
                    const bool far_segment = m.segment == "fs" || m.segment == "gs";
                    if (s.segment.empty() ? far_segment : m.segment != s.segment)
                        return false;
                    if (s.any_memory)
                        continue;
                    if (s.base ? !reg_matches(*s.base, m.base, o.reg_root, o.reg_class, bound) : m.base != "none")
                        return false;
                    if (s.index) {
                        if (!reg_matches(*s.index, m.index_register, o.index_root, o.index_class, bound) || m.scale != s.scale)
                            return false;
                    } else if (m.index_register != "none")
                        return false;
                    if (s.disp_bits && m.disp_bits != s.disp_bits)
                        return false;
                    switch (s.disp) {
                    case OperandSpec::Disp::None:
                        if (m.displacement)
                            return false;
                        break;
                    case OperandSpec::Disp::Any: break;
                    case OperandSpec::Disp::Literal:
                        if (m.displacement != s.disp_value)
                            return false;
                        break;
                    case OperandSpec::Disp::Capture: {
                        Value v{ std::bit_cast<uint64_t>(m.displacement), "DisplacementValue", "scalar" };
                        v.site = address;
                        taken.push_back({ *s.capture, v });
                        break;
                    }
                    case OperandSpec::Disp::Relative: {
                        uint64_t end, target;
                        if (!add(address, di.length, end) || !add_signed(end, m.displacement, target))
                            return false;
                        if (s.capture)
                            taken.push_back({ *s.capture, Value{ target, "ResolvedRelativeTarget", "image" } });
                        break;
                    }
                    }
                }
            }
            vars = std::move(bound);
            for (auto& [id, v] : taken)
                captures[id] = v;
            return true;
        }
        class TokenParser {
            std::string_view src;
            size_t pos = 0, origin;
            std::function<size_t(std::string)> capture_id;
            std::function<size_t(std::string)> var_id;
            bool has_capture = false;
            [[noreturn]] void fail(std::string code, std::string message) const {
                throw Error(std::move(code), "instruction token: " + std::move(message), origin + pos);
            }
            void ws() {
                while (pos < src.size() && std::isspace(static_cast<unsigned char>(src[pos])))
                    ++pos;
            }
            bool take(std::string_view s) {
                ws();
                if (src.substr(pos, s.size()) == s) {
                    pos += s.size();
                    return true;
                }
                return false;
            }
            bool peek(char c) {
                ws();
                return pos < src.size() && src[pos] == c;
            }
            std::string word() {
                ws();
                size_t b = pos;
                while (pos < src.size() && (std::isalnum(static_cast<unsigned char>(src[pos])) || src[pos] == '_'))
                    ++pos;
                if (b == pos)
                    fail("InvalidSyntax", "expected a name");
                return std::string(src.substr(b, pos - b));
            }
            bool at_number() {
                ws();
                size_t p = pos;
                if (p < src.size() && src[p] == '-')
                    ++p;
                return p < src.size() && std::isdigit(static_cast<unsigned char>(src[p]));
            }
            int64_t number(bool negate = false) {
                ws();
                if (pos < src.size() && src[pos] == '-') {
                    negate = !negate;
                    ++pos;
                }
                int base = 10;
                if (src.substr(pos, 2) == "0x" || src.substr(pos, 2) == "0X") {
                    base = 16;
                    pos += 2;
                }
                size_t b = pos;
                while (pos < src.size() && std::isxdigit(static_cast<unsigned char>(src[pos])))
                    ++pos;
                uint64_t v = 0;
                auto r = std::from_chars(src.data() + b, src.data() + pos, v, base);
                if (b == pos || r.ec != std::errc{} || r.ptr != src.data() + pos)
                    fail("InvalidArgument", "invalid number");
                constexpr uint64_t min_magnitude = uint64_t(1) << 63;
                if (negate) {
                    if (v > min_magnitude)
                        fail("InvalidArgument", "number out of range");
                    return v == min_magnitude ? INT64_MIN : -int64_t(v);
                }
                return std::bit_cast<int64_t>(v); // 0x8000... and above keep their bit pattern
            }
            size_t named(std::function<size_t(std::string)>& id) {
                if (!take("("))
                    fail("InvalidSyntax", "expected '('");
                auto n = word();
                if (!take(")"))
                    fail("InvalidSyntax", "expected ')'");
                return id(std::move(n));
            }
            size_t capture() {
                has_capture = true;
                return named(capture_id);
            }
            RegSpec regspec() {
                using decode::RegisterClass;
                RegSpec r;
                if (take("%")) {
                    r.kind = RegSpec::Kind::Var;
                    r.var = var_id(word());
                    // %name:class -- this use must also be in a GPR class.
                    if (pos < src.size() && src[pos] == ':') {
                        ++pos;
                        if (pos < src.size() && std::isspace(static_cast<unsigned char>(src[pos])))
                            fail("InvalidSyntax", "no whitespace after ':' in %name:class");
                        auto c = regspec_class(word());
                        if (c.kind != RegSpec::Kind::Class || c.cls == RegisterClass::Vector)
                            fail("InvalidArgument", "a register variable takes a general-purpose class");
                        r.var_cls = c.cls;
                        r.var_any_gpr = c.any_gpr;
                        r.nonstack = c.nonstack;
                    }
                    return r;
                }
                return regspec_class(word());
            }
            RegSpec regspec_class(const std::string& w) {
                using decode::RegisterClass;
                RegSpec r;
                r.kind = RegSpec::Kind::Class;
                if (w == "gpr")
                    r.any_gpr = true;
                else if (w == "gpr8")
                    r.cls = RegisterClass::Gpr8;
                else if (w == "gpr16")
                    r.cls = RegisterClass::Gpr16;
                else if (w == "gpr32")
                    r.cls = RegisterClass::Gpr32;
                else if (w == "gpr64")
                    r.cls = RegisterClass::Gpr64;
                else if (w == "nonstack") {
                    r.cls = RegisterClass::Gpr64;
                    r.nonstack = true;
                }
                else if (w == "vec")
                    r.cls = RegisterClass::Vector;
                else if (decode::lookup_register(w)) {
                    r.kind = RegSpec::Kind::Exact;
                    r.name = w;
                } else
                    fail("InvalidArgument", "unknown register '" + w + "'");
                return r;
            }
            void memory(OperandSpec& o) {
                o.kind = OperandSpec::Kind::Memory;
                if (take("*")) {
                    o.any_memory = true;
                    if (!take("]"))
                        fail("InvalidSyntax", "expected ']'");
                    return;
                }
                bool first = true, disp_seen = false;
                auto set_disp = [&](OperandSpec::Disp d) {
                    if (disp_seen)
                        fail("InvalidSyntax", "repeated displacement");
                    disp_seen = true;
                    o.disp = d;
                };
                for (;;) {
                    bool negative = false;
                    if (!first) {
                        if (take("]"))
                            break;
                        if (take("-"))
                            negative = true;
                        else if (!take("+"))
                            fail("InvalidSyntax", "expected '+', '-' or ']'");
                    }
                    first = false;
                    if (negative || at_number()) {
                        set_disp(OperandSpec::Disp::Literal);
                        o.disp_value = number(negative);
                        continue;
                    }
                    if (!peek('%')) {
                        const size_t save = pos;
                        const auto w = word();
                        const bool sized = w == "disp8" || w == "disp32";
                        if (!sized && w.size() > 4 && w.starts_with("disp") && std::isdigit(static_cast<unsigned char>(w[4])))
                            fail("InvalidArgument", "displacement width must be disp8 or disp32");
                        if (w == "disp" || sized || w == "rel") {
                            set_disp(w == "rel" ? OperandSpec::Disp::Relative : OperandSpec::Disp::Any);
                            if (sized)
                                o.disp_bits = w == "disp8" ? 8 : 32;
                            if (peek('(')) {
                                if (w != "rel")
                                    o.disp = OperandSpec::Disp::Capture;
                                o.capture = capture();
                            }
                            continue;
                        }
                        pos = save;
                    }
                    auto r = regspec();
                    if (take("*")) {
                        if (o.index)
                            fail("InvalidSyntax", "repeated index register");
                        o.index = r;
                        const auto s = number();
                        if (s != 1 && s != 2 && s != 4 && s != 8)
                            fail("InvalidArgument", "scale must be 1, 2, 4 or 8");
                        o.scale = unsigned(s);
                    } else if (!o.base)
                        o.base = r;
                    else if (!o.index)
                        o.index = r;
                    else
                        fail("InvalidSyntax", "too many registers");
                }
                if (o.disp == OperandSpec::Disp::Relative && !(o.base && o.base->kind == RegSpec::Kind::Exact && o.base->name == "rip" && !o.index))
                    fail("InvalidArgument", "rel requires [rip+rel]");
            }
            OperandSpec operand() {
                OperandSpec o;
                if (take("*"))
                    return o;
                if (at_number()) {
                    o.kind = OperandSpec::Kind::Immediate;
                    o.imm = number();
                    return o;
                }
                if (peek('%')) {
                    o.kind = OperandSpec::Kind::Register;
                    o.reg = regspec();
                    return o;
                }
                if (peek('[')) {
                    take("[");
                    memory(o);
                    return o;
                }
                const size_t save = pos;
                const auto w = word();
                static constexpr std::pair<std::string_view, unsigned> sizes[] = {
                    { "byte", 1 }, { "word", 2 }, { "dword", 4 }, { "qword", 8 }, { "tbyte", 10 }, { "xmmword", 16 }, { "ymmword", 32 }, { "zmmword", 64 }
                };
                for (auto [name, bytes] : sizes)
                    if (w == name) {
                        o.size = bytes;
                        if (take("fs:"))
                            o.segment = "fs";
                        else if (take("gs:"))
                            o.segment = "gs";
                        if (!take("["))
                            fail("InvalidSyntax", "expected '[' after size");
                        memory(o);
                        return o;
                    }
                if ((w == "fs" || w == "gs") && take(":")) {
                    o.segment = w;
                    if (!take("["))
                        fail("InvalidSyntax", "expected '[' after segment");
                    memory(o);
                    return o;
                }
                if (w == "imm") {
                    o.kind = OperandSpec::Kind::Immediate;
                    return o;
                }
                if (w == "rel") {
                    o.kind = OperandSpec::Kind::Relative;
                    if (peek('('))
                        o.capture = capture();
                    return o;
                }
                pos = save;
                o.kind = OperandSpec::Kind::Register;
                o.reg = regspec();
                return o;
            }

        public:
            TokenParser(std::string_view s, size_t at, std::function<size_t(std::string)> cap, std::function<size_t(std::string)> var)
                : src(s), origin(at), capture_id(std::move(cap)), var_id(std::move(var)) {}
            InsnToken parse() {
                if (!decode::available)
                    fail("UnsupportedFeature", "instruction tokens require a build with MAML_ENABLE_INSN enabled");
                InsnToken t;
                if (!take("*")) {
                    do {
                        auto m = word();
                        if (!decode::known_mnemonic(m))
                            fail("InvalidArgument", "unknown mnemonic '" + m + "'");
                        if (std::find(t.mnemonics.begin(), t.mnemonics.end(), m) != t.mnemonics.end())
                            fail("InvalidSyntax", "repeated mnemonic '" + m + "'");
                        t.mnemonics.push_back(std::move(m));
                    } while (take("|"));
                } else if (ws(), pos == src.size())
                    return t; // <*>: any instruction
                ws();
                if (pos == src.size())
                    return t; // mnemonic only: any operands
                t.operands.emplace();
                for (;;) {
                    if (t.operands->size() == max_token_operands)
                        fail("ResourceLimit", "more than 8 operands");
                    t.operands->push_back(operand());
                    ws();
                    if (pos == src.size())
                        break;
                    if (!take(","))
                        fail("InvalidSyntax", "expected ',' between operands");
                }
                t.has_capture = has_capture;
                return t;
            }
        };
        struct Node {
            Instruction instruction;
            std::vector<std::vector<Node>> branches;
            // A quantifier's optional iterations: each branch runs only if the
            // previous one did, and any of them may be the last. Lowered flat
            // (Split-to-exit before each), so leaving costs one step.
            bool ladder = false;
        };
        class Parser {
            std::string_view source;
            size_t pos = 0;
            std::vector<std::string>& names;
            std::vector<InsnToken>& tokens;
            std::vector<std::string>& vars;
            std::set<std::string> reserved; // base names of quantified captures
            size_t expanded = 0;            // nodes emitted by quantifier expansion
            [[noreturn]] void fail(std::string code, std::string message) const {
                throw Error(std::move(code), std::move(message), pos);
            }
            void ws() {
                while (pos < source.size() && std::isspace(static_cast<unsigned char>(source[pos])))
                    ++pos;
            }
            bool take(char c) {
                ws();
                if (pos < source.size() && source[pos] == c) {
                    ++pos;
                    return true;
                }
                return false;
            }
            void need(char c) {
                if (!take(c))
                    fail("InvalidSyntax", std::string("Expected '") + c + "'");
            }
            std::string identifier() {
                ws();
                size_t begin = pos;
                if (pos == source.size() || !(std::isalpha(static_cast<unsigned char>(source[pos])) || source[pos] == '_'))
                    fail("InvalidSyntax", "Expected an identifier");
                while (pos < source.size() && (std::isalnum(static_cast<unsigned char>(source[pos])) || source[pos] == '_'))
                    ++pos;
                return std::string(source.substr(begin, pos - begin));
            }
            size_t capture() {
                return define(identifier());
            }
            size_t define(std::string name, bool indexed = false) {
                if (std::find(names.begin(), names.end(), name) != names.end() || (!indexed && reserved.contains(name)))
                    fail("DuplicateCapture", "Duplicate capture: " + name);
                if (names.size() >= 256)
                    fail("ResourceLimit", "Pattern exceeds 256 captures");
                names.push_back(std::move(name));
                return names.size() - 1;
            }
            template<class T>
            T number() {
                ws();
                size_t begin = pos;
                if (pos < source.size() && source[pos] == '-')
                    ++pos;
                while (pos < source.size() && std::isdigit(static_cast<unsigned char>(source[pos])))
                    ++pos;
                T value{};
                auto r = std::from_chars(source.data() + begin, source.data() + pos, value);
                if (r.ec != std::errc{} || r.ptr != source.data() + pos)
                    fail("InvalidArgument", "Integer is missing or out of range");
                return value;
            }
            static int hex(char c) {
                if (c >= '0' && c <= '9')
                    return c - '0';
                if (c >= 'a' && c <= 'f')
                    return c - 'a' + 10;
                if (c >= 'A' && c <= 'F')
                    return c - 'A' + 10;
                return -1;
            }

        public:
            Parser(std::string_view s, std::vector<std::string>& n, std::vector<InsnToken>& t, std::vector<std::string>& v)
                : source(s), names(n), tokens(t), vars(v) {
                if (s.size() > 65536)
                    fail("ResourceLimit", "Pattern exceeds 65536 characters");
            }
            std::vector<Node> sequence(unsigned depth = 0) {
                if (depth > 64)
                    fail("ResourceLimit", "Pattern nesting exceeds 64");
                std::vector<Node> nodes;
                for (;;) {
                    ws();
                    if (pos == source.size() || source[pos] == ')' || source[pos] == '|')
                        break;
                    const size_t names_before = names.size();
                    const bool reference = source.substr(pos, 5) == "rel32" || source.substr(pos, 4) == "rel8" || source.substr(pos, 5) == "ptr64";
                    Node node = atom(depth);
                    if (!reference) {
                        const size_t after = pos;
                        ws();
                        if (pos < source.size() && source[pos] == ':')
                            fail("InvalidModifier", "Only references accept :follow");
                        pos = after;
                    }
                    // A quantifier attaches with no space: X{n}, X{m..n}, (...)? and <...>?.
                    // `?` before a nibble or `?` is a byte (`(AA)??`), not a quantifier.
                    const bool group = !node.branches.empty() || node.instruction.op == Op::Insn;
                    const bool brace = pos < source.size() && source[pos] == '{';
                    const bool optional = group && pos < source.size() && source[pos] == '?' &&
                                          (pos + 1 == source.size() || (source[pos + 1] != '?' && hex(source[pos + 1]) < 0));
                    if (!brace && !optional) {
                        nodes.push_back(std::move(node));
                        continue;
                    }
                    if (!group && node.instruction.op == Op::Capture)
                        fail("InvalidSyntax", "A cursor capture cannot be quantified");
                    uint64_t min = 0, max = 1;
                    ++pos;
                    if (brace) {
                        min = max = number<uint64_t>();
                        if (take('.')) {
                            need('.');
                            max = number<uint64_t>();
                        }
                        need('}');
                    }
                    if (max < min || max == 0)
                        fail("InvalidArgument", "Quantifier maximum must be positive and not below the minimum");
                    if (max > 256)
                        fail("ResourceLimit", "Quantifier exceeds 256 repetitions");
                    expand(std::move(node), min, max, names_before, nodes);
                    const size_t after = pos;
                    ws();
                    if (pos < source.size() && source[pos] == ':')
                        fail("InvalidModifier", ":follow belongs on the reference, before a quantifier");
                    pos = after;
                }
                return nodes;
            }
            static size_t node_count(const Node& n) {
                size_t c = 1;
                for (const auto& b : n.branches)
                    for (const auto& x : b)
                        c += node_count(x);
                return c;
            }
            // Copy a subtree, renaming captures. Tokens are cloned only when
            // they hold a capture, so clones are bounded by the capture limit.
            Node remap(const Node& n, const std::map<size_t, size_t>& captures) {
                Node out;
                out.instruction = n.instruction;
                out.ladder = n.ladder;
                auto& i = out.instruction;
                auto cap = [&](size_t id) {
                    auto it = captures.find(id);
                    return it == captures.end() ? id : it->second;
                };
                if (n.branches.empty() && (i.op == Op::Capture || i.op == Op::Reference))
                    i.id = cap(i.id);
                else if (n.branches.empty() && i.op == Op::Insn && tokens[i.id].has_capture) {
                    InsnToken t = tokens[i.id];
                    for (auto& o : *t.operands)
                        if (o.capture)
                            o.capture = cap(*o.capture);
                    tokens.push_back(std::move(t));
                    i.id = tokens.size() - 1;
                }
                out.branches.reserve(n.branches.size());
                for (const auto& b : n.branches) {
                    std::vector<Node> copy;
                    copy.reserve(b.size());
                    for (const auto& x : b)
                        copy.push_back(remap(x, captures));
                    out.branches.push_back(std::move(copy));
                }
                return out;
            }
            // Unroll a quantified atom. When it can repeat (max > 1), each
            // capture declared inside it becomes one per iteration:
            // name -> name[i], outer index first. The base name stays reserved.
            void expand(Node node, uint64_t min, uint64_t max, size_t names_before, std::vector<Node>& out) {
                const size_t size = node_count(node);
                if (size > (size_t(1) << 18) / max || size * max > (size_t(1) << 18) - expanded)
                    fail("ResourceLimit", "Quantifier expansion exceeds 262144 operations");
                expanded += size * max;
                std::vector<Node> copies;
                if (max == 1)
                    copies.push_back(std::move(node));
                else {
                    const std::vector<std::string> local(names.begin() + std::ptrdiff_t(names_before), names.end());
                    names.resize(names_before);
                    for (const auto& n : local)
                        reserved.insert(n.substr(0, n.find('[')));
                    for (uint64_t k = 0; k < max; ++k) {
                        const auto suffix = "[" + std::to_string(k) + "]";
                        std::map<size_t, size_t> captures;
                        for (size_t c = 0; c < local.size(); ++c) {
                            const auto& n = local[c];
                            const auto b = n.find('[');
                            captures[names_before + c] = define(b == std::string::npos ? n + suffix : n.substr(0, b) + suffix + n.substr(b), true);
                        }
                        copies.push_back(remap(node, captures));
                    }
                }
                for (uint64_t k = 0; k < min; ++k)
                    out.push_back(std::move(copies[k]));
                if (max == min)
                    return;
                Node ladder;
                ladder.ladder = true;
                for (size_t k = size_t(min); k < copies.size(); ++k)
                    ladder.branches.push_back({ std::move(copies[k]) });
                out.push_back(std::move(ladder));
            }
            Node atom(unsigned depth) {
                Node node;
                auto& i = node.instruction;
                if (take('<')) {
                    const size_t begin = pos, close = source.find('>', pos);
                    if (close == std::string_view::npos)
                        fail("InvalidSyntax", "Expected '>'");
                    TokenParser tp(source.substr(begin, close - begin), begin,
                        [&](std::string n) { return define(std::move(n)); },
                        [&](std::string n) {
                            for (size_t k = 0; k < vars.size(); ++k)
                                if (vars[k] == n)
                                    return k;
                            if (vars.size() >= max_variables)
                                fail("ResourceLimit", "Pattern exceeds 64 register variables");
                            vars.push_back(std::move(n));
                            return vars.size() - 1;
                        });
                    tokens.push_back(tp.parse());
                    i.op = Op::Insn;
                    i.id = tokens.size() - 1;
                    pos = close + 1;
                    return node;
                }
                if (take('(')) {
                    do {
                        auto branch = sequence(depth + 1);
                        if (branch.empty())
                            fail("InvalidSyntax", "Empty alternative");
                        node.branches.push_back(std::move(branch));
                    } while (take('|'));
                    need(')');
                    return node;
                }
                if (take('[')) {
                    i.op = Op::Gap;
                    i.min = number<uint64_t>();
                    i.max = i.min;
                    if (take('.')) {
                        need('.');
                        i.max = number<uint64_t>();
                    }
                    need(']');
                    if (i.max < i.min)
                        fail("InvalidArgument", "Gap maximum precedes minimum");
                    return node;
                }
                if (take('@')) {
                    i.op = Op::Capture;
                    need('(');
                    i.id = capture();
                    need(')');
                    return node;
                }
                if (source.substr(pos, 5) == "rel32" || source.substr(pos, 4) == "rel8" || source.substr(pos, 5) == "ptr64") {
                    const auto name = identifier();
                    Encoding encoding;
                    if (name == "rel32")
                        encoding = Encoding::SignedRelative32LE;
                    else if (name == "rel8")
                        encoding = Encoding::SignedRelative8LE;
                    else if (name == "ptr64")
                        encoding = Encoding::AbsolutePointer64LE;
                    else
                        fail("InvalidReferencePolicy", "Unknown reference: " + name);
                    i.op = Op::Reference;
                    need('(');
                    i.id = capture();
                    int64_t adjustment = 0;
                    if (take(',')) {
                        auto arg = identifier();
                        if (arg != "target_add" || encoding == Encoding::AbsolutePointer64LE)
                            fail("InvalidReferencePolicy", "Unsupported reference parameter");
                        need('=');
                        adjustment = number<int64_t>();
                    }
                    need(')');
                    i.reference = Reference(encoding, adjustment);
                    // `:follow` may follow whitespace; otherwise the position is
                    // restored so whitespace before a quantifier is still seen.
                    const size_t after = pos;
                    ws();
                    if (pos < source.size() && source[pos] == ':') {
                        ++pos;
                        if (identifier() != "follow")
                            fail("InvalidModifier", "Unknown modifier");
                        i.continuation = Continuation::Target;
                        const size_t end = pos;
                        ws();
                        if (pos < source.size() && source[pos] == ':')
                            fail("InvalidModifier", "Repeated modifier");
                        pos = end;
                    } else
                        pos = after;
                    return node;
                }
                ws();
                if (pos + 2 > source.size())
                    fail("InvalidSyntax", "Expected a two-nibble byte");
                i.op = Op::Byte;
                for (int n = 0; n < 2; ++n) {
                    char c = source[pos++];
                    int h = hex(c);
                    if (c != '?' && h < 0)
                        fail("InvalidSyntax", "Expected a hex nibble or ?");
                    i.mask = uint8_t((i.mask << 4) | (c == '?' ? 0 : 15));
                    i.value = uint8_t((i.value << 4) | (h < 0 ? 0 : h));
                }
                return node;
            }
            std::vector<Node> parse() {
                auto nodes = sequence();
                ws();
                if (pos != source.size() || nodes.empty())
                    fail("InvalidSyntax", "Expected a nonempty pattern");
                return nodes;
            }
        };
        inline void lower(const std::vector<Node>& nodes, std::vector<Instruction>& code) {
            for (const auto& n : nodes) {
                if (n.branches.empty()) {
                    code.push_back(n.instruction);
                    continue;
                }
                if (n.ladder) {
                    // Greedy: each Split falls through into the next iteration
                    // and offers the common exit as the alternative.
                    std::vector<size_t> splits;
                    for (const auto& iteration : n.branches) {
                        splits.push_back(code.size());
                        Instruction i;
                        i.op = Op::Split;
                        code.push_back(i);
                        lower(iteration, code);
                    }
                    for (auto at : splits)
                        code[at].target = code.size();
                    continue;
                }
                std::vector<size_t> exits;
                for (size_t b = 0; b < n.branches.size(); ++b) {
                    size_t split = code.size();
                    if (b + 1 < n.branches.size()) {
                        Instruction i;
                        i.op = Op::Split;
                        code.push_back(i);
                    }
                    lower(n.branches[b], code);
                    if (b + 1 < n.branches.size()) {
                        exits.push_back(code.size());
                        Instruction i;
                        i.op = Op::Jump;
                        code.push_back(i);
                        code[split].target = code.size();
                    }
                }
                for (auto e : exits)
                    code[e].target = code.size();
            }
        }
    } // namespace detail

    class Pattern {
        std::vector<std::string> schema_;
        std::vector<detail::Instruction> code_;
        std::vector<detail::InsnToken> tokens_;
        std::vector<std::string> vars_;
        detail::MaskedScan masked_;
        // An exact run that starts `lo..hi` bytes after the match start. A
        // window comes from instruction tokens (1..15) and bounded gaps.
        struct Seed {
            size_t lo, hi;
            std::vector<uint8_t> bytes;
        };
        static constexpr size_t max_seed_window = 64;
        // Read only the compiled control flow. Never infer reference semantics from text.
        std::vector<Seed> seeds() const {
            using detail::Op;
            std::vector<Seed> out;
            size_t lo = 0, hi = 0;
            auto advance = [&](uint64_t min, uint64_t max) {
                if (max - min > max_seed_window - (hi - lo) || max > (SIZE_MAX >> 1) - hi)
                    return false;
                lo += size_t(min);
                hi += size_t(max);
                return true;
            };
            for (size_t pc = 0; pc < code_.size();) {
                const auto& i = code_[pc];
                if (i.op == Op::Byte && i.mask == 255) {
                    Seed s{ lo, hi, {} };
                    while (pc < code_.size() && code_[pc].op == Op::Byte && code_[pc].mask == 255) {
                        s.bytes.push_back(code_[pc++].value);
                        ++lo, ++hi;
                    }
                    out.push_back(std::move(s));
                    continue;
                }
                bool ok = true;
                if (i.op == Op::Capture) {
                } else if (i.op == Op::Byte)
                    ok = advance(1, 1);
                else if (i.op == Op::Reference && i.continuation == Continuation::Sequential)
                    ok = advance(i.reference.width(), i.reference.width());
                else if (i.op == Op::Gap)
                    ok = advance(i.min, i.max);
                else if (i.op == Op::Insn)
                    ok = advance(1, 15);
                else
                    ok = false;
                if (!ok)
                    break;
                ++pc;
            }
            return out;
        }

    public:
        explicit Pattern(std::string_view source) {
            detail::Parser parser(source, schema_, tokens_, vars_);
            auto ast = parser.parse();
            detail::lower(ast, code_);
            masked_.compile(code_);
            code_.push_back({});
        }
        const std::vector<std::string>& schema() const {
            return schema_;
        }
        // Generalize only aligned linear programs. Control flow and reference
        // policies must agree; differing literal nibbles lose their constraints.
        std::optional<std::string> generalize(const Pattern& other) const {
            using detail::Op;
            if (schema_ != other.schema_ || code_.size() != other.code_.size())
                return std::nullopt;
            // Quantified captures (fn[0]) are expansion output, not source syntax.
            if (std::any_of(schema_.begin(), schema_.end(), [](const std::string& n) { return n.find('[') != std::string::npos; }))
                return std::nullopt;
            std::string out;
            constexpr char hex[] = "0123456789ABCDEF";
            for (size_t k = 0; k < code_.size(); ++k) {
                const auto& a = code_[k];
                const auto& b = other.code_[k];
                if (a.op != b.op)
                    return std::nullopt;
                std::string token;
                if (a.op == Op::Byte) {
                    for (unsigned shift : { 4u, 0u }) {
                        const unsigned mask = 15u << shift;
                        const bool same = (a.mask & mask) == mask && (b.mask & mask) == mask && (a.value & mask) == (b.value & mask);
                        token += same ? hex[(a.value >> shift) & 15] : '?';
                    }
                } else if (a.op == Op::Reference) {
                    if (a.id != b.id || a.reference.encoding() != b.reference.encoding() ||
                        a.reference.target_add() != b.reference.target_add() || a.continuation != b.continuation)
                        return std::nullopt;
                    token = a.reference.encoding() == Encoding::SignedRelative8LE ? "rel8(" : a.reference.encoding() == Encoding::SignedRelative32LE ? "rel32("
                                                                                                                                                     : "ptr64(";
                    token += schema_[a.id];
                    if (a.reference.target_add())
                        token += ", target_add=" + std::to_string(a.reference.target_add());
                    token += ")";
                    if (a.continuation == Continuation::Target)
                        token += ":follow";
                } else if (a.op == Op::Capture) {
                    if (a.id != b.id)
                        return std::nullopt;
                    token = "@(" + schema_[a.id] + ")";
                } else if (a.op == Op::Gap) {
                    if (a.min != b.min || a.max != b.max)
                        return std::nullopt;
                    token = "[" + std::to_string(a.min);
                    if (a.min != a.max)
                        token += ".." + std::to_string(a.max);
                    token += "]";
                } else if (a.op == Op::Accept)
                    continue;
                else
                    return std::nullopt;
                if (!out.empty())
                    out += ' ';
                out += token;
            }
            return out;
        }
        // Compiled operations; pipelines bound their total.
        size_t operation_count() const {
            return code_.size();
        }
        size_t fixed_literal_count() const {
            return size_t(std::count_if(code_.begin(), code_.end(), [](const detail::Instruction& i) {
                return i.op == detail::Op::Byte && i.mask == 255;
            }));
        }
        locate::Seed select_seed(std::span<const uint8_t> image) const {
            locate::Seed best;
            size_t count = SIZE_MAX;
            for (const auto& s : seeds()) {
                if (s.lo != s.hi) // a located seed needs a fixed offset
                    break;
                const auto n = locate::count_up_to(image, s.bytes, count);
                if (n < count) {
                    best.offset = s.lo;
                    best.bytes = s.bytes;
                    count = n;
                }
                if (!count)
                    break;
            }
            return best;
        }
        // Conservative extent bound from compiled operations. Alternatives are
        // overestimated by summing branches; followed references are unbounded.
        uint64_t sequential_extent_bound() const {
            uint64_t bound = 0;
            for (const auto& i : code_) {
                uint64_t width = 0;
                if (i.op == detail::Op::Byte)
                    width = 1;
                else if (i.op == detail::Op::Gap)
                    width = i.max;
                else if (i.op == detail::Op::Insn)
                    width = 15; // longest x86-64 instruction
                else if (i.op == detail::Op::Reference) {
                    if (i.continuation == Continuation::Target)
                        return UINT64_MAX;
                    width = i.reference.width();
                }
                if (!add(bound, width, bound))
                    return UINT64_MAX;
            }
            return bound;
        }
        std::optional<Match> match_at(const Image& image, uint64_t start, size_t work_limit = 1000000, uint64_t end_min = 0, uint64_t end_max = UINT64_MAX,
            const std::map<uint64_t, uint64_t>* boundaries = nullptr) const {
            std::optional<Match> result;
            execute(image, start, work_limit, end_min, end_max, boundaries, &result);
            return result;
        }

    private:
        bool execute(const Image& image, uint64_t start, size_t work_limit, uint64_t end_min, uint64_t end_max,
            const std::map<uint64_t, uint64_t>* boundaries, std::optional<Match>* result) const {
            if (!boundaries)
                boundaries = image.instructions;
            using detail::Op;
            if (start > image.bytes.size())
                return false;
            struct State {
                size_t pc;
                uint64_t cursor;
                std::vector<std::optional<Value>> captures;
                std::vector<std::string_view> vars;
            };
            std::vector<State> stack{ { 0, start, std::vector<std::optional<Value>>(schema_.size()), std::vector<std::string_view>(vars_.size()) } };
            // Code only jumps forward, so a (pc, cursor) reached again was fully
            // explored and failed. Without register variables the outcome does
            // not depend on the path (captures never decide success), so a
            // revisit is pruned. Only long searches pay for the set.
            const size_t budget = work_limit;
            const uint64_t stride = uint64_t(image.bytes.size()) + 1;
            const bool memo = vars_.empty() && code_.size() <= UINT64_MAX / stride;
            std::unordered_set<uint64_t> seen;
            auto revisit = [&](size_t pc, uint64_t cursor) {
                return memo && budget - work_limit > MAML_MEMO_AFTER_STEPS && !seen.insert(uint64_t(pc) * stride + cursor).second;
            };
            while (!stack.empty()) {
                State s = std::move(stack.back());
                stack.pop_back();
                // A Split checks its own state, so a state resumed at one is not
                // recorded twice.
                if (code_[s.pc].op != Op::Split && s.cursor < stride && revisit(s.pc, s.cursor))
                    continue;
                for (;;) {
                    if (!work_limit--)
                        throw Error("ResourceLimit", "Match execution budget exhausted");
                    const auto& i = code_[s.pc++];
                    uint64_t address;
                    if (!add(image.base, s.cursor, address))
                        break;
                    if (i.op == Op::Accept) {
                        if (s.cursor < end_min || s.cursor > end_max)
                            break;
                        if (result) {
                            auto& m = result->emplace();
                            m.offset = start;
                            m.schema = schema_;
                            for (size_t k = 0; k < schema_.size(); ++k)
                                if (s.captures[k])
                                    m.captures.push_back({ schema_[k], *s.captures[k] });
                        }
                        return true;
                    }
                    if (i.op == Op::Jump) {
                        s.pc = i.target;
                        continue;
                    }
                    if (i.op == Op::Split) {
                        if (s.cursor < stride && revisit(s.pc - 1, s.cursor))
                            break;
                        if (stack.size() >= 1024)
                            throw Error("ResourceLimit", "Checkpoint limit exceeded");
                        State other = s;
                        other.pc = i.target;
                        stack.push_back(std::move(other));
                        continue;
                    }
                    if (i.op == Op::Capture) {
                        s.captures[i.id] = Value{ address, "CursorAddress", "image" };
                        continue;
                    }
                    if (i.op == Op::Gap) {
                        if (s.cursor > image.bytes.size() || i.min > image.bytes.size() - s.cursor)
                            break;
                        const uint64_t hi = std::min<uint64_t>(i.max, image.bytes.size() - s.cursor);
                        // Bound queued alternatives as well as instruction execution.
                        if (hi - i.min > 1024 || stack.size() > 1024 - (hi - i.min) || hi - i.min > work_limit)
                            throw Error("ResourceLimit", "Gap checkpoint budget exhausted");
                        for (uint64_t n = hi; n > i.min; --n) {
                            State other = s;
                            other.cursor += n;
                            stack.push_back(std::move(other));
                        }
                        s.cursor += i.min;
                        continue;
                    }
                    if (s.cursor >= image.bytes.size())
                        break;
                    if (i.op == Op::Insn) {
                        const auto di = decode::decode_one(image.bytes.data() + size_t(s.cursor), image.bytes.size() - size_t(s.cursor));
                        if (!di || !di->length)
                            break;
                        if (boundaries) {
                            const auto known = boundaries->find(s.cursor);
                            if (known == boundaries->end() || known->second - known->first != di->length)
                                break;
                        }
                        if (!detail::token_matches(tokens_[i.id], *di, address, s.captures, s.vars))
                            break;
                        s.cursor += di->length;
                        continue;
                    }
                    if (i.op == Op::Byte) {
                        if ((image.bytes[size_t(s.cursor)] & i.mask) != i.value)
                            break;
                        ++s.cursor;
                        continue;
                    }
                    const auto width = i.reference.width();
                    if (width > image.bytes.size() - s.cursor)
                        break;
                    uint64_t end, target, raw = 0;
                    if (!add(address, width, end))
                        break;
                    for (size_t k = 0; k < width; ++k)
                        raw |= uint64_t(image.bytes[size_t(s.cursor) + k]) << (8 * k);
                    if (!i.reference.resolve(raw, end, target))
                        break;
                    const bool absolute = i.reference.encoding() == Encoding::AbsolutePointer64LE;
                    s.captures[i.id] = Value{ target, absolute ? "AbsolutePointerValue" : "ResolvedRelativeTarget", absolute ? "absolute" : "image" };
                    if (i.continuation == Continuation::Sequential) {
                        s.cursor += width;
                        continue;
                    }
                    uint64_t destination = target;
                    if (absolute) {
                        auto mapped = image.mapped_pointer(target);
                        if (!mapped)
                            break;
                        destination = *mapped;
                    }
                    if (!image.readable(destination))
                        break;
                    s.cursor = destination - image.base;
                }
            }
            return false;
        }
        void scan(const Image& image, detail::ScanOutput& out, bool exhaustive,
            const std::map<uint64_t, uint64_t>* boundaries) const {
            if (!exhaustive && masked_.available())
                return masked_.scan(image, out);
            auto accept = [&](uint64_t offset) {
                std::optional<Match> hit;
                if (!execute(image, offset, 1000000, 0, UINT64_MAX, boundaries, out.matches ? &hit : nullptr))
                    return false;
                return out.emit(offset, hit ? &*hit : nullptr);
            };
            const auto choices = seeds();
            if (!exhaustive && !choices.empty()) {
                if (image.bytes.empty())
                    return;
                // Cost of a seed: its hits times the starts each hit implies.
                const Seed* best = nullptr;
                size_t cost = SIZE_MAX;
                for (const auto& s : choices) {
                    if (s.bytes.size() > image.bytes.size())
                        return;
                    // A single seed needs no frequency pass. This also lets
                    // first-hit searches stop without scanning the rest.
                    if (choices.size() == 1) {
                        best = &s;
                        break;
                    }
                    const size_t width = s.hi - s.lo + 1;
                    const size_t c = locate::count_up_to(image.bytes, s.bytes, cost / width + 1);
                    if (!c)
                        return;
                    if (c <= SIZE_MAX / width && c * width < cost) {
                        best = &s;
                        cost = c * width;
                    }
                }
                if (best) {
                    // Hits ascend, so starts are tried once each and in order.
                    uint64_t next = 0;
                    locate::detail::scan_literal(image.bytes.data(), image.bytes.data() + image.bytes.size(),
                        best->bytes.data(), best->bytes.size(), [&](const uint8_t* at) {
                            const size_t pos = size_t(at - image.bytes.data());
                            if (pos < best->lo)
                                return false;
                            for (uint64_t start = std::max<uint64_t>(next, pos < best->hi ? 0 : pos - best->hi); start <= pos - best->lo; ++start)
                                if (accept(start))
                                    return true;
                            next = std::max<uint64_t>(next, pos - best->lo + 1);
                            return false;
                        });
                    return;
                }
            }
            for (size_t pos = 0;; ++pos) {
                if (accept(pos) || pos == image.bytes.size())
                    break;
            }
        }

    public:
        std::vector<Match> find_all(const Image& image, size_t limit = 0, bool exhaustive = false,
            const std::map<uint64_t, uint64_t>* boundaries = nullptr) const {
            std::vector<Match> matches;
            detail::ScanOutput out{ limit, &matches };
            scan(image, out, exhaustive, boundaries);
            return matches;
        }
        std::vector<uint64_t> find_offsets(const Image& image, size_t limit = 0, bool exhaustive = false,
            const std::map<uint64_t, uint64_t>* boundaries = nullptr) const {
            std::vector<uint64_t> offsets;
            detail::ScanOutput out{ limit, nullptr, &offsets };
            scan(image, out, exhaustive, boundaries);
            return offsets;
        }
        size_t count(const Image& image, size_t limit = 0, bool exhaustive = false,
            const std::map<uint64_t, uint64_t>* boundaries = nullptr) const {
            detail::ScanOutput out{ limit };
            scan(image, out, exhaustive, boundaries);
            return out.count;
        }
        bool contains(const Image& image, bool exhaustive = false,
            const std::map<uint64_t, uint64_t>* boundaries = nullptr) const {
            return count(image, 1, exhaustive, boundaries) != 0;
        }
        std::optional<Match> find(const Image& image) const {
            auto matches = find_all(image, 1);
            return matches.empty() ? std::nullopt : std::optional<Match>(std::move(matches.front()));
        }
    };
    inline std::vector<Value> project(const std::vector<std::string>& schema, const std::vector<Match>& matches, std::string_view name, bool unique = false) {
        Match probe{ 0, schema, {} };
        (void)probe.capture(name);
        std::set<Value> values;
        for (const auto& m : matches)
            for (const auto& c : m.captures)
                if (c.name == name)
                    values.insert(c.data);
        if (unique && values.size() != 1)
            throw Error("Cardinality", "unique requires exactly one value");
        return { values.begin(), values.end() };
    }
} // namespace maml::v1
