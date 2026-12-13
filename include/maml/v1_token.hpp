// SPDX-License-Identifier: BSL-1.0 OR MIT
#pragma once
// Render one decoded instruction as an instruction token that matches it.
//
// Writing tokens by hand makes it easy to leave them looser than the bytes they
// replace: `disp(field)` accepts both displacement widths where the original
// bytes pinned one, and a token that can match more encodings can match inside
// a longer instruction. A rendered token starts from the instruction itself:
// the displacement width is the one encoded, the access size is spelled, and
// the result is checked against the instruction it came from before it is
// returned.
#include "v1.hpp"
#include <cinttypes>
#include <cstdio>
#include <string>

namespace maml::v1 {
    struct TokenOptions {
        std::string capture;               // name the displacement (pinned to its encoded width) or relative target
        bool generalize_registers = false; // register classes for operands; nonstack for a 64-bit memory base
        bool any_immediate = false;        // `imm` instead of the literal value
        bool any_displacement = false;     // other displacements become disp8/disp32 at their encoded width
    };
    struct Token {
        std::string text;    // e.g. <movups xmmword [rcx+disp8(field)], xmm0>
        unsigned length = 0; // encoded length of the instruction
    };

    namespace token_detail {
        inline std::string hex(uint64_t v) {
            char buffer[24];
            std::snprintf(buffer, sizeof buffer, "0x%" PRIx64, v);
            return buffer;
        }
        inline std::string signed_hex(int64_t v) {
            return v < 0 ? "-" + hex(uint64_t(0) - std::bit_cast<uint64_t>(v)) : hex(uint64_t(v));
        }
        inline std::string_view size_name(unsigned bytes) {
            switch (bytes) {
            case 1: return "byte";
            case 2: return "word";
            case 4: return "dword";
            case 8: return "qword";
            case 10: return "tbyte";
            case 16: return "xmmword";
            case 32: return "ymmword";
            case 64: return "zmmword";
            default: return {};
            }
        }
        inline std::string reg(std::string_view name, decode::RegisterClass cls, bool generalize) {
            using decode::RegisterClass;
            if (generalize)
                switch (cls) {
                case RegisterClass::Gpr8: return "gpr8";
                case RegisterClass::Gpr16: return "gpr16";
                case RegisterClass::Gpr32: return "gpr32";
                case RegisterClass::Gpr64: return "gpr64";
                case RegisterClass::Vector: return "vec";
                default: break;
                }
            return std::string(name);
        }
        inline bool valid_name(std::string_view name) {
            if (name.empty() || !(std::isalpha(static_cast<unsigned char>(name[0])) || name[0] == '_'))
                return false;
            for (char c : name)
                if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '_'))
                    return false;
            return true;
        }
    } // namespace token_detail

    // Throws Error: UnsupportedFeature (no decoder, or an instruction the token
    // grammar cannot express), InvalidAddress (no instruction at offset, or a
    // relative target outside the address space), or InvalidArgument
    // (a capture with nothing to capture, or an invalid name).
    inline Token instruction_token(const Image& image, uint64_t offset, const TokenOptions& options = {}) {
        using namespace token_detail;
        if (!decode::available)
            throw Error("UnsupportedFeature", "instruction tokens require a build with MAML_ENABLE_INSN enabled");
        if (!options.capture.empty() && !valid_name(options.capture))
            throw Error("InvalidArgument", "invalid capture name '" + options.capture + "'");
        if (offset >= image.bytes.size())
            throw Error("InvalidAddress", "offset is outside the image");
        const auto di = decode::decode_one(image.bytes.data() + offset, image.bytes.size() - offset);
        if (!di)
            throw Error("InvalidAddress", "no instruction decodes at offset " + hex(offset));
        // `rel` resolves its target even when nothing captures it, and a target
        // outside the address space is a non-match; refuse that up front.
        uint64_t address = 0, end = 0, target = 0;
        if (!add(image.base, offset, address) || !add(address, di->length, end))
            throw Error("InvalidAddress", "offset is outside the address space");
        for (const auto& o : di->operands) {
            const bool rip = o.kind == decode::OperandKind::Memory && o.mem.base == "rip";
            if ((o.kind == decode::OperandKind::Immediate && o.imm_relative &&
                    !add_signed(address, std::bit_cast<int64_t>(o.imm), target)) ||
                (rip && !add_signed(end, o.mem.displacement, target)))
                throw Error("InvalidAddress", "the relative target of the instruction at " + hex(offset) +
                                                  " is outside the address space");
        }

        const bool generalize = options.generalize_registers;
        bool captured = false;
        auto claim = [&] {
            if (options.capture.empty() || captured)
                return false;
            captured = true;
            return true;
        };
        auto memory = [&](const decode::Operand& o) {
            const auto& m = o.mem;
            std::string out;
            if (const auto size = size_name(m.size_bytes); !size.empty() && di->mnemonic != "lea")
                out += std::string(size) + " ";
            if (m.segment == "fs" || m.segment == "gs")
                out += std::string(m.segment) + ":";
            std::vector<std::string> terms;
            if (m.base == "rip") {
                terms.push_back("rip");
                terms.push_back(claim() ? "rel(" + options.capture + ")" : "rel");
            } else {
                if (m.base != "none") {
                    const bool movable = o.reg_class == decode::RegisterClass::Gpr64 && o.reg_root != "rsp" && o.reg_root != "rbp";
                    terms.push_back(generalize && movable ? "nonstack" : reg(m.base, o.reg_class, generalize && o.reg_class != decode::RegisterClass::Gpr64));
                }
                // Without a base, `*1` is what marks the register as an index.
                if (m.index_register != "none")
                    terms.push_back(reg(m.index_register, o.index_class, generalize) +
                                    (m.scale > 1 || m.base == "none" ? "*" + std::to_string(m.scale) : ""));
                const bool sized = m.disp_bits == 8 || m.disp_bits == 32;
                const std::string width = sized ? std::to_string(m.disp_bits) : "";
                if (claim())
                    terms.push_back("disp" + width + "(" + options.capture + ")");
                else if (options.any_displacement && sized)
                    terms.push_back("disp" + width);
                else if (m.displacement || terms.empty())
                    terms.push_back(signed_hex(m.displacement));
            }
            out += "[";
            for (size_t i = 0; i < terms.size(); ++i) {
                if (i && terms[i][0] == '-')
                    out += terms[i];
                else
                    out += (i ? "+" : "") + terms[i];
            }
            return out + "]";
        };

        std::string text = "<" + std::string(di->mnemonic);
        for (size_t k = 0; k < di->operands.size(); ++k) {
            const auto& o = di->operands[k];
            text += k ? ", " : " ";
            switch (o.kind) {
            case decode::OperandKind::Register: text += reg(o.reg, o.reg_class, generalize); break;
            case decode::OperandKind::Memory: text += memory(o); break;
            case decode::OperandKind::Immediate:
                if (o.imm_relative)
                    text += claim() ? "rel(" + options.capture + ")" : "rel";
                else if (options.any_immediate)
                    text += "imm";
                else
                    text += signed_hex(std::bit_cast<int64_t>(o.imm));
                break;
            case decode::OperandKind::Pointer: text += "*"; break;
            }
        }
        text += ">";
        if (!options.capture.empty() && !captured)
            throw Error("InvalidArgument", "nothing to capture: " + text + " has no memory displacement or relative target");

        // The token must match the instruction it was read from. Check without
        // the image's boundary map or pointer map: neither bears on one token.
        const Image probe{ image.bytes, image.base, {} };
        const auto hit = Pattern(text).match_at(probe, offset);
        if (!hit || (!options.capture.empty() && !hit->capture(options.capture)))
            throw Error("UnsupportedFeature", "instruction cannot be expressed as a token: " + text);
        return { text, di->length };
    }
} // namespace maml::v1
