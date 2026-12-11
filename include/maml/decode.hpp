// SPDX-License-Identifier: BSL-1.0 OR MIT
#pragma once
// Normalized x86-64 decoding for instruction tokens (<mnemonic operand, ...>).
// A decoded access width is an encoding fact, not evidence of an object's type.
#ifndef MAML_ENABLE_INSN
    #define MAML_ENABLE_INSN 0
#endif
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>
#if MAML_ENABLE_INSN
    #include <Zydis/Zydis.h>
#endif

namespace maml::decode {
    inline constexpr bool available = MAML_ENABLE_INSN != 0;
    enum class RegisterClass { None,
        Gpr8,
        Gpr16,
        Gpr32,
        Gpr64,
        Vector,
        Other };
    struct MemoryOperand {
        std::string_view base = "none", index_register = "none", segment;
        unsigned scale = 0;
        int64_t displacement = 0;
        unsigned disp_bits = 0; // encoded displacement width: 0, 8, 16, 32 or 64
        unsigned size_bytes = 0;
    };
    enum class OperandKind { Register,
        Memory,
        Immediate,
        Pointer };
    // One operand as Intel syntax displays it (explicit and visible implicit
    // operands such as the accumulator in `add rax, imm`), in display order.
    struct Operand {
        OperandKind kind = OperandKind::Register;
        // Register: the register and its 64-bit enclosing register.
        // Memory: reg_root/index_root are the base/index enclosing registers.
        std::string_view reg, reg_root = "none", index_root = "none";
        RegisterClass reg_class = RegisterClass::None, index_class = RegisterClass::None;
        // Immediate: value sign-extended to 64 bits when signed; a relative
        // immediate is an offset from the instruction start.
        uint64_t imm = 0;
        bool imm_relative = false;
        MemoryOperand mem;
    };
    struct Instruction {
        unsigned length = 0;
        unsigned operand_width = 0; // effective operand size in bits
        std::string_view mnemonic;
        std::vector<Operand> operands;
    };
    struct RegisterInfo {
        std::string_view name, root;
        RegisterClass reg_class = RegisterClass::None;
    };
#if MAML_ENABLE_INSN
    namespace detail {
        inline RegisterClass register_class(ZydisRegister r) {
            switch (ZydisRegisterGetClass(r)) {
            case ZYDIS_REGCLASS_GPR8: return RegisterClass::Gpr8;
            case ZYDIS_REGCLASS_GPR16: return RegisterClass::Gpr16;
            case ZYDIS_REGCLASS_GPR32: return RegisterClass::Gpr32;
            case ZYDIS_REGCLASS_GPR64: return RegisterClass::Gpr64;
            case ZYDIS_REGCLASS_XMM:
            case ZYDIS_REGCLASS_YMM:
            case ZYDIS_REGCLASS_ZMM: return RegisterClass::Vector;
            case ZYDIS_REGCLASS_INVALID: return RegisterClass::None;
            default: return RegisterClass::Other;
            }
        }
        inline std::string_view register_root(ZydisRegister r) {
            if (r == ZYDIS_REGISTER_NONE)
                return "none";
            const auto big = ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, r);
            return ZydisRegisterGetString(big == ZYDIS_REGISTER_NONE ? r : big);
        }
    } // namespace detail
#endif
    // Resolve a register spelled as Zydis prints it (rax, eax, sil, r8d, xmm0, rip).
    inline std::optional<RegisterInfo> lookup_register(std::string_view name) {
#if MAML_ENABLE_INSN
        for (unsigned i = 1; i <= ZYDIS_REGISTER_MAX_VALUE; ++i) {
            const auto r = static_cast<ZydisRegister>(i);
            const char* text = ZydisRegisterGetString(r);
            if (text && name == text)
                return RegisterInfo{ text, detail::register_root(r), detail::register_class(r) };
        }
#else
        (void)name;
#endif
        return std::nullopt;
    }
    inline bool known_mnemonic(std::string_view name) {
#if MAML_ENABLE_INSN
        for (unsigned i = 1; i <= ZYDIS_MNEMONIC_MAX_VALUE; ++i)
            if (const char* text = ZydisMnemonicGetString(static_cast<ZydisMnemonic>(i)); text && name == text)
                return true;
#else
        (void)name;
#endif
        return false;
    }
    inline std::optional<Instruction> decode_one(const uint8_t* data, size_t available_bytes) {
#if MAML_ENABLE_INSN
        static const ZydisDecoder decoder = [] {
            ZydisDecoder d;
            ZydisDecoderInit(&d, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
            return d;
        }();
        ZydisDecodedInstruction insn;
        ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, data, available_bytes, &insn, operands)))
            return std::nullopt;
        Instruction out{ insn.length, insn.operand_width, ZydisMnemonicGetString(insn.mnemonic), {} };
        // Visible operands come first; hidden ones (flags, the rsp of push) are skipped.
        for (unsigned i = 0; i < insn.operand_count_visible; ++i) {
            const auto& o = operands[i];
            Operand v;
            if (o.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                v.kind = OperandKind::Register;
                v.reg = ZydisRegisterGetString(o.reg.value);
                v.reg_root = detail::register_root(o.reg.value);
                v.reg_class = detail::register_class(o.reg.value);
            } else if (o.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                v.kind = OperandKind::Immediate;
                v.imm = o.imm.value.u;
                v.imm_relative = o.imm.is_relative;
                if (v.imm_relative)
                    v.imm += insn.length; // offset from instruction start
            } else if (o.type == ZYDIS_OPERAND_TYPE_MEMORY) {
                v.kind = OperandKind::Memory;
                v.mem.base = o.mem.base == ZYDIS_REGISTER_NONE ? "none" : ZydisRegisterGetString(o.mem.base);
                v.mem.index_register = o.mem.index == ZYDIS_REGISTER_NONE ? "none" : ZydisRegisterGetString(o.mem.index);
                v.mem.segment = o.mem.segment == ZYDIS_REGISTER_NONE ? "" : ZydisRegisterGetString(o.mem.segment);
                v.mem.scale = o.mem.index == ZYDIS_REGISTER_NONE ? 0 : o.mem.scale;
                v.mem.displacement = o.mem.disp.has_displacement ? o.mem.disp.value : 0;
                v.mem.disp_bits = o.mem.disp.has_displacement ? insn.raw.disp.size : 0;
                v.mem.size_bytes = o.size / 8;
                v.reg_root = detail::register_root(o.mem.base);
                v.reg_class = detail::register_class(o.mem.base);
                v.index_root = detail::register_root(o.mem.index);
                v.index_class = detail::register_class(o.mem.index);
            } else
                v.kind = OperandKind::Pointer;
            out.operands.push_back(v);
        }
        return out;
#else
        (void)data;
        (void)available_bytes;
        return std::nullopt;
#endif
    }
} // namespace maml::decode
