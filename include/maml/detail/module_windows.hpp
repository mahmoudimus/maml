// SPDX-License-Identifier: BSL-1.0 OR MIT
#pragma once

#pragma push_macro("NOMINMAX")
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <psapi.h>
#pragma pop_macro("NOMINMAX")

#include <limits>

namespace maml::module::detail {
    inline bool readable(const MEMORY_BASIC_INFORMATION& region) {
        if (region.State != MEM_COMMIT || (region.Protect & PAGE_GUARD))
            return false;
        switch (region.Protect & 0xff) {
        case PAGE_READONLY:
        case PAGE_READWRITE:
        case PAGE_WRITECOPY:
        case PAGE_EXECUTE_READ:
        case PAGE_EXECUTE_READWRITE:
        case PAGE_EXECUTE_WRITECOPY:
            return true;
        default:
            return false;
        }
    }

    inline bool append_readable_runs(std::vector<memory::Section>& sections, const void* allocation,
        std::uintptr_t begin, std::uintptr_t end, std::string_view name, bool executable, bool discardable) {
        const auto first_run = sections.size();
        for (auto cursor = begin; cursor < end;) {
            MEMORY_BASIC_INFORMATION region{};
            if (!VirtualQuery(reinterpret_cast<const void*>(cursor), &region, sizeof(region)))
                return false;
            const auto region_start = reinterpret_cast<std::uintptr_t>(region.BaseAddress);
            const auto region_size = static_cast<std::uintptr_t>(region.RegionSize);
            if (region_start > cursor || cursor - region_start >= region_size)
                return false;
            const auto remaining = region_size - (cursor - region_start);
            const auto run_end = cursor + (std::min)(end - cursor, remaining);
            if (region.AllocationBase == allocation && readable(region)) {
                const auto* data = reinterpret_cast<const std::uint8_t*>(cursor);
                const auto length = run_end - cursor;
                if (sections.size() > first_run) {
                    auto& last = sections.back().bytes;
                    if (reinterpret_cast<std::uintptr_t>(last.data()) + last.size() == cursor) {
                        last = { last.data(), last.size() + length };
                        cursor = run_end;
                        continue;
                    }
                }
                sections.push_back({ std::string(name), { data, length }, executable, discardable });
            }
            cursor = run_end;
        }
        return true;
    }

    inline bool read_header(std::uintptr_t base, std::size_t size, std::size_t offset, void* output, std::size_t count) {
        if (offset > size || count > size - offset)
            return false;
        SIZE_T copied = 0;
        return ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<const void*>(base + offset),
                   output, count, &copied) && copied == count;
    }

    inline std::optional<std::vector<memory::Section>> read_sections(HMODULE module) {
        MODULEINFO image{};
        if (!K32GetModuleInformation(GetCurrentProcess(), module, &image, sizeof(image)))
            return std::nullopt;
        const auto base = reinterpret_cast<std::uintptr_t>(image.lpBaseOfDll);
        const std::size_t size = image.SizeOfImage;
        if (size > (std::numeric_limits<std::uintptr_t>::max)() - base)
            return std::nullopt;

        IMAGE_DOS_HEADER dos{};
        if (!read_header(base, size, 0, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0)
            return std::nullopt;
        const auto nt_offset = static_cast<std::size_t>(dos.e_lfanew);
        std::uint32_t signature = 0;
        if (!read_header(base, size, nt_offset, &signature, sizeof(signature)) || signature != IMAGE_NT_SIGNATURE)
            return std::nullopt;
        IMAGE_FILE_HEADER file{};
        const auto file_offset = nt_offset + sizeof(signature);
        if (!read_header(base, size, file_offset, &file, sizeof(file)))
            return std::nullopt;

        const auto optional_offset = file_offset + sizeof(file);
        constexpr auto headers_size_offset = offsetof(IMAGE_OPTIONAL_HEADER32, SizeOfHeaders);
        static_assert(headers_size_offset == offsetof(IMAGE_OPTIONAL_HEADER64, SizeOfHeaders));
        std::uint16_t magic = 0;
        std::uint32_t headers_size = 0;
        if (file.SizeOfOptionalHeader < headers_size_offset + sizeof(headers_size) ||
            file.SizeOfOptionalHeader > size - optional_offset ||
            !read_header(base, size, optional_offset, &magic, sizeof(magic)) ||
            (magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC && magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) ||
            !read_header(base, size, optional_offset + headers_size_offset, &headers_size, sizeof(headers_size)))
            return std::nullopt;
        const auto table_offset = optional_offset + file.SizeOfOptionalHeader;
        const auto table_size = file.NumberOfSections * sizeof(IMAGE_SECTION_HEADER);
        if (headers_size > size || table_offset > headers_size || table_size > headers_size - table_offset)
            return std::nullopt;
        std::vector<IMAGE_SECTION_HEADER> headers(file.NumberOfSections);
        if (!headers.empty() && !read_header(base, size, table_offset, headers.data(), table_size))
            return std::nullopt;

        std::sort(headers.begin(), headers.end(), [](const auto& a, const auto& b) {
            return a.VirtualAddress < b.VirtualAddress;
        });
        std::vector<memory::Section> sections;
        std::size_t previous_end = 0;
        for (const auto& header : headers) {
            const std::size_t offset = header.VirtualAddress;
            const std::size_t length = header.Misc.VirtualSize ? header.Misc.VirtualSize : header.SizeOfRawData;
            if (!length)
                continue;
            if (offset < previous_end || offset > size || length > size - offset)
                return std::nullopt;
            previous_end = offset + length;

            const auto* name = reinterpret_cast<const char*>(header.Name);
            const std::string_view field{ name, sizeof(header.Name) };
            const auto characteristics = header.Characteristics;
            if (!append_readable_runs(sections, image.lpBaseOfDll, base + offset, base + previous_end,
                    field.substr(0, field.find('\0')), (characteristics & IMAGE_SCN_MEM_EXECUTE) != 0,
                    (characteristics & IMAGE_SCN_MEM_DISCARDABLE) != 0))
                return std::nullopt;
        }
        return sections;
    }
} // namespace maml::module::detail

namespace maml::module {
    inline std::optional<Module> from_address(const void* address) {
        HMODULE module = nullptr;
        if (!address || !GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                            reinterpret_cast<LPCWSTR>(address), &module))
            return std::nullopt;
        std::shared_ptr<const std::uint8_t> owner(reinterpret_cast<const std::uint8_t*>(module),
            [module](const std::uint8_t*) { FreeLibrary(module); });
        auto sections = detail::read_sections(module);
        if (!sections)
            return std::nullopt;
        return Module(std::move(owner), std::move(*sections));
    }

    inline std::optional<Module> current_executable() {
        return from_address(GetModuleHandleW(nullptr));
    }
} // namespace maml::module
