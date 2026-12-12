// SPDX-License-Identifier: BSL-1.0 OR MIT
#pragma once

// Consumers may have included Windows.h without NOMINMAX.
#pragma push_macro("min")
#pragma push_macro("max")
#undef min
#undef max

#include "v1.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace maml::memory {
    enum class Direction { Forward, Backward };

    struct Hit {
        const std::uint8_t* address;
        v1::Match match; // Offset within the scanned range. Address captures use the actual base.
    };

    struct Section {
        std::string name;
        std::span<const std::uint8_t> bytes;
        bool executable = false;
        bool discardable = false;
        // Optional trusted instruction boundaries (start -> end, offsets into
        // `bytes`). With them an instruction token matches only at a known
        // start with the recorded length; without them it decodes whatever
        // is at the cursor. Borrowed: keep the map alive during the scan.
        const std::map<std::uint64_t, std::uint64_t>* instructions = nullptr;
    };

    namespace detail {
        inline std::optional<Hit> scan_range(std::span<const std::uint8_t> bytes,
            const v1::Pattern& pattern, Direction direction, std::size_t& skip,
            const std::map<std::uint64_t, std::uint64_t>* instructions = nullptr) {
            if (bytes.empty())
                return std::nullopt;
            v1::Image image{ bytes, reinterpret_cast<std::uintptr_t>(bytes.data()), {} };
            image.instructions = instructions;
            if (direction == Direction::Forward) {
                const auto limit = std::min(skip, bytes.size() - 1) + 1;
                for (auto& match : pattern.find_all(image, limit)) {
                    // v1 allows a zero-width match at the end. A memory hit must address a byte.
                    if (match.offset == bytes.size())
                        break;
                    if (skip == 0)
                        return Hit{ bytes.data() + match.offset, std::move(match) };
                    --skip;
                }
            } else {
                for (auto offset = bytes.size(); offset != 0;) {
                    --offset;
                    if (auto match = pattern.match_at(image, offset)) {
                        if (skip == 0)
                            return Hit{ bytes.data() + offset, std::move(*match) };
                        --skip;
                    }
                }
            }
            return std::nullopt;
        }

        template<class Filter>
        std::optional<Hit> scan_sections(std::span<const Section> sections, Filter filter,
            const v1::Pattern& pattern, Direction direction, std::size_t skip) {
            for (std::size_t index = 0; index < sections.size(); ++index) {
                const auto& section = sections[direction == Direction::Forward ? index : sections.size() - 1 - index];
                if (filter(section)) {
                    if (auto hit = scan_range(section.bytes, pattern, direction, skip, section.instructions))
                        return hit;
                }
            }
            return std::nullopt;
        }
    } // namespace detail

    // Keep the backing memory alive and readable throughout the scan.
    // `instructions` (offsets into `bytes`) restricts instruction tokens to
    // known instruction starts; see Section::instructions.
    inline std::optional<Hit> scan(std::span<const std::uint8_t> bytes, const v1::Pattern& pattern,
        Direction direction = Direction::Forward, std::size_t skip = 0,
        const std::map<std::uint64_t, std::uint64_t>* instructions = nullptr) {
        if (skip >= bytes.size())
            return std::nullopt;
        return detail::scan_range(bytes, pattern, direction, skip, instructions);
    }

    // Supply nonoverlapping sections in ascending address order. Each span is
    // scanned independently, with a single skip count across the selected spans.
    inline std::optional<Hit> scan_section(std::span<const Section> sections, std::string_view name,
        const v1::Pattern& pattern, Direction direction = Direction::Forward, std::size_t skip = 0) {
        return detail::scan_sections(sections, [name](const Section& section) { return section.name == name; },
            pattern, direction, skip);
    }

    inline std::optional<Hit> scan_executable(std::span<const Section> sections, const v1::Pattern& pattern,
        Direction direction = Direction::Forward, std::size_t skip = 0) {
        return detail::scan_sections(sections, [](const Section& section) { return section.executable && !section.discardable; },
            pattern, direction, skip);
    }
} // namespace maml::memory

#pragma pop_macro("max")
#pragma pop_macro("min")
