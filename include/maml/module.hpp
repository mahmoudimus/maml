// SPDX-License-Identifier: BSL-1.0 OR MIT
#pragma once

#include "memory.hpp"

#include <memory>
#include <vector>

namespace maml::module {
#if defined(_WIN32)
    inline constexpr bool available = true;
#else
    inline constexpr bool available = false;
#endif

    class Module {
    public:
        const std::uint8_t* base() const noexcept {
            return base_.get();
        }

        // Borrowed from this Module. Do not change page protections while scanning.
        std::span<const memory::Section> sections() const noexcept {
            return sections_;
        }

    private:
        friend std::optional<Module> from_address(const void* address);

        Module(std::shared_ptr<const std::uint8_t> base, std::vector<memory::Section> sections)
            : base_(std::move(base)), sections_(std::move(sections)) {}

        std::shared_ptr<const std::uint8_t> base_;
        std::vector<memory::Section> sections_;
    };

    // Discover a loader-managed module in the current process. A successful
    // result retains the module while the Module object is alive.
    inline std::optional<Module> from_address(const void* address);
    inline std::optional<Module> current_executable();
} // namespace maml::module

#if defined(_WIN32)
#include "detail/module_windows.hpp"
#else
namespace maml::module {
    inline std::optional<Module> from_address(const void*) {
        return std::nullopt;
    }

    inline std::optional<Module> current_executable() {
        return std::nullopt;
    }
}
#endif
