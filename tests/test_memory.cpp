#if defined(_WIN32)
#include <windows.h>
#endif

#include <maml/module.hpp>

#include <array>
#include <catch.hpp>
#include <limits>

TEST_CASE("memory scans keep v1 captures and select matches in address order", "[memory]") {
    using namespace maml::memory;
    const std::array<std::uint8_t, 12> bytes{
        0xAA, 0x11, 0xBB, 0xBB, 0xAA, 0xBB,
        0xE8, 0xFB, 0xFF, 0xFF, 0xFF, 0xCC
    };
    const maml::v1::Pattern gap("AA [0..2] @(tail) BB");
    const auto first = scan(bytes, gap);
    REQUIRE(first);
    CHECK(first->address == bytes.data());
    CHECK(first->match.capture("tail")->value == reinterpret_cast<std::uintptr_t>(bytes.data() + 2));
    const auto last = scan(bytes, gap, Direction::Backward);
    REQUIRE(last);
    CHECK(last->address == bytes.data() + 4);
    const auto earlier = scan(bytes, gap, Direction::Backward, 1);
    REQUIRE(earlier);
    CHECK(earlier->address == first->address);
    CHECK_FALSE(scan(bytes, gap, Direction::Forward, (std::numeric_limits<std::size_t>::max)()));

    const auto rel = scan(bytes, maml::v1::Pattern("E8 rel32(target) CC"));
    REQUIRE(rel);
    CHECK(rel->match.offset == 6);
    CHECK(rel->match.capture("target")->value == reinterpret_cast<std::uintptr_t>(bytes.data() + 6));
}

TEST_CASE("memory section scans share skip counts and respect span boundaries", "[memory]") {
    using namespace maml::memory;
    const std::array<std::uint8_t, 8> bytes{ 0xAA, 0xBB, 0xCC, 0xAA, 0xCC, 0xAA, 0xDD, 0xAA };
    const auto data = std::span{ bytes };
    const std::array sections{
        Section{".text", data.first(2), true},
        Section{".data", data.subspan(2, 2), false},
        Section{".text", data.subspan(4, 3), true},
        Section{".discard", data.last(1), true, true}
    };
    const maml::v1::Pattern pattern("AA");
    const auto forward = scan_executable(sections, pattern, Direction::Forward, 1);
    const auto backward = scan_section(sections, ".text", pattern, Direction::Backward, 1);
    REQUIRE(forward);
    REQUIRE(backward);
    CHECK(forward->address == bytes.data() + 5);
    CHECK(forward->match.offset == 1);
    CHECK(backward->address == bytes.data());
    CHECK_FALSE(scan_section(sections, ".missing", pattern));
    CHECK_FALSE(scan_section(sections, ".text", maml::v1::Pattern("BB [0..3] DD")));
    CHECK_FALSE(scan_executable(sections, pattern, Direction::Forward, 2));
    CHECK(scan_section(sections, ".discard", pattern));
    CHECK_FALSE(scan({}, pattern));
    CHECK_FALSE(scan(data, maml::v1::Pattern("@(here)"), Direction::Forward, bytes.size()));
}

#if defined(_WIN32)
TEST_CASE("the Windows module backend describes the current executable", "[memory][module]") {
    const auto module = maml::module::current_executable();
    REQUIRE(module);
    REQUIRE(module->base() == reinterpret_cast<const std::uint8_t*>(GetModuleHandleW(nullptr)));
    REQUIRE_FALSE(module->sections().empty());
    const auto hit = maml::memory::scan_executable(module->sections(), maml::v1::Pattern("??"));
    REQUIRE(hit);
    const auto owner = maml::module::from_address(hit->address);
    REQUIRE(owner);
    CHECK(owner->base() == module->base());
    CHECK_FALSE(maml::module::from_address(nullptr));
}

TEST_CASE("Windows readable runs merge adjacent pages and skip protected pages", "[memory][module]") {
    SYSTEM_INFO system{};
    GetSystemInfo(&system);
    const std::size_t page = system.dwPageSize;
    const auto release = [](void* address) { VirtualFree(address, 0, MEM_RELEASE); };
    const std::unique_ptr<void, decltype(release)> allocation(
        VirtualAlloc(nullptr, 5 * page, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), release);
    REQUIRE(allocation);
    auto* bytes = static_cast<std::uint8_t*>(allocation.get());
    bytes[page - 1] = 0xAA;
    bytes[page] = 0xBB;
    DWORD old_protection{};
    REQUIRE(VirtualProtect(bytes + page, page, PAGE_READONLY, &old_protection));
    REQUIRE(VirtualProtect(bytes + 2 * page, page, PAGE_READWRITE | PAGE_GUARD, &old_protection));
    REQUIRE(VirtualProtect(bytes + 3 * page, page, PAGE_NOACCESS, &old_protection));

    const auto begin = reinterpret_cast<std::uintptr_t>(bytes);
    std::vector<maml::memory::Section> sections;
    REQUIRE(maml::module::detail::append_readable_runs(sections, allocation.get(),
        begin, begin + 5 * page, ".text", true, false));
    REQUIRE(sections.size() == 2);
    CHECK(sections[0].bytes.size() == 2 * page);
    CHECK(sections[1].bytes.data() == bytes + 4 * page);
    const auto hit = maml::memory::scan_executable(sections, maml::v1::Pattern("AA BB"));
    REQUIRE(hit);
    CHECK(hit->address == bytes + page - 1);
}
#else
TEST_CASE("the module API can be included on a host without a backend", "[memory][module]") {
    STATIC_REQUIRE_FALSE(maml::module::available);
    CHECK_FALSE(maml::module::current_executable());
}
#endif
