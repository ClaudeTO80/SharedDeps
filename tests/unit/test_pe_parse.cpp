/// @file test_pe_parse.cpp
/// @brief Unit and robustness tests for the PE parser.
///
/// Fixtures come from pe_builder, so every expected value is known in
/// advance. Failures therefore point at the parser, not at the input data.

#include "pedep/pe_image.hpp"

#include "check.hpp"
#include "pe_builder.hpp"

#include <cstdio>
#include <cstdint>
#include <random>
#include <string>
#include <string_view>
#include <vector>

using namespace pedep;
using namespace pedep::testing;

namespace {

/// @brief Parses @p bytes and returns the image, or nullopt after recording a failure.
std::optional<PeImage> must_parse(const std::vector<std::byte>& bytes, const char* what) {
    auto img = parse_pe(bytes);
    if (!img) {
        std::fprintf(stderr, "%s: parse failed: %s\n", what, to_string(img.error()));
        ++failure_count();
        return std::nullopt;
    }
    return std::move(*img);
}

/// @brief Returns the module named @p dll, or nullptr.
const ImportModule* find_module(const PeImage& img, std::string_view dll) {
    for (const auto& m : img.imports) {
        if (m.dll == dll) {
            return &m;
        }
    }
    return nullptr;
}

void test_pe32plus_named_imports() {
    PeSpec spec;
    spec.is64 = true;
    spec.machine = 0x8664;
    spec.imports.push_back(make_import("KERNEL32.dll", {"CreateFileW", "CloseHandle"}));

    const auto bytes = build_pe(spec);
    const auto img = must_parse(bytes, "pe32+ named imports");
    if (!img) {
        return;
    }
    PEDEP_CHECK(img->is64);
    PEDEP_CHECK(img->arch == Arch::X64);
    PEDEP_CHECK(img->imports.size() == 1);

    const auto* m = find_module(*img, "KERNEL32.dll");
    PEDEP_CHECK(m != nullptr);
    if (!m) {
        return;
    }
    PEDEP_CHECK(!m->delayLoad);
    PEDEP_CHECK(m->functions.size() == 2);
    if (m->functions.size() == 2) {
        PEDEP_CHECK(m->functions[0].name == "CreateFileW");
        PEDEP_CHECK(m->functions[1].name == "CloseHandle");
        PEDEP_CHECK(!m->functions[0].ordinal.has_value());
    }
}

void test_pe32_ordinal_and_named_imports() {
    PeSpec spec;
    spec.is64 = false;
    spec.machine = 0x014C;
    spec.imports.push_back(make_import("WS2_32.dll", {"connect"}, {42}));

    const auto bytes = build_pe(spec);
    const auto img = must_parse(bytes, "pe32 mixed imports");
    if (!img) {
        return;
    }
    PEDEP_CHECK(!img->is64);
    PEDEP_CHECK(img->arch == Arch::X86);

    const auto* m = find_module(*img, "WS2_32.dll");
    PEDEP_CHECK(m != nullptr);
    if (!m || m->functions.size() != 2) {
        PEDEP_CHECK(false);
        return;
    }
    PEDEP_CHECK(m->functions[0].name == "connect");
    PEDEP_CHECK(m->functions[1].name.empty());
    PEDEP_CHECK(m->functions[1].ordinal.has_value() && *m->functions[1].ordinal == 42);
}

void test_delay_load_imports() {
    PeSpec spec;
    spec.imports.push_back(make_import("KERNEL32.dll", {"GetCurrentProcessId"}));
    spec.imports.push_back(make_import("USER32.dll", {"MessageBoxW"}, {}, true));

    const auto bytes = build_pe(spec);
    const auto img = must_parse(bytes, "delay imports");
    if (!img) {
        return;
    }
    PEDEP_CHECK(img->imports.size() == 2);

    const auto* regular = find_module(*img, "KERNEL32.dll");
    const auto* delayed = find_module(*img, "USER32.dll");
    PEDEP_CHECK(regular != nullptr && !regular->delayLoad);
    PEDEP_CHECK(delayed != nullptr && delayed->delayLoad);
    if (delayed && delayed->functions.size() == 1) {
        PEDEP_CHECK(delayed->functions[0].name == "MessageBoxW");
    } else {
        PEDEP_CHECK(false);
    }
}

void test_exports_with_forwarders() {
    PeSpec spec;
    spec.exportDllName = "MYLIB.dll";
    spec.exportOrdinalBase = 5;
    spec.exports.push_back(make_export("Alpha"));
    spec.exports.push_back(make_export("Beta", "NTDLL.RtlAllocateHeap"));

    const auto bytes = build_pe(spec);
    const auto img = must_parse(bytes, "exports");
    if (!img) {
        return;
    }
    PEDEP_CHECK(img->exportDllName == "MYLIB.dll");
    PEDEP_CHECK(img->exports.size() == 2);
    if (img->exports.size() != 2) {
        return;
    }
    PEDEP_CHECK(img->exports[0].name == "Alpha");
    PEDEP_CHECK(img->exports[0].ordinal == 5);
    PEDEP_CHECK(!img->exports[0].forwarder.has_value());
    PEDEP_CHECK(img->exports[1].name == "Beta");
    PEDEP_CHECK(img->exports[1].ordinal == 6);
    PEDEP_CHECK(img->exports[1].forwarder.has_value());
    PEDEP_CHECK(img->exports[1].forwarder.value_or("") == "NTDLL.RtlAllocateHeap");
}

void test_image_without_directories() {
    const auto bytes = build_pe(PeSpec{});
    const auto img = must_parse(bytes, "empty image");
    if (!img) {
        return;
    }
    PEDEP_CHECK(img->imports.empty());
    PEDEP_CHECK(img->exports.empty());
}

void test_error_reporting() {
    PeSpec spec;
    spec.imports.push_back(make_import("KERNEL32.dll", {"ExitProcess"}));
    const auto good = build_pe(spec);

    {
        auto b = good;
        b[0] = std::byte{'X'};
        auto r = parse_pe(b);
        PEDEP_CHECK(!r.has_value() && r.error() == ParseError::BadDosSignature);
    }
    {
        auto b = good;
        b[0x80] = std::byte{0};
        auto r = parse_pe(b);
        PEDEP_CHECK(!r.has_value() && r.error() == ParseError::BadNtSignature);
    }
    {
        auto b = good;
        b[0x98] = std::byte{0x34};
        b[0x99] = std::byte{0x12};
        auto r = parse_pe(b);
        PEDEP_CHECK(!r.has_value() && r.error() == ParseError::UnsupportedOptional);
    }
    {
        auto b = good;
        const std::size_t off = data_dir_file_offset(true, 1);
        b[off] = std::byte{0x00};
        b[off + 1] = std::byte{0x00};
        b[off + 2] = std::byte{0x00};
        b[off + 3] = std::byte{0xDE};  // Import RVA 0xDE000000: outside every section.
        auto r = parse_pe(b);
        PEDEP_CHECK(!r.has_value() && r.error() == ParseError::InvalidRva);
    }
    {
        std::vector<std::byte> cut(good.begin(), good.begin() + 0x100);
        auto r = parse_pe(cut);
        PEDEP_CHECK(!r.has_value() && r.error() == ParseError::Truncated);
    }
    {
        auto r = parse_pe(std::span<const std::byte>{});
        PEDEP_CHECK(!r.has_value() && r.error() == ParseError::Truncated);
    }
    {
        auto r = parse_pe_file("/nonexistent/path/does-not-exist.dll");
        PEDEP_CHECK(!r.has_value() && r.error() == ParseError::Io);
    }
}

/// @brief Every prefix and many random mutations must parse or fail cleanly.
///
/// The value of this test appears under sanitizers: an out-of-bounds read
/// or signed overflow shows up as a sanitizer report, not a silent pass.
void test_robustness() {
    PeSpec spec;
    spec.exportDllName = "ROBUST.dll";
    spec.imports.push_back(make_import("KERNEL32.dll", {"A", "B"}, {7}));
    spec.imports.push_back(make_import("USER32.dll", {"C"}, {}, true));
    spec.exports.push_back(make_export("E1"));
    spec.exports.push_back(make_export("E2", "K.F"));
    const auto good = build_pe(spec);

    for (std::size_t len = 0; len <= good.size(); ++len) {
        std::vector<std::byte> prefix(good.begin(), good.begin() + static_cast<std::ptrdiff_t>(len));
        (void)parse_pe(prefix);
    }

    std::mt19937 rng(0xC0FFEE);  // Fixed seed: failures are reproducible.
    std::uniform_int_distribution<std::size_t> pos(0, good.size() - 1);
    std::uniform_int_distribution<int> byte(0, 255);
    for (int iter = 0; iter < 20000; ++iter) {
        auto mutated = good;
        const int edits = 1 + static_cast<int>(rng() % 4);
        for (int e = 0; e < edits; ++e) {
            mutated[pos(rng)] = static_cast<std::byte>(byte(rng));
        }
        (void)parse_pe(mutated);
    }
    PEDEP_CHECK(true);  // Reaching this line means no crash or sanitizer report.
}

}  // namespace

int main() {
    test_pe32plus_named_imports();
    test_pe32_ordinal_and_named_imports();
    test_delay_load_imports();
    test_exports_with_forwarders();
    test_image_without_directories();
    test_error_reporting();
    test_robustness();

    const int failures = failure_count();
    if (failures == 0) {
        std::printf("all tests passed\n");
        return 0;
    }
    std::printf("%d check(s) failed\n", failures);
    return 1;
}
