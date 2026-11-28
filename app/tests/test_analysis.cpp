/// @file test_analysis.cpp
/// @brief Tests for the GUI-independent analysis session.
///
/// Fixtures are written to a temporary directory from pe_builder output, so
/// each expected count is known in advance.

#include "analysis.hpp"
#include "json.hpp"

#include "check.hpp"
#include "pe_builder.hpp"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

using namespace pedep;
using namespace pedep::testing;
namespace fs = std::filesystem;

namespace {

void write_file(const fs::path& p, const std::vector<std::byte>& bytes) {
    std::ofstream out(p, std::ios::binary);
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}

std::vector<std::byte> module_importing(std::vector<std::string> dlls, bool is64 = true) {
    PeSpec spec;
    spec.is64 = is64;
    spec.machine = is64 ? 0x8664 : 0x014C;
    for (const auto& d : dlls) {
        spec.imports.push_back(make_import(d, {"Fn"}));
    }
    return build_pe(spec);
}

bool contains(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

void test_json_quote() {
    PEDEP_CHECK(app::json_quote("plain") == "\"plain\"");
    PEDEP_CHECK(app::json_quote("a\"b\\c") == "\"a\\\"b\\\\c\"");
    PEDEP_CHECK(app::json_quote("line\nend") == "\"line\\nend\"");
    PEDEP_CHECK(app::json_quote(std::string("\x01", 1)) == "\"\\u0001\"");
}

void test_analyse_fixture_tree(const fs::path& dir) {
    // Root imports: an x64 helper (found), an x86 library (found, arch mismatch),
    // a missing DLL and an API Set name.
    write_file(dir / "helper.dll", module_importing({}));
    write_file(dir / "legacy.dll", module_importing({}, /*is64=*/false));
    write_file(dir / "app.exe", module_importing({"helper.dll", "legacy.dll", "missing.dll",
                                                  "api-ms-win-core-synch-l1-2-0.dll"}));

    app::Session s;
    const auto err = s.analyze(dir / "app.exe");
    PEDEP_CHECK(!err.has_value());
    if (err) {
        std::fprintf(stderr, "analyze failed: %s\n", err->c_str());
        return;
    }

    const std::string summary = s.summary_json();
    PEDEP_CHECK(contains(summary, "\"root\":\"app.exe\""));
    PEDEP_CHECK(contains(summary, "\"nodes\":5"));
    PEDEP_CHECK(contains(summary, "\"found\":3"));
    PEDEP_CHECK(contains(summary, "\"notFound\":1"));
    PEDEP_CHECK(contains(summary, "\"apiSet\":1"));
    PEDEP_CHECK(contains(summary, "\"archMismatch\":1"));
    PEDEP_CHECK(contains(summary, "\"loadErrors\":0"));

    const std::string root = s.node_json(0);
    PEDEP_CHECK(contains(root, "\"arch\":\"x64\""));
    PEDEP_CHECK(contains(root, "\"edges\":["));
    PEDEP_CHECK(contains(root, "\"name\":\"missing.dll\""));

    const std::string legacy = s.node_json(2);
    PEDEP_CHECK(contains(legacy, "\"name\":\"legacy.dll\""));
    PEDEP_CHECK(contains(legacy, "\"arch\":\"x86\""));
    PEDEP_CHECK(contains(legacy, "\"archMismatch\":true"));

    PEDEP_CHECK(contains(s.node_json(99), "\"error\""));
}

void test_missing_root_reports_error(const fs::path& dir) {
    app::Session s;
    const auto err = s.analyze(dir / "does-not-exist.exe");
    PEDEP_CHECK(err.has_value());
    PEDEP_CHECK(!s.has_graph());
    PEDEP_CHECK(contains(s.summary_json(), "\"error\""));
}

}  // namespace

int main() {
    test_json_quote();

    const fs::path dir = fs::temp_directory_path() / "pedep_app_test";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir);

    test_analyse_fixture_tree(dir);
    test_missing_root_reports_error(dir);

    fs::remove_all(dir, ec);
    const int failures = failure_count();
    if (failures == 0) {
        std::printf("app analysis: all tests passed\n");
        return 0;
    }
    std::printf("app analysis: %d check(s) failed\n", failures);
    return 1;
}
