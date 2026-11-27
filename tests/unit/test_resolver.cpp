/// @file test_resolver.cpp
/// @brief Tests for the dependency resolver, run against an in-memory file system.
///
/// Every module is a real PE image produced by pe_builder, so each test covers
/// the whole path: generate, store, parse, resolve.

#include "pedep/resolver.hpp"

#include "check.hpp"
#include "pe_builder.hpp"

#include <cstdio>
#include <cstddef>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

using namespace pedep;
using namespace pedep::testing;

namespace {

std::string lower(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return out;
}

/// @brief In-memory ImageSource. Lookups are case-insensitive, like Windows paths.
class MemorySource final : public ImageSource {
public:
    void add(std::string_view path, std::vector<std::byte> bytes) {
        files_[lower(path)] = std::move(bytes);
    }

    [[nodiscard]] bool exists(std::string_view path) const override {
        return files_.contains(lower(path));
    }

    [[nodiscard]] std::expected<PeImage, ParseError> load(std::string_view path) const override {
        const auto it = files_.find(lower(path));
        if (it == files_.end()) {
            return std::unexpected(ParseError::Io);
        }
        return parse_pe(it->second);
    }

private:
    std::map<std::string, std::vector<std::byte>> files_;
};

constexpr const char* kAppDir = "C:\\app";
constexpr const char* kSystemDir = "C:\\Windows\\System32";
constexpr const char* kWindowsDir = "C:\\Windows";
constexpr const char* kPathDir = "C:\\tools";

SearchOrder make_order() {
    SearchOrder o;
    o.applicationDir = kAppDir;
    o.systemDir = kSystemDir;
    o.windowsDir = kWindowsDir;
    o.pathDirs = {kPathDir};
    o.knownDlls = {"KERNEL32.dll", "ntdll.dll"};
    return o;
}

/// @brief Builds a PE image importing @p imports, with optional exports.
std::vector<std::byte> make_module(const std::vector<std::string>& imports,
                                   std::vector<ExportSpec> exports = {},
                                   bool is64 = true) {
    PeSpec spec;
    spec.is64 = is64;
    spec.machine = is64 ? 0x8664 : 0x014C;
    for (const auto& dll : imports) {
        spec.imports.push_back(make_import(dll, {"Fn"}));
    }
    spec.exports = std::move(exports);
    if (!spec.exports.empty()) {
        spec.exportDllName = "module.dll";
    }
    return build_pe(spec);
}

/// @return Node with the given case-insensitive name, or nullptr.
const DependencyNode* find_node(const DependencyGraph& g, std::string_view name) {
    for (const auto& n : g.nodes) {
        if (lower(n.name) == lower(name)) {
            return &n;
        }
    }
    return nullptr;
}

/// @return true if @p from has an edge to a node named @p to with the given flags.
bool has_edge(const DependencyGraph& g, std::string_view from, std::string_view to,
              bool delayLoad, bool forwarder) {
    const auto* src = find_node(g, from);
    if (!src) {
        return false;
    }
    for (const auto& e : src->edges) {
        if (lower(g.nodes[e.to].name) == lower(to) && e.delayLoad == delayLoad && e.forwarder == forwarder) {
            return true;
        }
    }
    return false;
}

/// @brief Parses @p bytes as the root image; records a failure and returns nullopt on error.
std::optional<PeImage> parse_root(const std::vector<std::byte>& bytes) {
    auto img = parse_pe(bytes);
    if (!img) {
        std::fprintf(stderr, "root parse failed: %s\n", to_string(img.error()));
        ++failure_count();
        return std::nullopt;
    }
    return std::move(*img);
}

void test_found_in_application_and_system_dirs() {
    MemorySource src;
    src.add(std::string(kAppDir) + "\\helper.dll", make_module({}));
    src.add(std::string(kSystemDir) + "\\KERNEL32.dll", make_module({}));

    const auto root = parse_root(make_module({"KERNEL32.dll", "helper.dll"}));
    if (!root) {
        return;
    }
    const auto g = resolve_dependencies(*root, "app.exe", src, make_order());

    const auto* helper = find_node(g, "helper.dll");
    const auto* kernel = find_node(g, "KERNEL32.dll");
    PEDEP_CHECK(helper && helper->kind == NodeKind::Found);
    PEDEP_CHECK(helper && helper->path == std::string(kAppDir) + "\\helper.dll");
    PEDEP_CHECK(kernel && kernel->kind == NodeKind::Found);
    PEDEP_CHECK(kernel && kernel->path == std::string(kSystemDir) + "\\KERNEL32.dll");
}

void test_application_dir_wins_over_path() {
    MemorySource src;
    src.add(std::string(kAppDir) + "\\shared.dll", make_module({}));
    src.add(std::string(kPathDir) + "\\shared.dll", make_module({}));

    const auto root = parse_root(make_module({"shared.dll"}));
    if (!root) {
        return;
    }
    const auto g = resolve_dependencies(*root, "app.exe", src, make_order());
    const auto* n = find_node(g, "shared.dll");
    PEDEP_CHECK(n && n->path == std::string(kAppDir) + "\\shared.dll");
}

void test_application_dir_wins_over_system_dir() {
    // Same name in the application directory and in System32: the application copy must win.
    MemorySource src;
    src.add(std::string(kAppDir) + "\\dup.dll", make_module({}));
    src.add(std::string(kSystemDir) + "\\dup.dll", make_module({}));

    const auto root = parse_root(make_module({"dup.dll"}));
    if (!root) {
        return;
    }
    const auto g = resolve_dependencies(*root, "app.exe", src, make_order());
    const auto* n = find_node(g, "dup.dll");
    PEDEP_CHECK(n && n->path == std::string(kAppDir) + "\\dup.dll");
}

void test_path_is_searched_last() {
    MemorySource src;
    src.add(std::string(kPathDir) + "\\onlyinpath.dll", make_module({}));

    const auto root = parse_root(make_module({"onlyinpath.dll"}));
    if (!root) {
        return;
    }
    const auto g = resolve_dependencies(*root, "app.exe", src, make_order());
    const auto* n = find_node(g, "onlyinpath.dll");
    PEDEP_CHECK(n && n->kind == NodeKind::Found && n->path == std::string(kPathDir) + "\\onlyinpath.dll");
}

void test_known_dlls_override_application_dir() {
    // A copy next to the executable must not be used for a KnownDLLs entry.
    MemorySource src;
    src.add(std::string(kAppDir) + "\\kernel32.dll", make_module({}));
    src.add(std::string(kSystemDir) + "\\kernel32.dll", make_module({}));

    const auto root = parse_root(make_module({"kernel32.dll"}));
    if (!root) {
        return;
    }
    const auto g = resolve_dependencies(*root, "app.exe", src, make_order());
    const auto* n = find_node(g, "kernel32.dll");
    PEDEP_CHECK(n && n->path == std::string(kSystemDir) + "\\kernel32.dll");
}

void test_not_found_and_api_set() {
    MemorySource src;
    const auto root = parse_root(make_module({"missing.dll", "api-ms-win-core-synch-l1-2-0.dll"}));
    if (!root) {
        return;
    }
    const auto g = resolve_dependencies(*root, "app.exe", src, make_order());

    const auto* missing = find_node(g, "missing.dll");
    PEDEP_CHECK(missing && missing->kind == NodeKind::NotFound);
    PEDEP_CHECK(missing && missing->path.empty());

    const auto* apiset = find_node(g, "api-ms-win-core-synch-l1-2-0.dll");
    PEDEP_CHECK(apiset && apiset->kind == NodeKind::ApiSet);
    PEDEP_CHECK(apiset && apiset->edges.empty());
}

void test_transitive_dependencies() {
    MemorySource src;
    src.add(std::string(kPathDir) + "\\b.dll", make_module({"c.dll"}));
    src.add(std::string(kPathDir) + "\\c.dll", make_module({}));

    const auto root = parse_root(make_module({"b.dll"}));
    if (!root) {
        return;
    }
    const auto g = resolve_dependencies(*root, "app.exe", src, make_order());
    PEDEP_CHECK(g.nodes.size() == 3);
    PEDEP_CHECK(has_edge(g, "app.exe", "b.dll", false, false));
    PEDEP_CHECK(has_edge(g, "b.dll", "c.dll", false, false));
    PEDEP_CHECK(find_node(g, "c.dll") && find_node(g, "c.dll")->kind == NodeKind::Found);
}

void test_cycle_terminates_and_dedupes() {
    MemorySource src;
    src.add(std::string(kPathDir) + "\\b.dll", make_module({"c.dll"}));
    src.add(std::string(kPathDir) + "\\c.dll", make_module({"b.dll"}));

    const auto root = parse_root(make_module({"b.dll", "c.dll"}));
    if (!root) {
        return;
    }
    const auto g = resolve_dependencies(*root, "app.exe", src, make_order());
    // app.exe, b.dll, c.dll: each module appears once despite the cycle.
    PEDEP_CHECK(g.nodes.size() == 3);
    PEDEP_CHECK(has_edge(g, "c.dll", "b.dll", false, false));
    PEDEP_CHECK(has_edge(g, "b.dll", "c.dll", false, false));
}

void test_forwarder_creates_edge() {
    MemorySource src;
    src.add(std::string(kPathDir) + "\\fwd.dll",
            make_module({}, {ExportSpec{"Heap", "NTDLL.RtlAllocateHeap"}}));
    src.add(std::string(kSystemDir) + "\\NTDLL.dll", make_module({}));

    const auto root = parse_root(make_module({"fwd.dll"}));
    if (!root) {
        return;
    }
    const auto g = resolve_dependencies(*root, "app.exe", src, make_order());
    PEDEP_CHECK(has_edge(g, "fwd.dll", "NTDLL.dll", false, true));
    const auto* ntdll = find_node(g, "NTDLL.dll");
    PEDEP_CHECK(ntdll && ntdll->kind == NodeKind::Found);
}

void test_delay_load_flag() {
    MemorySource src;
    src.add(std::string(kSystemDir) + "\\USER32.dll", make_module({}));

    PeSpec spec;
    spec.imports.push_back(make_import("USER32.dll", {"MessageBoxW"}, {}, true));
    const auto root = parse_root(build_pe(spec));
    if (!root) {
        return;
    }
    const auto g = resolve_dependencies(*root, "app.exe", src, make_order());
    PEDEP_CHECK(has_edge(g, "app.exe", "USER32.dll", true, false));
}

void test_architecture_mismatch_flagged() {
    MemorySource src;
    src.add(std::string(kPathDir) + "\\legacy.dll", make_module({}, {}, /*is64=*/false));

    const auto root = parse_root(make_module({"legacy.dll"}));  // x64 root
    if (!root) {
        return;
    }
    const auto g = resolve_dependencies(*root, "app.exe", src, make_order());
    const auto* n = find_node(g, "legacy.dll");
    PEDEP_CHECK(n && n->arch.has_value() && *n->arch == Arch::X86);
    PEDEP_CHECK(n && n->archMismatch);
    const auto* app = find_node(g, "app.exe");
    PEDEP_CHECK(app && !app->archMismatch);
}

void test_load_error_recorded() {
    MemorySource src;
    src.add(std::string(kAppDir) + "\\broken.dll", std::vector<std::byte>(64, std::byte{0x41}));

    const auto root = parse_root(make_module({"broken.dll"}));
    if (!root) {
        return;
    }
    const auto g = resolve_dependencies(*root, "app.exe", src, make_order());
    const auto* n = find_node(g, "broken.dll");
    PEDEP_CHECK(n && n->kind == NodeKind::Found);
    PEDEP_CHECK(n && n->loadError.has_value() && *n->loadError == ParseError::BadDosSignature);
    PEDEP_CHECK(n && n->edges.empty());
}

void test_case_insensitive_references() {
    MemorySource src;
    src.add(std::string(kAppDir) + "\\helper.dll", make_module({}));

    const auto root = parse_root(make_module({"Helper.DLL"}));
    if (!root) {
        return;
    }
    const auto g = resolve_dependencies(*root, "app.exe", src, make_order());
    const auto* n = find_node(g, "helper.dll");
    PEDEP_CHECK(n && n->kind == NodeKind::Found);
    PEDEP_CHECK(n && n->name == "Helper.DLL");  // Name keeps the first spelling.
}

}  // namespace

int main() {
    test_found_in_application_and_system_dirs();
    test_application_dir_wins_over_path();
    test_application_dir_wins_over_system_dir();
    test_path_is_searched_last();
    test_known_dlls_override_application_dir();
    test_not_found_and_api_set();
    test_transitive_dependencies();
    test_cycle_terminates_and_dedupes();
    test_forwarder_creates_edge();
    test_delay_load_flag();
    test_architecture_mismatch_flagged();
    test_load_error_recorded();
    test_case_insensitive_references();

    const int failures = failure_count();
    if (failures == 0) {
        std::printf("resolver: all tests passed\n");
        return 0;
    }
    std::printf("resolver: %d check(s) failed\n", failures);
    return 1;
}
