/// @file analysis.cpp
/// @brief Implementation of the GUI-independent analysis session.

#include "analysis.hpp"

#include "json.hpp"

#include "pedep/pe_image.hpp"

#include <algorithm>
#include <cstdlib>
#include <string>
#include <vector>

#if defined(_WIN32)
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#endif

namespace pedep::app {
namespace {

namespace fs = std::filesystem;

/// @return Windows separators converted to '/' when the host is not Windows.
std::string native_path(std::string_view p) {
    std::string out(p);
#if !defined(_WIN32)
    std::replace(out.begin(), out.end(), '\\', '/');
#endif
    return out;
}

/// @return Node kind as used in the JSON protocol.
const char* kind_name(NodeKind k) {
    switch (k) {
        case NodeKind::Found:    return "found";
        case NodeKind::NotFound: return "not_found";
        case NodeKind::ApiSet:   return "api_set";
    }
    return "unknown";
}

std::string arch_name(Arch a) {
    switch (a) {
        case Arch::X86:   return "x86";
        case Arch::X64:   return "x64";
        case Arch::Arm64: return "arm64";
        case Arch::Other: return "other";
    }
    return "other";
}

/// @return Value of environment variable @p name, or "" when it is unset.
/// MSVC flags std::getenv as unsafe (C4996, an error under /WX), so the MSVC
/// build uses _dupenv_s. MinGW does not provide _dupenv_s, so it uses getenv.
std::string env_value(const char* name) {
#if defined(_MSC_VER)
    char* buf = nullptr;
    std::size_t len = 0;
    if (_dupenv_s(&buf, &len, name) != 0 || buf == nullptr) {
        return {};
    }
    std::string out(buf);
    std::free(buf);
    return out;
#else
    const char* v = std::getenv(name);
    return v ? std::string(v) : std::string();
#endif
}

#if defined(_WIN32)
/// @return Entries of HKLM\...\Session Manager\KnownDLLs, lowercased.
std::vector<std::string> read_known_dlls() {
    std::vector<std::string> out;
    HKEY key = nullptr;
    const char* path = "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\KnownDLLs";
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &key) != ERROR_SUCCESS) {
        return out;
    }
    for (DWORD index = 0;; ++index) {
        char name[256];
        DWORD nameLen = sizeof name;
        DWORD type = 0;
        char data[512];
        DWORD dataLen = sizeof data;
        const LONG rc = RegEnumValueA(key, index, name, &nameLen, nullptr, &type,
                                      reinterpret_cast<LPBYTE>(data), &dataLen);
        if (rc == ERROR_NO_MORE_ITEMS) {
            break;
        }
        if (rc != ERROR_SUCCESS || type != REG_SZ) {
            continue;
        }
        const std::string lname = name;
        // DllDirectory entries describe the directory, not a module name.
        if (lname.rfind("DllDirectory", 0) == 0) {
            continue;
        }
        out.emplace_back(data);
    }
    RegCloseKey(key);
    for (auto& s : out) {
        std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
    }
    return out;
}

std::string win_dir(UINT (*getter)(LPSTR, UINT)) {
    char buf[MAX_PATH];
    const UINT n = getter(buf, MAX_PATH);
    return (n > 0 && n < MAX_PATH) ? std::string(buf, n) : std::string();
}
#endif

}  // namespace

SearchOrder host_search_order(const fs::path& applicationDir) {
    SearchOrder order;
    order.applicationDir = applicationDir.string();
#if defined(_WIN32)
    order.systemDir = win_dir(GetSystemDirectoryA);
    order.windowsDir = win_dir(GetWindowsDirectoryA);
    order.knownDlls = read_known_dlls();
    {
        const std::string path = env_value("PATH");
        std::string_view rest(path);
        while (!rest.empty()) {
            const auto semi = rest.find(';');
            const auto piece = rest.substr(0, semi);
            if (!piece.empty()) {
                order.pathDirs.emplace_back(piece);
            }
            if (semi == std::string_view::npos) {
                break;
            }
            rest.remove_prefix(semi + 1);
        }
    }
#else
    // Non-Windows hosts have no system directories. Callers that analyse fixtures
    // provide them explicitly through the overload of Session::analyze.
    order.systemDir = env_value("PEDEP_SYSTEM_DIR");
#endif
    return order;
}

bool FileSystemSource::exists(std::string_view path) const {
    std::error_code ec;
    return fs::is_regular_file(fs::path(native_path(path)), ec);
}

std::expected<PeImage, ParseError> FileSystemSource::load(std::string_view path) const {
    return parse_pe_file(fs::path(native_path(path)));
}

std::optional<std::string> Session::analyze(const fs::path& rootPath) {
    const fs::path abs = fs::absolute(rootPath);
    const FileSystemSource source;
    return analyze(abs, source, host_search_order(abs.parent_path()));
}

std::optional<std::string> Session::analyze(const fs::path& rootPath,
                                            const ImageSource& source,
                                            const SearchOrder& order) {
    auto root = parse_pe_file(rootPath);
    if (!root) {
        return std::string("cannot analyse ") + rootPath.string() + ": " + to_string(root.error());
    }
    rootName_ = rootPath.filename().string();
    rootPath_ = rootPath.string();
    graph_ = resolve_dependencies(*root, rootName_, source, order);
    hasGraph_ = true;
    return std::nullopt;
}

std::string Session::summary_json() const {
    if (!hasGraph_) {
        return "{\"error\":\"no analysis\"}";
    }
    std::size_t found = 0, missing = 0, apiSets = 0, mismatches = 0, errors = 0;
    for (const auto& n : graph_.nodes) {
        switch (n.kind) {
            case NodeKind::Found:    ++found; break;
            case NodeKind::NotFound: ++missing; break;
            case NodeKind::ApiSet:   ++apiSets; break;
        }
        if (n.archMismatch) ++mismatches;
        if (n.loadError) ++errors;
    }
    return "{\"root\":" + json_quote(rootName_) +
           ",\"path\":" + json_quote(rootPath_) +
           ",\"nodes\":" + std::to_string(graph_.nodes.size()) +
           ",\"found\":" + std::to_string(found) +
           ",\"notFound\":" + std::to_string(missing) +
           ",\"apiSet\":" + std::to_string(apiSets) +
           ",\"archMismatch\":" + std::to_string(mismatches) +
           ",\"loadErrors\":" + std::to_string(errors) + "}";
}

std::string Session::node_json(std::size_t index) const {
    if (!hasGraph_ || index >= graph_.nodes.size()) {
        return "{\"error\":\"node index out of range\"}";
    }
    const auto& n = graph_.nodes[index];
    std::string out = "{\"index\":" + std::to_string(index) +
                      ",\"name\":" + json_quote(n.name) +
                      ",\"kind\":\"" + kind_name(n.kind) + "\"" +
                      ",\"path\":" + json_quote(n.path) +
                      ",\"arch\":" + (n.arch ? json_quote(arch_name(*n.arch)) : "null") +
                      ",\"archMismatch\":" + (n.archMismatch ? "true" : "false") +
                      ",\"loadError\":" + (n.loadError ? json_quote(to_string(*n.loadError)) : "null") +
                      ",\"edges\":[";
    for (std::size_t i = 0; i < n.edges.size(); ++i) {
        const auto& e = n.edges[i];
        if (i > 0) out += ',';
        out += "{\"to\":" + std::to_string(e.to) +
               ",\"name\":" + json_quote(graph_.nodes[e.to].name) +
               ",\"delay\":" + (e.delayLoad ? "true" : "false") +
               ",\"forwarder\":" + (e.forwarder ? "true" : "false") + "}";
    }
    out += "]}";
    return out;
}

}  // namespace pedep::app
