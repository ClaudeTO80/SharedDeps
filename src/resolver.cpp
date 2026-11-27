/// @file resolver.cpp
/// @brief Implementation of the static dependency resolver.
///
/// The graph is built breadth-first. A node is created at most once per
/// case-insensitive name; its image is parsed at creation, and its references
/// are processed later from a work queue. That makes cycles terminate without
/// special handling.

#include "pedep/resolver.hpp"

#include <cstddef>
#include <deque>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace pedep {
namespace {

/// @return ASCII lowercase copy of @p s. Windows names are compared this way.
[[nodiscard]] std::string lower_ascii(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return out;
}

/// @return @p name with ".dll" appended when it has no extension.
[[nodiscard]] std::string with_dll_extension(std::string_view name) {
    std::string out(name);
    if (out.find('.') == std::string::npos) {
        out += ".dll";
    }
    return out;
}

/// @return true for API Set contract names, which are resolved by the loader's schema, not by file search.
[[nodiscard]] bool is_api_set(std::string_view name) {
    const std::string lower = lower_ascii(name);
    return lower.starts_with("api-ms-win-") || lower.starts_with("ext-ms-");
}

/// @return "dir\name", without doubling the separator.
[[nodiscard]] std::string join_path(std::string_view dir, std::string_view name) {
    if (dir.empty()) {
        return std::string(name);
    }
    std::string out(dir);
    if (out.back() != '\\' && out.back() != '/') {
        out += '\\';
    }
    out += name;
    return out;
}

/// @return The module a forwarder string points to: "NTDLL.RtlAllocateHeap" gives "NTDLL.dll".
/// Ordinal forwarders ("NTDLL.#12") give the same module.
[[nodiscard]] std::string module_of_forwarder(std::string_view forwarder) {
    const std::size_t dot = forwarder.find('.');
    return with_dll_extension(forwarder.substr(0, dot));
}

/// @brief Mutable state of one resolution run.
class State {
public:
    struct Pending {
        std::size_t node = 0;
        PeImage image;
    };

    State(const ImageSource& source, const SearchOrder& order, Arch rootArch)
        : source_(source), order_(order), rootArch_(rootArch) {}

    /// @return The index of the node for @p rawName, creating it if needed.
    std::size_t ensure_node(std::string_view rawName);

    /// @brief Adds an edge unless an identical one already exists.
    void add_edge(std::size_t from, std::size_t to, bool delayLoad, bool forwarder);

    /// @brief Registers the root node. Must be called before run().
    void add_root(const PeImage& root, std::string_view rootName);

    /// @brief Processes the work queue until every reachable node has been expanded.
    void run();

    [[nodiscard]] DependencyGraph take_graph() && { return std::move(graph_); }

private:
    /// @return Full path of the first match in search order, or nullopt.
    [[nodiscard]] std::optional<std::string> locate(std::string_view name) const;

    const ImageSource& source_;
    const SearchOrder& order_;
    Arch rootArch_;
    DependencyGraph graph_;
    std::unordered_map<std::string, std::size_t> index_;  ///< Lowercase name to node index.
    std::deque<Pending> work_;
};

std::optional<std::string> State::locate(std::string_view name) const {
    const std::string key = lower_ascii(name);

    // KnownDLLs are taken from the system directory before any search happens.
    // Simplification: a KnownDLLs entry is accepted only if the file exists there.
    // The real loader maps these from the KnownDLLs object directory.
    for (const auto& known : order_.knownDlls) {
        if (lower_ascii(known) == key) {
            const std::string path = join_path(order_.systemDir, name);
            if (source_.exists(path)) {
                return path;
            }
            return std::nullopt;
        }
    }

    // Safe search order. The current directory is excluded, as with SafeDLLSearchMode.
    std::vector<std::string> dirs = {order_.applicationDir, order_.systemDir, order_.windowsDir};
    dirs.insert(dirs.end(), order_.pathDirs.begin(), order_.pathDirs.end());
    for (const auto& dir : dirs) {
        if (dir.empty()) {
            continue;
        }
        std::string path = join_path(dir, name);
        if (source_.exists(path)) {
            return path;
        }
    }
    return std::nullopt;
}

std::size_t State::ensure_node(std::string_view rawName) {
    const std::string name = with_dll_extension(rawName);
    const std::string key = lower_ascii(name);
    if (const auto it = index_.find(key); it != index_.end()) {
        return it->second;
    }

    const std::size_t idx = graph_.nodes.size();
    index_.emplace(key, idx);

    DependencyNode node;
    node.name = name;

    if (is_api_set(name)) {
        node.kind = NodeKind::ApiSet;
        graph_.nodes.push_back(std::move(node));
        return idx;
    }

    auto path = locate(name);
    if (!path) {
        node.kind = NodeKind::NotFound;
        graph_.nodes.push_back(std::move(node));
        return idx;
    }

    node.kind = NodeKind::Found;
    node.path = *path;

    auto image = source_.load(*path);
    if (!image) {
        node.loadError = image.error();
        graph_.nodes.push_back(std::move(node));
        return idx;
    }

    node.arch = image->arch;
    node.archMismatch = image->arch != rootArch_;
    graph_.nodes.push_back(std::move(node));
    work_.push_back(Pending{idx, std::move(*image)});
    return idx;
}

void State::add_edge(std::size_t from, std::size_t to, bool delayLoad, bool forwarder) {
    auto& edges = graph_.nodes[from].edges;
    for (const auto& e : edges) {
        if (e.to == to && e.delayLoad == delayLoad && e.forwarder == forwarder) {
            return;
        }
    }
    edges.push_back(DependencyEdge{to, delayLoad, forwarder});
}

void State::add_root(const PeImage& root, std::string_view rootName) {
    DependencyNode node;
    node.name = std::string(rootName);
    node.kind = NodeKind::Found;
    node.path = join_path(order_.applicationDir, rootName);
    node.arch = root.arch;
    graph_.nodes.push_back(std::move(node));
    index_.emplace(lower_ascii(rootName), 0);
    work_.push_back(Pending{0, root});
}

void State::run() {
    while (!work_.empty()) {
        Pending item = std::move(work_.front());
        work_.pop_front();

        for (const auto& module : item.image.imports) {
            const std::size_t to = ensure_node(module.dll);
            add_edge(item.node, to, module.delayLoad, false);
        }
        for (const auto& exp : item.image.exports) {
            if (!exp.forwarder) {
                continue;
            }
            const std::size_t to = ensure_node(module_of_forwarder(*exp.forwarder));
            add_edge(item.node, to, false, true);
        }
    }
}

}  // namespace

DependencyGraph resolve_dependencies(const PeImage& root,
                                     std::string_view rootName,
                                     const ImageSource& source,
                                     const SearchOrder& order) {
    State state(source, order, root.arch);
    state.add_root(root, rootName);
    state.run();
    return std::move(state).take_graph();
}

}  // namespace pedep
