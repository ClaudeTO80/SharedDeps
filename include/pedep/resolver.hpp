/// @file resolver.hpp
/// @brief Public API: static resolution of a PE image's dependency graph.
///
/// The resolver turns a parsed root image into a graph of modules. It follows
/// imports, delay-load imports and export forwarders, and applies a DLL search
/// order described by SearchOrder. File access goes through ImageSource, so the
/// same code runs against the real file system on Windows and against
/// in-memory fixtures on any host.
///
/// Scope of this version: the standard safe search order, KnownDLLs, forwarders,
/// API Set names (classified, not resolved) and architecture checks. Not yet
/// modelled: SxS manifests, API Set schema redirection, loader-side caches and
/// the legacy current-directory search (excluded by design, as with SafeDLLSearchMode).

#pragma once

#include "pedep/pe_image.hpp"

#include <cstddef>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pedep {

/// @brief Read-only file access used by the resolver.
///
/// Paths are Windows-style strings. Comparison is case-insensitive, as on Windows.
class ImageSource {
public:
    virtual ~ImageSource() = default;

    /// @param path Full path to test.
    /// @return true if a regular file exists at @p path.
    [[nodiscard]] virtual bool exists(std::string_view path) const = 0;

    /// @param path Full path of an existing file.
    /// @return The parsed image, or the reason it could not be read or parsed.
    [[nodiscard]] virtual std::expected<PeImage, ParseError> load(std::string_view path) const = 0;
};

/// @brief Locations and names that drive the DLL search order.
struct SearchOrder {
    std::string applicationDir;         ///< Directory of the analysed executable.
    std::string systemDir;              ///< System directory, e.g. C:\Windows\System32. Source of KnownDLLs.
    std::string windowsDir;             ///< Windows directory, e.g. C:\Windows.
    std::vector<std::string> pathDirs;  ///< Entries of PATH, in order.
    std::vector<std::string> knownDlls; ///< KnownDLLs names, compared case-insensitively.
};

/// @brief Classification of a graph node.
enum class NodeKind {
    Found,     ///< A file was located (see DependencyNode::path).
    NotFound,  ///< Not located in any searched directory.
    ApiSet     ///< An API Set contract name (api-ms-win-* or ext-ms-*); not resolved to a file.
};

/// @brief Directed reference from one node to another.
struct DependencyEdge {
    std::size_t to = 0;       ///< Index into DependencyGraph::nodes.
    bool delayLoad = false;   ///< Referenced through the delay-load table.
    bool forwarder = false;   ///< Created by an export forwarder rather than an import.
};

/// @brief One module in the graph.
struct DependencyNode {
    std::string name;                     ///< Module name as first referenced, with extension.
    NodeKind kind = NodeKind::NotFound;
    std::string path;                     ///< Resolved path when kind is Found.
    std::optional<Arch> arch;             ///< Architecture, when the file was parsed.
    std::optional<ParseError> loadError;  ///< Set when the file was found but could not be parsed.
    bool archMismatch = false;            ///< Architecture differs from the root image.
    std::vector<DependencyEdge> edges;    ///< Outgoing references, without duplicates.
};

/// @brief Dependency graph. Node 0 is the root image.
struct DependencyGraph {
    std::vector<DependencyNode> nodes;
};

/// @brief Resolves the dependency graph of @p root.
/// @param root The already-parsed root image.
/// @param rootName File name of the root image, e.g. "app.exe".
/// @param source File access. Must outlive the call.
/// @param order Search configuration.
/// @return The graph. Each module appears once, however many times it is referenced.
[[nodiscard]] DependencyGraph resolve_dependencies(const PeImage& root,
                                                   std::string_view rootName,
                                                   const ImageSource& source,
                                                   const SearchOrder& order);

}  // namespace pedep
