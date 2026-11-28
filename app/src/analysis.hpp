/// @file analysis.hpp
/// @brief GUI-independent analysis session: parses a root image, resolves its
/// graph and serialises nodes as JSON for the frontend.
///
/// Nothing here depends on webui. The session is therefore testable on any host.

#pragma once

#include "pedep/resolver.hpp"

#include <expected>
#include <string_view>

#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>

namespace pedep::app {

/// @brief Builds the search configuration for the host.
///
/// On Windows it reads the system and Windows directories, PATH and the KnownDLLs
/// list from the registry. Elsewhere it returns empty system settings, so the
/// result is only meaningful for fixtures and tests.
/// @param applicationDir Directory of the analysed executable.
[[nodiscard]] SearchOrder host_search_order(const std::filesystem::path& applicationDir);

/// @brief ImageSource backed by the real file system.
///
/// Windows-style separators are normalised on non-Windows hosts, so the same
/// search code can be exercised against fixtures on Linux.
class FileSystemSource final : public ImageSource {
public:
    [[nodiscard]] bool exists(std::string_view path) const override;
    [[nodiscard]] std::expected<PeImage, ParseError> load(std::string_view path) const override;
};

/// @brief One analysis of a root executable or library.
class Session {
public:
    /// @brief Parses and resolves @p rootPath.
    /// @return an error message on failure, empty optional on success.
    [[nodiscard]] std::optional<std::string> analyze(const std::filesystem::path& rootPath);

    /// @brief Overload with an explicit search order and source, used by tests.
    [[nodiscard]] std::optional<std::string> analyze(const std::filesystem::path& rootPath,
                                                     const ImageSource& source,
                                                     const SearchOrder& order);

    /// @return JSON object with the root name and per-kind node counts.
    [[nodiscard]] std::string summary_json() const;

    /// @return JSON object for node @p index, including its outgoing edges.
    /// Returns {"error":"..."} for an index outside the graph.
    [[nodiscard]] std::string node_json(std::size_t index) const;

    [[nodiscard]] bool has_graph() const noexcept { return hasGraph_; }

private:
    DependencyGraph graph_;
    std::string rootName_;
    std::string rootPath_;
    bool hasGraph_ = false;
};

}  // namespace pedep::app
