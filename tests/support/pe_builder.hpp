/// @file pe_builder.hpp
/// @brief Test-only generator of minimal, structurally valid PE images.
///
/// Fixtures are produced in memory from a specification, so the test suite
/// needs no binaries from Windows, no compiler and no network. The same
/// bytes come out on every host, which makes failures reproducible.

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace pedep::testing {

/// @brief One import block: a DLL and the symbols taken from it.
struct ImportSpec {
    std::string dll;                       ///< DLL name stored in the image.
    std::vector<std::string> names;        ///< Symbols imported by name.
    std::vector<std::uint16_t> ordinals;   ///< Symbols imported by ordinal.
    bool delayLoad = false;                ///< Place the block in the delay-load directory.
};

/// @brief One export. A non-empty forwarder makes it a forwarder export.
struct ExportSpec {
    std::string name;       ///< Export name.
    std::string forwarder;  ///< "DLL.Symbol" target, or empty for a code export.
};

/// @brief Builds an ImportSpec without designated initializers (keeps -Wextra quiet on all compilers).
[[nodiscard]] inline ImportSpec make_import(std::string dll, std::vector<std::string> names,
                                            std::vector<std::uint16_t> ordinals = {}, bool delayLoad = false) {
    ImportSpec s;
    s.dll = std::move(dll);
    s.names = std::move(names);
    s.ordinals = std::move(ordinals);
    s.delayLoad = delayLoad;
    return s;
}

/// @brief Builds an ExportSpec (empty forwarder means a code export).
[[nodiscard]] inline ExportSpec make_export(std::string name, std::string forwarder = {}) {
    ExportSpec e;
    e.name = std::move(name);
    e.forwarder = std::move(forwarder);
    return e;
}

/// @brief Description of the image to generate.
struct PeSpec {
    bool is64 = true;                     ///< PE32+ when true, PE32 when false.
    std::uint16_t machine = 0x8664;       ///< COFF machine value.
    std::string exportDllName;            ///< Name in the export directory.
    std::uint32_t exportOrdinalBase = 1;  ///< Ordinal base of the export table.
    std::vector<ImportSpec> imports;      ///< Import blocks, regular and delay-load.
    std::vector<ExportSpec> exports;      ///< Exports, in table order.
};

/// @brief File offset of data directory entry @p index, for the layout this builder emits.
/// @param is64 Whether the image is PE32+.
/// @param index Directory index (0 = export, 1 = import, 13 = delay import).
/// @return Byte offset of the entry's RVA field within the image.
[[nodiscard]] constexpr std::size_t data_dir_file_offset(bool is64, std::size_t index) noexcept {
    constexpr std::size_t optOffset = 0x98;
    return optOffset + (is64 ? 112 : 96) + index * 8;
}

/// @brief Generates a PE image from @p spec.
/// @param spec Description of the image.
/// @return The complete file bytes.
[[nodiscard]] std::vector<std::byte> build_pe(const PeSpec& spec);

}  // namespace pedep::testing
