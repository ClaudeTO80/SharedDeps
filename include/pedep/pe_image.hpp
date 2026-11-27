/// @file pe_image.hpp
/// @brief Public API: static parsing of PE (Portable Executable) images.
///
/// The parser works on a byte span and performs no I/O except in
/// parse_pe_file(). It does not depend on any OS API, so it builds and
/// tests on every host. All reads are bounds-checked; malformed input
/// yields a ParseError and never undefined behaviour.

#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace pedep {

/// CPU architecture declared in the COFF file header.
enum class Arch {
    X86,    ///< IMAGE_FILE_MACHINE_I386 (0x014C).
    X64,    ///< IMAGE_FILE_MACHINE_AMD64 (0x8664).
    Arm64,  ///< IMAGE_FILE_MACHINE_ARM64 (0xAA64).
    Other   ///< Any other value.
};

/// Reasons a PE image cannot be parsed.
enum class ParseError {
    Io,                   ///< The file could not be opened or read.
    Truncated,            ///< A structure extends past the end of the input.
    BadDosSignature,      ///< Missing "MZ" signature at offset 0.
    BadNtSignature,       ///< Missing "PE\\0\\0" signature at e_lfanew.
    UnsupportedOptional,  ///< Optional header magic is neither PE32 nor PE32+.
    InvalidRva,           ///< An RVA does not map into any section.
    Malformed             ///< Structurally inconsistent data.
};

/// @brief Returns a stable, human-readable name for an error.
/// @param e The error to describe.
/// @return A static string; never null.
[[nodiscard]] const char* to_string(ParseError e) noexcept;

/// @brief One entry of an import table.
struct ImportedFunction {
    std::string name;                      ///< Symbol name; empty for ordinal-only imports.
    std::optional<std::uint16_t> ordinal;  ///< Set when the import is by ordinal.
};

/// @brief All functions imported from one DLL.
struct ImportModule {
    std::string dll;                         ///< DLL name as stored in the image, case preserved.
    bool delayLoad = false;                  ///< True if taken from the delay-load directory.
    std::vector<ImportedFunction> functions; ///< Imported symbols, in table order.
};

/// @brief One exported symbol.
struct Export {
    std::string name;                      ///< Export name; empty if the symbol has no name.
    std::uint32_t ordinal = 0;             ///< Export base plus table index.
    std::optional<std::string> forwarder;  ///< "DLL.Symbol" when the export is a forwarder.
};

/// @brief Parsed view of the parts of a PE image needed for dependency analysis.
struct PeImage {
    Arch arch = Arch::Other;               ///< Architecture from the COFF header.
    bool is64 = false;                     ///< True for PE32+, false for PE32.
    std::string exportDllName;             ///< Name stored in the export directory, if any.
    std::vector<ImportModule> imports;     ///< Regular and delay-load imports, in file order.
    std::vector<Export> exports;           ///< Exports, in table order.
};

/// @brief Parses a PE image from memory.
/// @param bytes The complete image. The span is not retained after return.
/// @return The parsed image, or the reason parsing failed.
[[nodiscard]] std::expected<PeImage, ParseError> parse_pe(std::span<const std::byte> bytes);

/// @brief Reads a file from disk and parses it as a PE image.
/// @param path Path of the file to read.
/// @return The parsed image, ParseError::Io if the file cannot be read,
///         or any other parse error.
[[nodiscard]] std::expected<PeImage, ParseError> parse_pe_file(const std::filesystem::path& path);

}  // namespace pedep
