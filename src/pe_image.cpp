/// @file pe_image.cpp
/// @brief Implementation of the PE static parser.
///
/// Offsets and sizes follow the Microsoft PE/COFF specification. Every
/// byte access goes through read_le(), which checks bounds and assembles
/// values byte by byte, so the code does not depend on host endianness,
/// struct padding or alignment.

#include "pedep/pe_image.hpp"

#include <fstream>
#include <utility>
#include <string>
#include <string_view>

namespace pedep {
namespace {

template <typename T>
using Expected = std::expected<T, ParseError>;

// --- Format constants -------------------------------------------------------

constexpr std::uint16_t kDosMagic = 0x5A4D;          ///< "MZ".
constexpr std::uint32_t kNtSignature = 0x00004550;   ///< "PE\0\0".
constexpr std::uint16_t kPe32Magic = 0x010B;
constexpr std::uint16_t kPe32PlusMagic = 0x020B;

constexpr std::uint64_t kDosLfanewOffset = 0x3C;
constexpr std::uint64_t kCoffHeaderSize = 20;
constexpr std::uint64_t kSectionHeaderSize = 40;
constexpr std::uint32_t kMaxSections = 96;  ///< Sanity bound; the loader enforces a similar limit.
constexpr std::uint32_t kMaxDataDirs = 16;

// Optional-header offsets (relative to the start of the optional header).
constexpr std::uint64_t kOptNumRvaPe32 = 92;
constexpr std::uint64_t kOptNumRvaPe32Plus = 108;
constexpr std::uint64_t kOptDataDirPe32 = 96;
constexpr std::uint64_t kOptDataDirPe32Plus = 112;

constexpr std::size_t kExportDirIndex = 0;
constexpr std::size_t kImportDirIndex = 1;
constexpr std::size_t kDelayImportDirIndex = 13;

constexpr std::uint64_t kImportDescriptorSize = 20;
constexpr std::uint64_t kDelayDescriptorSize = 32;
constexpr std::uint32_t kMaxExportFunctions = 0x10000;  ///< Ordinals are 16-bit.

constexpr std::uint64_t kOrdinalFlag64 = 0x8000000000000000ULL;
constexpr std::uint64_t kOrdinalFlag32 = 0x0000000080000000ULL;
constexpr std::uint32_t kDelayAttrRvaBased = 0x1;

// --- Bounds-checked little-endian access ------------------------------------

/// @brief Reads a little-endian integer at @p off, or nullopt if out of bounds.
/// @tparam T An unsigned integer type.
/// @param d The image bytes.
/// @param off Byte offset to read from.
template <typename T>
[[nodiscard]] std::optional<T> read_le(std::span<const std::byte> d, std::uint64_t off) noexcept {
    if (off > d.size() || d.size() - off < sizeof(T)) {
        return std::nullopt;
    }
    T value = 0;
    for (std::size_t i = 0; i < sizeof(T); ++i) {
        const auto byte = static_cast<T>(std::to_integer<std::uint8_t>(d[off + i]));
        value = static_cast<T>(value | static_cast<T>(byte << (8 * i)));
    }
    return value;
}

template <typename T>
[[nodiscard]] Expected<T> need(std::optional<T> v) {
    if (!v) {
        return std::unexpected(ParseError::Truncated);
    }
    return *v;
}

/// @brief Section table entry, reduced to the fields needed for RVA mapping.
struct Section {
    std::uint32_t virtualAddress = 0;
    std::uint32_t virtualSize = 0;
    std::uint32_t rawPointer = 0;
    std::uint32_t rawSize = 0;
};

/// @brief Data directory entry (RVA and size).
struct DataDir {
    std::uint32_t rva = 0;
    std::uint32_t size = 0;
};

/// @brief Header facts gathered before any table is read.
struct Layout {
    Arch arch = Arch::Other;
    bool is64 = false;
    std::uint64_t optOffset = 0;
    std::uint64_t dataDirOffset = 0;
    std::uint32_t numDataDirs = 0;
    std::vector<Section> sections;
};

/// @brief Read-only view of an image together with its parsed layout.
class ImageView {
public:
    ImageView(std::span<const std::byte> bytes, Layout layout) noexcept
        : bytes_(bytes), layout_(std::move(layout)) {}

    [[nodiscard]] const Layout& layout() const noexcept { return layout_; }

    [[nodiscard]] Expected<std::uint8_t> u8(std::uint64_t off) const {
        return need(read_le<std::uint8_t>(bytes_, off));
    }
    [[nodiscard]] Expected<std::uint16_t> u16(std::uint64_t off) const {
        return need(read_le<std::uint16_t>(bytes_, off));
    }
    [[nodiscard]] Expected<std::uint32_t> u32(std::uint64_t off) const {
        return need(read_le<std::uint32_t>(bytes_, off));
    }
    [[nodiscard]] Expected<std::uint64_t> u64(std::uint64_t off) const {
        return need(read_le<std::uint64_t>(bytes_, off));
    }

    /// @brief Maps an RVA to a file offset through the section table.
    /// @return The file offset, or nullopt if no section covers @p rva.
    [[nodiscard]] std::optional<std::uint64_t> rva_to_offset(std::uint32_t rva) const noexcept {
        for (const auto& s : layout_.sections) {
            if (rva < s.virtualAddress) {
                continue;
            }
            const std::uint32_t span = s.virtualSize != 0 ? s.virtualSize : s.rawSize;
            const std::uint32_t rel = rva - s.virtualAddress;
            if (rel >= span) {
                continue;
            }
            return static_cast<std::uint64_t>(s.rawPointer) + rel;
        }
        return std::nullopt;
    }

    /// @brief Like rva_to_offset(), but reports InvalidRva on failure.
    [[nodiscard]] Expected<std::uint64_t> at_rva(std::uint32_t rva) const {
        const auto off = rva_to_offset(rva);
        if (!off) {
            return std::unexpected(ParseError::InvalidRva);
        }
        return *off;
    }

    /// @brief Reads a NUL-terminated string at @p off, bounded by the image size.
    [[nodiscard]] Expected<std::string> cstring(std::uint64_t off) const {
        if (off >= bytes_.size()) {
            return std::unexpected(ParseError::Truncated);
        }
        std::string out;
        for (std::uint64_t i = off; i < bytes_.size(); ++i) {
            const auto c = static_cast<char>(std::to_integer<std::uint8_t>(bytes_[i]));
            if (c == '\0') {
                return out;
            }
            out.push_back(c);
        }
        return std::unexpected(ParseError::Truncated);
    }

    /// @brief Reads a NUL-terminated string at an RVA.
    [[nodiscard]] Expected<std::string> cstring_at_rva(std::uint32_t rva) const {
        auto off = at_rva(rva);
        if (!off) {
            return std::unexpected(off.error());
        }
        return cstring(*off);
    }

    /// @brief Reads a data directory entry. Missing entries read as {0, 0}.
    [[nodiscard]] Expected<DataDir> data_dir(std::size_t index) const {
        if (index >= layout_.numDataDirs) {
            return DataDir{};
        }
        const std::uint64_t off = layout_.dataDirOffset + index * 8;
        auto rva = u32(off);
        if (!rva) {
            return std::unexpected(rva.error());
        }
        auto size = u32(off + 4);
        if (!size) {
            return std::unexpected(size.error());
        }
        return DataDir{*rva, *size};
    }

private:
    std::span<const std::byte> bytes_;
    Layout layout_;
};

// --- Header parsing ---------------------------------------------------------

[[nodiscard]] Arch arch_from_machine(std::uint16_t machine) noexcept {
    switch (machine) {
        case 0x014C: return Arch::X86;
        case 0x8664: return Arch::X64;
        case 0xAA64: return Arch::Arm64;
        default:     return Arch::Other;
    }
}

[[nodiscard]] Expected<Layout> read_layout(std::span<const std::byte> d) {
    const auto dosMagic = need(read_le<std::uint16_t>(d, 0));
    if (!dosMagic) {
        return std::unexpected(dosMagic.error());
    }
    if (*dosMagic != kDosMagic) {
        return std::unexpected(ParseError::BadDosSignature);
    }

    const auto lfanew = need(read_le<std::uint32_t>(d, kDosLfanewOffset));
    if (!lfanew) {
        return std::unexpected(lfanew.error());
    }

    const auto ntSig = need(read_le<std::uint32_t>(d, *lfanew));
    if (!ntSig) {
        return std::unexpected(ntSig.error());
    }
    if (*ntSig != kNtSignature) {
        return std::unexpected(ParseError::BadNtSignature);
    }

    const std::uint64_t coff = static_cast<std::uint64_t>(*lfanew) + 4;
    const auto machine = need(read_le<std::uint16_t>(d, coff));
    const auto numSections = need(read_le<std::uint16_t>(d, coff + 2));
    const auto optSize = need(read_le<std::uint16_t>(d, coff + 16));
    if (!machine || !numSections || !optSize) {
        return std::unexpected(ParseError::Truncated);
    }

    Layout layout;
    layout.arch = arch_from_machine(*machine);
    layout.optOffset = coff + kCoffHeaderSize;

    const auto magic = need(read_le<std::uint16_t>(d, layout.optOffset));
    if (!magic) {
        return std::unexpected(magic.error());
    }

    std::uint64_t numRvaOff = 0;
    std::uint64_t minOptSize = 0;
    if (*magic == kPe32Magic) {
        layout.is64 = false;
        numRvaOff = kOptNumRvaPe32;
        layout.dataDirOffset = layout.optOffset + kOptDataDirPe32;
        minOptSize = kOptDataDirPe32;
    } else if (*magic == kPe32PlusMagic) {
        layout.is64 = true;
        numRvaOff = kOptNumRvaPe32Plus;
        layout.dataDirOffset = layout.optOffset + kOptDataDirPe32Plus;
        minOptSize = kOptDataDirPe32Plus;
    } else {
        return std::unexpected(ParseError::UnsupportedOptional);
    }

    const auto numDirs = need(read_le<std::uint32_t>(d, layout.optOffset + numRvaOff));
    if (!numDirs) {
        return std::unexpected(numDirs.error());
    }
    layout.numDataDirs = *numDirs < kMaxDataDirs ? *numDirs : kMaxDataDirs;

    // The data directories must lie inside the optional header as declared.
    if (*optSize < minOptSize + static_cast<std::uint64_t>(layout.numDataDirs) * 8) {
        return std::unexpected(ParseError::Malformed);
    }
    if (*numSections > kMaxSections) {
        return std::unexpected(ParseError::Malformed);
    }

    const std::uint64_t sectionTable = layout.optOffset + *optSize;
    layout.sections.reserve(*numSections);
    for (std::uint16_t i = 0; i < *numSections; ++i) {
        const std::uint64_t base = sectionTable + static_cast<std::uint64_t>(i) * kSectionHeaderSize;
        Section s;
        auto vsize = need(read_le<std::uint32_t>(d, base + 8));
        auto va = need(read_le<std::uint32_t>(d, base + 12));
        auto rawSize = need(read_le<std::uint32_t>(d, base + 16));
        auto rawPtr = need(read_le<std::uint32_t>(d, base + 20));
        if (!vsize || !va || !rawSize || !rawPtr) {
            return std::unexpected(ParseError::Truncated);
        }
        s.virtualSize = *vsize;
        s.virtualAddress = *va;
        s.rawSize = *rawSize;
        s.rawPointer = *rawPtr;
        layout.sections.push_back(s);
    }
    return layout;
}

// --- Import tables ----------------------------------------------------------

/// @brief Reads an import lookup/address table (thunk array) starting at @p rva.
///
/// Entries with the ordinal flag set are imported by ordinal. Other entries
/// are RVAs to IMAGE_IMPORT_BY_NAME structures (2-byte hint, then name).
/// The array ends at a zero entry.
[[nodiscard]] Expected<std::vector<ImportedFunction>>
read_thunks(const ImageView& img, std::uint32_t rva) {
    const bool is64 = img.layout().is64;
    const std::uint64_t entrySize = is64 ? 8 : 4;
    const std::uint64_t flag = is64 ? kOrdinalFlag64 : kOrdinalFlag32;

    auto start = img.at_rva(rva);
    if (!start) {
        return std::unexpected(start.error());
    }

    std::vector<ImportedFunction> out;
    for (std::uint64_t off = *start;; off += entrySize) {
        std::uint64_t entry = 0;
        if (is64) {
            auto v = img.u64(off);
            if (!v) {
                return std::unexpected(v.error());
            }
            entry = *v;
        } else {
            auto v = img.u32(off);
            if (!v) {
                return std::unexpected(v.error());
            }
            entry = *v;
        }
        if (entry == 0) {
            break;
        }

        ImportedFunction fn;
        if ((entry & flag) != 0) {
            fn.ordinal = static_cast<std::uint16_t>(entry & 0xFFFF);
        } else {
            if (entry > 0xFFFFFFFFULL) {
                return std::unexpected(ParseError::Malformed);
            }
            auto name = img.cstring_at_rva(static_cast<std::uint32_t>(entry) + 2);
            if (!name) {
                return std::unexpected(name.error());
            }
            fn.name = std::move(*name);
        }
        out.push_back(std::move(fn));
    }
    return out;
}

/// @brief Reads the regular import directory.
[[nodiscard]] Expected<std::vector<ImportModule>> read_imports(const ImageView& img) {
    auto dir = img.data_dir(kImportDirIndex);
    if (!dir) {
        return std::unexpected(dir.error());
    }
    std::vector<ImportModule> modules;
    if (dir->rva == 0) {
        return modules;
    }

    auto start = img.at_rva(dir->rva);
    if (!start) {
        return std::unexpected(start.error());
    }

    for (std::uint64_t off = *start;; off += kImportDescriptorSize) {
        auto originalFirstThunk = img.u32(off);
        auto nameRva = img.u32(off + 12);
        auto firstThunk = img.u32(off + 16);
        if (!originalFirstThunk || !nameRva || !firstThunk) {
            return std::unexpected(ParseError::Truncated);
        }
        if (*originalFirstThunk == 0 && *nameRva == 0 && *firstThunk == 0) {
            break;
        }

        auto dll = img.cstring_at_rva(*nameRva);
        if (!dll) {
            return std::unexpected(dll.error());
        }
        // Prefer the lookup table (names survive binding); fall back to the address table.
        const std::uint32_t thunkRva = *originalFirstThunk != 0 ? *originalFirstThunk : *firstThunk;
        auto fns = read_thunks(img, thunkRva);
        if (!fns) {
            return std::unexpected(fns.error());
        }

        ImportModule m;
        m.dll = std::move(*dll);
        m.delayLoad = false;
        m.functions = std::move(*fns);
        modules.push_back(std::move(m));
    }
    return modules;
}

/// @brief Reads the delay-load import directory (IMAGE_DELAYLOAD_DESCRIPTOR array).
[[nodiscard]] Expected<std::vector<ImportModule>> read_delay_imports(const ImageView& img) {
    auto dir = img.data_dir(kDelayImportDirIndex);
    if (!dir) {
        return std::unexpected(dir.error());
    }
    std::vector<ImportModule> modules;
    if (dir->rva == 0) {
        return modules;
    }

    auto start = img.at_rva(dir->rva);
    if (!start) {
        return std::unexpected(start.error());
    }

    for (std::uint64_t off = *start;; off += kDelayDescriptorSize) {
        auto attributes = img.u32(off);
        auto dllName = img.u32(off + 4);
        auto iat = img.u32(off + 12);
        auto int_ = img.u32(off + 16);
        if (!attributes || !dllName || !iat || !int_) {
            return std::unexpected(ParseError::Truncated);
        }
        if (*attributes == 0 && *dllName == 0 && *iat == 0 && *int_ == 0) {
            break;
        }
        // Only RVA-based descriptors are supported. VA-based ones (attribute bit 0 clear)
        // are a legacy form that needs the image base to convert; they are reported, not guessed.
        if ((*attributes & kDelayAttrRvaBased) == 0) {
            return std::unexpected(ParseError::Malformed);
        }

        auto dll = img.cstring_at_rva(*dllName);
        if (!dll) {
            return std::unexpected(dll.error());
        }
        auto fns = read_thunks(img, *int_);
        if (!fns) {
            return std::unexpected(fns.error());
        }

        ImportModule m;
        m.dll = std::move(*dll);
        m.delayLoad = true;
        m.functions = std::move(*fns);
        modules.push_back(std::move(m));
    }
    return modules;
}

// --- Export table -----------------------------------------------------------

[[nodiscard]] Expected<std::vector<Export>> read_exports(const ImageView& img, std::string& dllNameOut) {
    auto dir = img.data_dir(kExportDirIndex);
    if (!dir) {
        return std::unexpected(dir.error());
    }
    std::vector<Export> exports;
    if (dir->rva == 0) {
        return exports;
    }

    const std::uint64_t regionStart = dir->rva;
    const std::uint64_t regionEnd = regionStart + dir->size;

    auto base = img.at_rva(dir->rva);
    if (!base) {
        return std::unexpected(base.error());
    }
    auto nameRva = img.u32(*base + 12);
    auto ordinalBase = img.u32(*base + 16);
    auto numFunctions = img.u32(*base + 20);
    auto numNames = img.u32(*base + 24);
    auto addrFunctions = img.u32(*base + 28);
    auto addrNames = img.u32(*base + 32);
    auto addrOrdinals = img.u32(*base + 36);
    if (!nameRva || !ordinalBase || !numFunctions || !numNames ||
        !addrFunctions || !addrNames || !addrOrdinals) {
        return std::unexpected(ParseError::Truncated);
    }
    if (*numFunctions > kMaxExportFunctions) {
        return std::unexpected(ParseError::Malformed);
    }

    if (*nameRva != 0) {
        auto n = img.cstring_at_rva(*nameRva);
        if (!n) {
            return std::unexpected(n.error());
        }
        dllNameOut = std::move(*n);
    }

    // Names are attached to function indices through the ordinal table.
    std::vector<std::string> names(*numFunctions);
    if (*numNames > 0) {
        auto namesOff = img.at_rva(*addrNames);
        auto ordsOff = img.at_rva(*addrOrdinals);
        if (!namesOff) {
            return std::unexpected(namesOff.error());
        }
        if (!ordsOff) {
            return std::unexpected(ordsOff.error());
        }
        for (std::uint32_t j = 0; j < *numNames; ++j) {
            auto nameEntry = img.u32(*namesOff + static_cast<std::uint64_t>(j) * 4);
            auto index = img.u16(*ordsOff + static_cast<std::uint64_t>(j) * 2);
            if (!nameEntry || !index) {
                return std::unexpected(ParseError::Truncated);
            }
            if (*index >= *numFunctions) {
                return std::unexpected(ParseError::Malformed);
            }
            auto s = img.cstring_at_rva(*nameEntry);
            if (!s) {
                return std::unexpected(s.error());
            }
            names[*index] = std::move(*s);
        }
    }

    if (*numFunctions > 0) {
        auto funcsOff = img.at_rva(*addrFunctions);
        if (!funcsOff) {
            return std::unexpected(funcsOff.error());
        }
        for (std::uint32_t i = 0; i < *numFunctions; ++i) {
            auto fnRva = img.u32(*funcsOff + static_cast<std::uint64_t>(i) * 4);
            if (!fnRva) {
                return std::unexpected(fnRva.error());
            }
            if (*fnRva == 0) {
                continue;  // Unused ordinal slot.
            }
            Export e;
            e.name = names[i];
            e.ordinal = *ordinalBase + i;
            // An RVA inside the export directory itself denotes a forwarder string.
            if (*fnRva >= regionStart && *fnRva < regionEnd) {
                auto fwd = img.cstring_at_rva(*fnRva);
                if (!fwd) {
                    return std::unexpected(fwd.error());
                }
                e.forwarder = std::move(*fwd);
            }
            exports.push_back(std::move(e));
        }
    }
    return exports;
}

}  // namespace

const char* to_string(ParseError e) noexcept {
    switch (e) {
        case ParseError::Io:                  return "I/O error";
        case ParseError::Truncated:           return "truncated image";
        case ParseError::BadDosSignature:     return "bad DOS signature";
        case ParseError::BadNtSignature:      return "bad NT signature";
        case ParseError::UnsupportedOptional: return "unsupported optional header";
        case ParseError::InvalidRva:          return "RVA outside all sections";
        case ParseError::Malformed:           return "malformed structure";
    }
    return "unknown error";
}

std::expected<PeImage, ParseError> parse_pe(std::span<const std::byte> bytes) {
    auto layout = read_layout(bytes);
    if (!layout) {
        return std::unexpected(layout.error());
    }

    const ImageView img(bytes, std::move(*layout));

    PeImage out;
    out.arch = img.layout().arch;
    out.is64 = img.layout().is64;

    auto imports = read_imports(img);
    if (!imports) {
        return std::unexpected(imports.error());
    }
    auto delayed = read_delay_imports(img);
    if (!delayed) {
        return std::unexpected(delayed.error());
    }
    out.imports = std::move(*imports);
    for (auto& m : *delayed) {
        out.imports.push_back(std::move(m));
    }

    auto exports = read_exports(img, out.exportDllName);
    if (!exports) {
        return std::unexpected(exports.error());
    }
    out.exports = std::move(*exports);
    return out;
}

std::expected<PeImage, ParseError> parse_pe_file(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) {
        return std::unexpected(ParseError::Io);
    }
    const std::streamoff size = in.tellg();
    if (size < 0) {
        return std::unexpected(ParseError::Io);
    }
    in.seekg(0, std::ios::beg);

    std::vector<std::byte> buffer(static_cast<std::size_t>(size));
    if (!buffer.empty() && !in.read(reinterpret_cast<char*>(buffer.data()), size)) {
        return std::unexpected(ParseError::Io);
    }
    return parse_pe(buffer);
}

}  // namespace pedep
