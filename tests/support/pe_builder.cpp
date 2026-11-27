/// @file pe_builder.cpp
/// @brief Implementation of the synthetic PE generator.
///
/// Layout: a single section ".idata" at RVA 0x1000, raw data at file offset
/// 0x200. The section body is assembled in a growing blob. Each structure is
/// written after everything it references, so every RVA is known when it is
/// emitted. The exception is directory fields, which are patched afterwards.

#include "pe_builder.hpp"

#include <cstdint>
#include <string_view>

namespace pedep::testing {
namespace {

constexpr std::uint32_t kSectionRva = 0x1000;
constexpr std::uint32_t kRawPointer = 0x200;
constexpr std::uint32_t kFileAlignment = 0x200;
constexpr std::uint32_t kSectionAlignment = 0x1000;
constexpr std::size_t kNtOffset = 0x80;
constexpr std::uint64_t kImageBase64 = 0x140000000ULL;
constexpr std::uint32_t kImageBase32 = 0x00400000U;
constexpr std::uint64_t kOrdinalFlag64 = 0x8000000000000000ULL;
constexpr std::uint64_t kOrdinalFlag32 = 0x0000000080000000ULL;

/// @brief Growing section body with RVA-aware helpers.
class Blob {
public:
    /// @return RVA of the next byte to be appended.
    [[nodiscard]] std::uint32_t here() const {
        return kSectionRva + static_cast<std::uint32_t>(data_.size());
    }

    /// @brief Appends @p n zero bytes.
    void zeros(std::size_t n) { data_.insert(data_.end(), n, 0); }

    /// @brief Pads with zeros up to a multiple of @p alignment.
    void align(std::size_t alignment) {
        while (data_.size() % alignment != 0) {
            data_.push_back(0);
        }
    }

    /// @brief Appends the low @p n bytes of @p value, little-endian. @p n must be at most 8.
    void le(std::uint64_t value, std::size_t n) {
        for (std::size_t i = 0; i < n; ++i) {
            data_.push_back(static_cast<std::uint8_t>(value >> (8 * i)));
        }
    }

    /// @brief Appends a NUL-terminated string.
    /// @return RVA of the first character.
    std::uint32_t str(std::string_view s) {
        const std::uint32_t at = here();
        data_.insert(data_.end(), s.begin(), s.end());
        data_.push_back(0);
        return at;
    }

    /// @brief Overwrites @p n bytes at @p rva with @p value, little-endian.
    void patch(std::uint32_t rva, std::uint64_t value, std::size_t n) {
        const std::size_t off = rva - kSectionRva;
        for (std::size_t i = 0; i < n; ++i) {
            data_[off + i] = static_cast<std::uint8_t>(value >> (8 * i));
        }
    }

    [[nodiscard]] std::size_t size() const { return data_.size(); }
    [[nodiscard]] const std::vector<std::uint8_t>& bytes() const { return data_; }

private:
    std::vector<std::uint8_t> data_;
};

/// @brief Writes an import lookup/address table and returns its RVA.
///
/// Called twice per import block so that the lookup and address tables are
/// separate copies, as in real images.
std::uint32_t write_thunks(Blob& b, const std::vector<std::uint64_t>& entries, std::size_t ptrSize) {
    b.align(ptrSize);
    const std::uint32_t start = b.here();
    for (const auto e : entries) {
        b.le(e, ptrSize);
    }
    b.le(0, ptrSize);
    return start;
}

struct PendingImport {
    std::uint32_t dllRva = 0;
    std::uint32_t intRva = 0;
    std::uint32_t iatRva = 0;
};

}  // namespace

std::vector<std::byte> build_pe(const PeSpec& spec) {
    Blob b;
    const std::size_t ptrSize = spec.is64 ? 8 : 4;
    const std::uint64_t ordFlag = spec.is64 ? kOrdinalFlag64 : kOrdinalFlag32;

    // Code stub: one RET. Target of every non-forwarded export.
    const std::uint32_t stubRva = b.here();
    b.le(0xC3, 1);

    // Hint/name entries and thunk arrays for each import block.
    std::vector<PendingImport> regular;
    std::vector<PendingImport> delayed;
    for (const auto& imp : spec.imports) {
        PendingImport p;
        p.dllRva = b.str(imp.dll);

        std::vector<std::uint64_t> entries;
        for (const auto& name : imp.names) {
            entries.push_back(b.here());  // RVA of IMAGE_IMPORT_BY_NAME.
            b.le(0, 2);                   // Hint.
            b.str(name);
            b.align(2);
        }
        for (const auto ord : imp.ordinals) {
            entries.push_back(ordFlag | ord);
        }

        p.intRva = write_thunks(b, entries, ptrSize);
        p.iatRva = write_thunks(b, entries, ptrSize);
        (imp.delayLoad ? delayed : regular).push_back(p);
    }

    // Regular import directory: IMAGE_IMPORT_DESCRIPTOR[] (20 bytes each), zero-terminated.
    std::uint32_t importRva = 0;
    std::uint32_t importSize = 0;
    if (!regular.empty()) {
        b.align(4);
        importRva = b.here();
        for (const auto& p : regular) {
            b.le(p.intRva, 4);  // OriginalFirstThunk.
            b.le(0, 4);         // TimeDateStamp.
            b.le(0, 4);         // ForwarderChain.
            b.le(p.dllRva, 4);  // Name.
            b.le(p.iatRva, 4);  // FirstThunk.
        }
        b.zeros(20);
        importSize = b.here() - importRva;
    }

    // Delay-load directory: IMAGE_DELAYLOAD_DESCRIPTOR[] (32 bytes each), zero-terminated.
    std::uint32_t delayRva = 0;
    std::uint32_t delaySize = 0;
    if (!delayed.empty()) {
        b.align(8);
        const std::uint32_t moduleHandle = b.here();
        b.zeros(8);
        delayRva = b.here();
        for (const auto& p : delayed) {
            b.le(1, 4);                  // Attributes: RVA-based.
            b.le(p.dllRva, 4);           // DllNameRVA.
            b.le(moduleHandle, 4);       // ModuleHandleRVA.
            b.le(p.iatRva, 4);           // ImportAddressTableRVA.
            b.le(p.intRva, 4);           // ImportNameTableRVA.
            b.le(0, 4);                  // BoundImportAddressTableRVA.
            b.le(0, 4);                  // UnloadInformationTableRVA.
            b.le(0, 4);                  // TimeDateStamp.
        }
        b.zeros(32);
        delaySize = b.here() - delayRva;
    }

    // Export directory. Placed first in its region: the data directory points to it,
    // and forwarder strings must fall inside [exportRva, exportRva + exportSize).
    std::uint32_t exportRva = 0;
    std::uint32_t exportSize = 0;
    if (!spec.exports.empty() || !spec.exportDllName.empty()) {
        b.align(4);
        exportRva = b.here();
        const std::uint32_t dir = exportRva;
        b.zeros(40);  // IMAGE_EXPORT_DIRECTORY, patched below.

        const std::uint32_t dllName = b.str(spec.exportDllName.empty() ? std::string_view("dep.dll")
                                                                       : std::string_view(spec.exportDllName));
        std::vector<std::uint32_t> nameRvas;
        std::vector<std::uint32_t> fnRvas;
        for (const auto& e : spec.exports) {
            nameRvas.push_back(b.str(e.name));
            fnRvas.push_back(e.forwarder.empty() ? stubRva : b.str(e.forwarder));
        }

        b.align(4);
        const std::uint32_t namesRva = b.here();
        for (const auto n : nameRvas) {
            b.le(n, 4);
        }
        const std::uint32_t ordinalsRva = b.here();
        for (std::size_t i = 0; i < spec.exports.size(); ++i) {
            b.le(i, 2);  // Ordinal index into the function table.
        }
        b.align(4);
        const std::uint32_t functionsRva = b.here();
        for (const auto f : fnRvas) {
            b.le(f, 4);
        }

        const auto count = static_cast<std::uint64_t>(spec.exports.size());
        b.patch(dir + 12, dllName, 4);
        b.patch(dir + 16, spec.exportOrdinalBase, 4);
        b.patch(dir + 20, count, 4);
        b.patch(dir + 24, count, 4);
        b.patch(dir + 28, functionsRva, 4);
        b.patch(dir + 32, namesRva, 4);
        b.patch(dir + 36, ordinalsRva, 4);
        exportSize = b.here() - exportRva;
    }

    // --- Assemble the file -------------------------------------------------
    const auto blobSize = static_cast<std::uint32_t>(b.size());
    const std::uint32_t rawSize = (blobSize + kFileAlignment - 1) / kFileAlignment * kFileAlignment;
    const std::uint32_t imageSize =
        kSectionRva + (blobSize + kSectionAlignment - 1) / kSectionAlignment * kSectionAlignment;

    std::vector<std::byte> out(kRawPointer + rawSize, std::byte{0});
    auto put = [&out](std::size_t off, std::uint64_t value, std::size_t n) {
        for (std::size_t i = 0; i < n; ++i) {
            out[off + i] = static_cast<std::byte>((value >> (8 * i)) & 0xFF);
        }
    };

    // DOS header.
    put(0, 0x5A4D, 2);
    put(0x3C, kNtOffset, 4);

    // NT signature and COFF file header.
    put(kNtOffset, 0x00004550, 4);
    const std::size_t coff = kNtOffset + 4;
    const std::size_t optSize = spec.is64 ? 240 : 224;
    put(coff + 0, spec.machine, 2);
    put(coff + 2, 1, 2);            // NumberOfSections.
    put(coff + 16, optSize, 2);     // SizeOfOptionalHeader.
    put(coff + 18, 0x2022, 2);      // Characteristics: executable, DLL, large address aware.

    // Optional header.
    const std::size_t opt = coff + 20;
    put(opt + 0, spec.is64 ? 0x020B : 0x010B, 2);
    put(opt + 20, kSectionRva, 4);  // BaseOfCode.
    if (spec.is64) {
        put(opt + 24, kImageBase64, 8);
    } else {
        put(opt + 24, kSectionRva, 4);  // BaseOfData.
        put(opt + 28, kImageBase32, 4);
    }
    put(opt + 32, kSectionAlignment, 4);
    put(opt + 36, kFileAlignment, 4);
    put(opt + 56, imageSize, 4);
    put(opt + 60, kRawPointer, 4);  // SizeOfHeaders.
    put(opt + 68, 3, 2);            // Subsystem: console.
    const std::size_t numRvaOff = spec.is64 ? 108 : 92;
    const std::size_t dataDirOff = spec.is64 ? 112 : 96;
    put(opt + numRvaOff, 16, 4);

    auto set_dir = [&](std::size_t index, std::uint32_t rva, std::uint32_t size) {
        put(opt + dataDirOff + index * 8, rva, 4);
        put(opt + dataDirOff + index * 8 + 4, size, 4);
    };
    set_dir(0, exportRva, exportSize);
    set_dir(1, importRva, importSize);
    set_dir(13, delayRva, delaySize);

    // Section header (".idata").
    const std::size_t sect = opt + optSize;
    const char name[8] = {'.', 'i', 'd', 'a', 't', 'a', 0, 0};
    for (std::size_t i = 0; i < 8; ++i) {
        out[sect + i] = static_cast<std::byte>(name[i]);
    }
    put(sect + 8, blobSize, 4);          // VirtualSize.
    put(sect + 12, kSectionRva, 4);      // VirtualAddress.
    put(sect + 16, rawSize, 4);          // SizeOfRawData.
    put(sect + 20, kRawPointer, 4);      // PointerToRawData.
    put(sect + 36, 0xC0000040, 4);       // Characteristics: initialized data, read, write.

    // Section body.
    for (std::size_t i = 0; i < b.size(); ++i) {
        out[kRawPointer + i] = static_cast<std::byte>(b.bytes()[i]);
    }
    return out;
}

}  // namespace pedep::testing
