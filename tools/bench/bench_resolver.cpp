/// @file bench_resolver.cpp
/// @brief Measures the cost of parsing and resolving one root image.
///
/// Usage:
///   pedep_bench <root.exe> <isolated|corpus> <reps> [path-dirs-file]
///
/// - isolated: the search order contains only the root's own directory.
/// - corpus:   the search order additionally contains every directory listed
///             in path-dirs-file, one per line (simulates a populated PATH).
///
/// Prints one RESULT line of key=value pairs. The driver run_bench.py collects
/// those lines and measures peak RSS of each process from the outside, so
/// that the memory figure belongs to exactly one root.

#include "pedep/pe_image.hpp"
#include "pedep/resolver.hpp"

#include <algorithm>
#include <chrono>
#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;
using namespace pedep;

namespace {

/// @return @p path with Windows separators turned into POSIX ones.
std::string native(std::string_view path) {
    std::string out(path);
    std::replace(out.begin(), out.end(), '\\', '/');
    return out;
}

/// @brief File source on the host file system that counts its own work.
class CountingSource final : public ImageSource {
public:
    [[nodiscard]] bool exists(std::string_view path) const override {
        ++probes_;
        std::error_code ec;
        return fs::is_regular_file(native(path), ec) && !ec;
    }

    [[nodiscard]] std::expected<PeImage, ParseError> load(std::string_view path) const override {
        ++loads_;
        const std::string p = native(path);
        std::error_code ec;
        const std::uintmax_t size = fs::file_size(p, ec);
        if (!ec) {
            bytesRead_ += size;
        }
        return parse_pe_file(p);
    }

    void reset() {
        loads_ = 0;
        bytesRead_ = 0;
        probes_ = 0;
    }

    [[nodiscard]] std::size_t probes() const { return probes_; }

    [[nodiscard]] std::size_t loads() const { return loads_; }
    [[nodiscard]] std::uintmax_t bytesRead() const { return bytesRead_; }

private:
    mutable std::size_t loads_ = 0;
    mutable std::uintmax_t bytesRead_ = 0;
    mutable std::size_t probes_ = 0;
};

/// @return Median of @p v, which must not be empty. Sorts @p v in place.
double median(std::vector<double>& v) {
    std::sort(v.begin(), v.end());
    const std::size_t n = v.size();
    return n % 2 == 1 ? v[n / 2] : 0.5 * (v[n / 2 - 1] + v[n / 2]);
}

/// @return Peak resident set size of this process in KiB, from VmHWM.
///
/// VmHWM belongs to the address space created by exec, so it does not inherit
/// the peak of a parent process that forked this one. Linux only; returns 0
/// when /proc is unavailable.
std::uintmax_t peak_rss_kib() {
    std::ifstream status("/proc/self/status");
    for (std::string line; std::getline(status, line);) {
        if (line.rfind("VmHWM:", 0) == 0) {
            return std::strtoumax(line.c_str() + 6, nullptr, 10);
        }
    }
    return 0;
}

/// @return Microseconds elapsed since @p start.
double us_since(std::chrono::steady_clock::time_point start) {
    const auto d = std::chrono::steady_clock::now() - start;
    return std::chrono::duration<double, std::micro>(d).count();
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 4) {
        std::fprintf(stderr, "usage: %s <root> <isolated|corpus> <reps> [path-dirs-file]\n", argv[0]);
        return 2;
    }
    const fs::path root = argv[1];
    const std::string mode = argv[2];
    const int reps = std::atoi(argv[3]);
    if (reps <= 0 || (mode != "isolated" && mode != "corpus")) {
        std::fprintf(stderr, "invalid mode or reps\n");
        return 2;
    }

    // Empty system and Windows directories would make relative names resolve
    // against the working directory, so both point at paths that do not exist.
    SearchOrder order;
    order.applicationDir = native(root.parent_path().string());
    order.systemDir = "/nonexistent/system32";
    order.windowsDir = "/nonexistent/windows";

    if (mode == "corpus") {
        if (argc < 5) {
            std::fprintf(stderr, "corpus mode needs a path-dirs file\n");
            return 2;
        }
        std::ifstream list(argv[4]);
        std::set<std::string> dirs;
        for (std::string line; std::getline(list, line);) {
            if (!line.empty()) {
                dirs.insert(native(fs::path(line).parent_path().string()));
            }
        }
        order.pathDirs.assign(dirs.begin(), dirs.end());
    }

    const std::string rootName = root.filename().string();
    const auto rootImage = parse_pe_file(native(root.string()));
    if (!rootImage) {
        std::printf("RESULT file=%s mode=%s error=%s rss_kib=%ju\n", rootName.c_str(), mode.c_str(),
                    to_string(rootImage.error()), peak_rss_kib());
        return 0;
    }

    // Parse cost of the root alone, median over the same number of repetitions.
    std::vector<double> parseTimes;
    for (int r = 0; r < reps; ++r) {
        const auto t0 = std::chrono::steady_clock::now();
        const auto again = parse_pe_file(native(root.string()));
        parseTimes.push_back(us_since(t0));
        (void)again;
    }

    CountingSource source;
    std::vector<double> resolveTimes;
    DependencyGraph graph;
    std::size_t loads = 0;
    std::uintmax_t bytes = 0;
    std::size_t probes = 0;
    for (int r = 0; r < reps; ++r) {
        source.reset();
        const auto t0 = std::chrono::steady_clock::now();
        graph = resolve_dependencies(*rootImage, rootName, source, order);
        resolveTimes.push_back(us_since(t0));
        loads = source.loads();
        bytes = source.bytesRead();
        probes = source.probes();
    }

    std::size_t found = 0;
    std::size_t notFound = 0;
    std::size_t apiSet = 0;
    std::size_t edges = 0;
    for (const auto& node : graph.nodes) {
        switch (node.kind) {
            case NodeKind::Found: ++found; break;
            case NodeKind::NotFound: ++notFound; break;
            case NodeKind::ApiSet: ++apiSet; break;
        }
        edges += node.edges.size();
    }

    const double resolveMin = *std::min_element(resolveTimes.begin(), resolveTimes.end());
    const double resolveMed = median(resolveTimes);
    const double parseMed = median(parseTimes);

    std::printf("RESULT file=%s mode=%s nodes=%zu edges=%zu found=%zu notfound=%zu apiset=%zu "
                "loads=%zu bytes=%ju parse_us_med=%.1f resolve_us_min=%.1f resolve_us_med=%.1f "
                "probes=%zu reps=%d rss_kib=%ju\n",
                rootName.c_str(), mode.c_str(), graph.nodes.size(), edges, found, notFound, apiSet,
                loads, bytes, parseMed, resolveMin, resolveMed, probes, reps, peak_rss_kib());
    return 0;
}
