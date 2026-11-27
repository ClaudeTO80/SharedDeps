/// @file pedep_dump.cpp
/// @brief Prints the parsed imports and exports of PE files in a normalised,
/// line-oriented form, so the output can be diffed against other parsers.
///
/// One fact per line, sorted, so the order of the tables does not matter:
///   IMP <dll> <delay 0|1> <name | ord:N>
///   EXP <name | -> <ordinal> <forwarder | ->
/// A file that fails to parse prints "ERR <reason>" and exits with status 1.

#include "pedep/pe_image.hpp"

#include <algorithm>
#include <cstdio>
#include <string>
#include <vector>

int main(int argc, char** argv) {
    int status = 0;
    for (int i = 1; i < argc; ++i) {
        const auto img = pedep::parse_pe_file(argv[i]);
        if (!img) {
            std::printf("FILE %s\nERR %s\n", argv[i], pedep::to_string(img.error()));
            status = 1;
            continue;
        }
        std::vector<std::string> lines;
        for (const auto& m : img->imports) {
            for (const auto& f : m.functions) {
                const std::string what = f.name.empty()
                    ? "ord:" + std::to_string(f.ordinal.value_or(0))
                    : f.name;
                lines.push_back("IMP " + m.dll + " " + (m.delayLoad ? "1 " : "0 ") + what);
            }
        }
        for (const auto& e : img->exports) {
            lines.push_back("EXP " + (e.name.empty() ? std::string("-") : e.name) + " " +
                            std::to_string(e.ordinal) + " " + e.forwarder.value_or("-"));
        }
        std::sort(lines.begin(), lines.end());
        std::printf("FILE %s\n", argv[i]);
        for (const auto& l : lines) {
            std::printf("%s\n", l.c_str());
        }
    }
    return status;
}
