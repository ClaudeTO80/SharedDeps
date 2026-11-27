/// @file main.cpp
/// @brief Smoke test for an installed pedep: links it and calls the public API.
///
/// An empty span must fail with Truncated. That shows the library linked,
/// the header resolved and the error path runs. Returns 0 on success.

#include "pedep/pe_image.hpp"

#include <cstddef>
#include <cstdio>
#include <span>

int main() {
    const auto r = pedep::parse_pe(std::span<const std::byte>{});
    if (r.has_value() || r.error() != pedep::ParseError::Truncated) {
        std::fprintf(stderr, "unexpected result from parse_pe on empty input\n");
        return 1;
    }
    std::printf("pedep consumer ok: %s\n", pedep::to_string(r.error()));
    return 0;
}
