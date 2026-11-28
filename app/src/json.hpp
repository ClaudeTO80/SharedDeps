/// @file json.hpp
/// @brief Minimal JSON string escaping for the GUI backend. Writes only; no parser is needed.

#pragma once

#include <cstdio>
#include <string>
#include <string_view>

namespace pedep::app {

/// @brief Returns @p s as a quoted JSON string literal.
///
/// Control characters below 0x20 are written as \\uXXXX. Bytes of 0x80 and above
/// are passed through unchanged, so the caller must provide UTF-8 (file names
/// that are not valid UTF-8 are escaped as their byte values in \\uXXXX form).
[[nodiscard]] inline std::string json_quote(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 2);
    out.push_back('"');
    for (const unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof buf, "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out.push_back('"');
    return out;
}

}  // namespace pedep::app
