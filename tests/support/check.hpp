/// @file check.hpp
/// @brief Minimal self-contained check macro. No external test framework,
/// so the suite builds with any conforming compiler and no extra dependency.

#pragma once

#include <cstdio>

namespace pedep::testing {

/// @return Reference to the process-wide failure counter.
inline int& failure_count() {
    static int failures = 0;
    return failures;
}

}  // namespace pedep::testing

/// @brief Records a failure with file and line when @p cond is false. Does not abort.
#define PEDEP_CHECK(cond)                                                                 \
    do {                                                                                  \
        if (!(cond)) {                                                                    \
            std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
            ++::pedep::testing::failure_count();                                          \
        }                                                                                 \
    } while (false)
