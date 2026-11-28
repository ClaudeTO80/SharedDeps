cmake_minimum_required(VERSION 3.23)

project(pedep
    VERSION 0.1.0
    DESCRIPTION "Static PE dependency analysis library"
    LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(PEDEP_BUILD_TESTS "Build the test suite" ON)
option(PEDEP_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" ON)
option(PEDEP_BUILD_GUI "Build the WebUI backend (needs webui installed)" OFF)
option(PEDEP_SANITIZE "Build with AddressSanitizer and UBSan (GCC/Clang only)" OFF)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

# Warning policy, applied per target. Kept explicit so every compiler
# is held to a known baseline.
function(pedep_configure_target target)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /permissive-)
        if(PEDEP_WARNINGS_AS_ERRORS)
            target_compile_options(${target} PRIVATE /WX)
        endif()
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
        if(PEDEP_WARNINGS_AS_ERRORS)
            target_compile_options(${target} PRIVATE -Werror)
        endif()
        if(PEDEP_SANITIZE)
            target_compile_options(${target} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
            target_link_options(${target} PRIVATE -fsanitize=address,undefined)
        endif()
    endif()
endfunction()

# --- Library ----------------------------------------------------------------

add_library(pedep
    src/pe_image.cpp
    src/resolver.cpp)
add_library(pedep::pedep ALIAS pedep)

target_include_directories(pedep
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)

set_target_properties(pedep PROPERTIES
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR})

pedep_configure_target(pedep)

# --- Tests ------------------------------------------------------------------

if(PEDEP_BUILD_TESTS)
    enable_testing()

    # Each test executable links the library and reuses the same warning and
    # sanitizer policy, so a regression in one area cannot hide in another.
    add_executable(pedep_parse_tests
        tests/unit/test_pe_parse.cpp
        tests/support/pe_builder.cpp)
    target_include_directories(pedep_parse_tests PRIVATE tests/support)
    target_link_libraries(pedep_parse_tests PRIVATE pedep::pedep)
    pedep_configure_target(pedep_parse_tests)

    add_executable(pedep_resolver_tests
        tests/unit/test_resolver.cpp
        tests/support/pe_builder.cpp)
    target_include_directories(pedep_resolver_tests PRIVATE tests/support)
    target_link_libraries(pedep_resolver_tests PRIVATE pedep::pedep)
    pedep_configure_target(pedep_resolver_tests)

    add_test(NAME pe_parse COMMAND pedep_parse_tests)
    add_test(NAME resolver COMMAND pedep_resolver_tests)
endif()

# --- Installation and find_package support ---------------------------------

install(TARGETS pedep
    EXPORT pedepTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

install(EXPORT pedepTargets
    FILE pedepTargets.cmake
    NAMESPACE pedep::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/pedep)

configure_package_config_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/pedepConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/pedepConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/pedep)

write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/pedepConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion)

install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/pedepConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/pedepConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/pedep)

add_subdirectory(app)

# --- Comparison tooling -----------------------------------------------------
# Dump tool used to diff the parser against independent oracles on real binaries.
add_executable(pedep_dump tools/pedep_dump.cpp)
target_link_libraries(pedep_dump PRIVATE pedep::pedep)
pedep_configure_target(pedep_dump)

# Resolver benchmark driven by tools/bench/run_bench.py.
add_executable(pedep_bench tools/bench/bench_resolver.cpp)
target_link_libraries(pedep_bench PRIVATE pedep::pedep)
pedep_configure_target(pedep_bench)
