# GUI backend and its tests. The analysis core (analysis.cpp) has no webui
# dependency and is always built when tests are enabled; the GUI executable
# needs webui and is built only when PEDEP_BUILD_GUI is ON.

add_library(pedep_app_core STATIC src/analysis.cpp)
target_include_directories(pedep_app_core PUBLIC src)
target_link_libraries(pedep_app_core PUBLIC pedep::pedep)
pedep_configure_target(pedep_app_core)

if(PEDEP_BUILD_TESTS)
    add_executable(pedep_app_tests
        tests/test_analysis.cpp
        ${CMAKE_SOURCE_DIR}/tests/support/pe_builder.cpp)
    target_include_directories(pedep_app_tests PRIVATE
        ${CMAKE_SOURCE_DIR}/tests/support)
    target_link_libraries(pedep_app_tests PRIVATE pedep_app_core)
    pedep_configure_target(pedep_app_tests)
    add_test(NAME app_analysis COMMAND pedep_app_tests)

    # Windows-only fixture for the GUI end-to-end test: a real PE built by the
    # same toolchain as the rest of the project. It is never run.
    # WIN32 describes the host; CMAKE_SYSTEM_NAME describes the target, which is
    # what matters for a cross build from Linux.
    if(CMAKE_SYSTEM_NAME STREQUAL "Windows")
        add_executable(pedep_fixture_hello tests/fixtures/hello.cpp)
    endif()
endif()

if(PEDEP_BUILD_GUI)
    # Upstream webui installs no package version file, so only presence is checked.
    find_package(webui REQUIRED)

    add_executable(pedep_gui src/main.cpp)
    target_link_libraries(pedep_gui PRIVATE pedep_app_core webui::webui)
    # The MinGW build of the static webui library calls clock_gettime, which
    # MinGW provides in winpthreads. The webui export does not declare it, so
    # the consumer links it explicitly for MinGW. Remove this when upstream fixes it.
    if(MINGW)
        target_link_libraries(pedep_gui PRIVATE pthread)
    endif()
    pedep_configure_target(pedep_gui)

    # The frontend is copied next to the executable whenever a file under web/
    # changes, not only when the executable is relinked. Otherwise a stale page
    # would be served after an edit to app.js alone.
    file(GLOB_RECURSE PEDEP_WEB_FILES CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/web/*)
    add_custom_target(pedep_gui_web ALL
        COMMAND ${CMAKE_COMMAND} -E copy_directory
            ${CMAKE_CURRENT_SOURCE_DIR}/web $<TARGET_FILE_DIR:pedep_gui>/web
        DEPENDS ${PEDEP_WEB_FILES}
        COMMENT "Copying frontend next to pedep_gui")
    add_dependencies(pedep_gui_web pedep_gui)
endif()
