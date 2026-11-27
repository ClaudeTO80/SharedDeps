# Stand-alone consumer: builds against an installed pedep through find_package only.
# Used by CI to verify the install/export layout, not the library itself.
cmake_minimum_required(VERSION 3.23)
project(pedep_consumer LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(pedep 0.1 REQUIRED)

add_executable(pedep_consumer main.cpp)
target_link_libraries(pedep_consumer PRIVATE pedep::pedep)
