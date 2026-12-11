cmake_minimum_required(VERSION 3.16)
project(DPIEngine VERSION 2.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

find_package(Threads REQUIRED)

# Core library: parsing, SNI extraction, classification.
# Kept separate from main() so tests and benchmarks can link against it.
add_library(dpi_core
    src/pcap_reader.cpp
    src/packet_parser.cpp
    src/sni_extractor.cpp
    src/tcp_reassembly.cpp
    src/types.cpp
)
target_include_directories(dpi_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(dpi_core PUBLIC Threads::Threads)

if(MSVC)
    target_compile_options(dpi_core PRIVATE /W4)
else()
    target_compile_options(dpi_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

# Multi-threaded DPI engine executable
add_executable(dpi_engine src/main.cpp)
target_link_libraries(dpi_engine PRIVATE dpi_core)
