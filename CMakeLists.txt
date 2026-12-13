cmake_minimum_required(VERSION 3.16)
project(DPIEngine VERSION 2.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(DPI_BUILD_TESTS "Build unit tests (downloads GoogleTest)" OFF)
option(DPI_SANITIZE "Build with UndefinedBehaviorSanitizer and AddressSanitizer where available" OFF)
option(DPI_TSAN "Build with ThreadSanitizer (GCC/Clang on Linux or macOS)" OFF)

if(DPI_SANITIZE AND DPI_TSAN)
    message(FATAL_ERROR "DPI_SANITIZE and DPI_TSAN cannot be combined")
endif()

# Sanitizers apply to every target, including GoogleTest, so that the
# instrumented and uninstrumented code never mix.
if(DPI_SANITIZE OR DPI_TSAN)
    if(MSVC)
        message(FATAL_ERROR "Sanitizer options are only wired up for GCC and Clang")
    endif()
    add_compile_options(-g -fno-omit-frame-pointer)
    # libstdc++ bounds checks on operator[], front(), back() etc.
    add_compile_definitions(_GLIBCXX_ASSERTIONS)
endif()

if(DPI_SANITIZE)
    if(MINGW)
        # MinGW ships no ASan/UBSan runtime: trap on UB instead of reporting.
        message(STATUS "MinGW: AddressSanitizer unavailable, using UBSan in trap mode")
        add_compile_options(-fsanitize=undefined -fsanitize-undefined-trap-on-error)
    else()
        add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all)
        add_link_options(-fsanitize=address,undefined)
    endif()
endif()

if(DPI_TSAN)
    if(MINGW OR WIN32)
        message(FATAL_ERROR "ThreadSanitizer is not supported on Windows toolchains")
    endif()
    add_compile_options(-fsanitize=thread)
    add_link_options(-fsanitize=thread)
endif()

find_package(Threads REQUIRED)

# Core library: parsing, SNI extraction, classification.
# Kept separate from main() so tests and benchmarks can link against it.
add_library(dpi_core
    src/engine.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
    src/report_json.cpp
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

if(DPI_BUILD_TESTS)
    include(FetchContent)
    FetchContent_Declare(
        googletest
        URL https://github.com/google/googletest/archive/refs/tags/v1.15.2.tar.gz
        URL_HASH SHA256=7b42b4d6ed48810c5362c265a17faebe90dc2373c885e5216439d37927f02926
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE
    )
    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
    set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(googletest)
    
    enable_testing()
    add_subdirectory(tests)
endif()
