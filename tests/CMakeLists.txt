add_executable(dpi_tests
    test_engine.cpp
    test_parsers.cpp
    test_pcap_reader.cpp
    test_queue.cpp
    test_reassembly.cpp
    test_types.cpp
)
target_link_libraries(dpi_tests PRIVATE dpi_core GTest::gtest_main)
target_compile_definitions(dpi_tests PRIVATE
    DPI_SAMPLE_PCAP="${PROJECT_SOURCE_DIR}/test_dpi.pcap")

if(NOT MSVC)
    target_compile_options(dpi_tests PRIVATE -Wall -Wextra)
endif()

include(GoogleTest)
gtest_discover_tests(dpi_tests DISCOVERY_TIMEOUT 60)
