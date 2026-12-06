cmake_minimum_required(VERSION 3.20)
project(VerusZen VERSION 0.2.0 LANGUAGES C CXX)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64)$")
    message(FATAL_ERROR "VerusZen requires Linux x86-64")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(VERUSZEN_TUNE generic CACHE STRING "Compiler -mtune value")
option(VERUSZEN_LTO "Enable link-time optimization" ON)
option(VERUSZEN_ISOLATE_ISA "Keep ISA-specific translation units outside LTO" ON)
option(VERUSZEN_CL_PRECOMPUTE "Precompute invariant CLHash 2.3 lane XORs" ON)
if(VERUSZEN_LTO)
    include(CheckIPOSupported)
    check_ipo_supported(RESULT has_ipo OUTPUT ipo_message)
    if(NOT has_ipo)
        message(FATAL_ERROR "LTO unavailable: ${ipo_message}")
    endif()
    set(CMAKE_INTERPROCEDURAL_OPTIMIZATION ON)
endif()

find_package(Threads REQUIRED)
find_package(Boost REQUIRED)
find_package(nlohmann_json 3.11 REQUIRED)

add_library(verushash STATIC
    vendor/crypto/haraka.c
    vendor/crypto/haraka_portable.c
    vendor/crypto/verus_clhash.cpp
    vendor/crypto/verus_clhash_portable.cpp
    vendor/crypto/verus_hash.cpp
    vendor/crypto/uint256.cpp
    vendor/crypto/utilstrencodings.cpp)
target_include_directories(verushash PUBLIC vendor vendor/shims)
target_compile_definitions(verushash PUBLIC ENABLE_VERUS_ISA)
# Keep the legacy hardware intrinsics in dedicated translation units.
set_source_files_properties(vendor/crypto/haraka.c vendor/crypto/verus_clhash.cpp
    PROPERTIES COMPILE_OPTIONS "-maes;-mpclmul;-mssse3;-msse4.1")
if(VERUSZEN_CL_PRECOMPUTE)
    set_property(SOURCE vendor/crypto/verus_clhash.cpp APPEND PROPERTY COMPILE_DEFINITIONS VZ_CL_PRECOMPUTE)
endif()
target_compile_options(verushash PRIVATE -march=x86-64 -mtune=${VERUSZEN_TUNE} -fno-strict-aliasing -UNDEBUG)

# Build a VEX-encoded copy of the exact same CLHash source. Renaming the
# externally visible symbols keeps the baseline implementation available.
add_library(verushash_vex OBJECT vendor/crypto/verus_clhash.cpp)
target_include_directories(verushash_vex PRIVATE vendor vendor/shims)
target_compile_definitions(verushash_vex PRIVATE ENABLE_VERUS_ISA
    verusclhash=vz_vex_clhash
    verusclhash_sv2_1=vz_vex_clhash_sv2_1
    verusclhash_sv2_2=vz_vex_clhash_sv2_2
    verusclhash_sv2_3=vz_vex_clhash_sv2_3
    __verusclmulwithoutreduction64alignedrepeat=vz_vex_repeat
    __verusclmulwithoutreduction64alignedrepeat_sv2_1=vz_vex_repeat_sv2_1
    __verusclmulwithoutreduction64alignedrepeat_sv2_2=vz_vex_repeat_sv2_2
    __verusclmulwithoutreduction64alignedrepeat_sv2_3=vz_vex_repeat_sv2_3)
target_compile_options(verushash_vex PRIVATE -march=x86-64 -mtune=${VERUSZEN_TUNE} -mavx -fno-strict-aliasing -UNDEBUG)

add_executable(veruszen src/main.cpp src/hash.cpp src/hash_parallel.cpp src/work.cpp src/net.cpp)
target_compile_definitions(veruszen PRIVATE VERUSZEN_VERSION="${PROJECT_VERSION}")
set_source_files_properties(src/hash.cpp PROPERTIES COMPILE_OPTIONS "-fno-strict-aliasing")
set_source_files_properties(src/hash_parallel.cpp PROPERTIES COMPILE_OPTIONS "-mavx2;-maes;-mpclmul;-fno-strict-aliasing")
if(VERUSZEN_ISOLATE_ISA)
    # Compile machine code here even in an IPO build. Neither the feature
    # dispatch nor its callers can import a hardware kernel through LTO.
    set_property(SOURCE vendor/crypto/haraka.c vendor/crypto/verus_clhash.cpp
        src/hash.cpp src/hash_parallel.cpp APPEND PROPERTY COMPILE_OPTIONS -fno-lto)
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_property(SOURCE src/hash_parallel.cpp APPEND PROPERTY COMPILE_OPTIONS -Wno-maybe-uninitialized)
endif()
target_compile_options(veruszen PRIVATE -march=x86-64 -mtune=${VERUSZEN_TUNE} -Wall -Wextra -Wpedantic)
target_link_libraries(veruszen PRIVATE verushash verushash_vex Threads::Threads Boost::headers nlohmann_json::nlohmann_json)

enable_testing()
add_test(NAME consensus COMMAND veruszen --self-test)
find_package(Python3 COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
    add_test(NAME stratum COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/stratum.py $<TARGET_FILE:veruszen>)
    set_tests_properties(stratum PROPERTIES TIMEOUT 25)
endif()
