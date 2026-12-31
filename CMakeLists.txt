cmake_minimum_required(VERSION 3.24)
project(c-ares_cpp LANGUAGES C CXX)

include(FetchContent)
include(GNUInstallDirs)
# The static library only: no adig/ahost, tests or install rules of its own. In the cache, because c-ares
# asks for the policies of CMake 3.10, where option() ignores normal variables.
set(CARES_STATIC ON CACHE BOOL "" FORCE)
set(CARES_SHARED OFF CACHE BOOL "" FORCE)
set(CARES_STATIC_PIC ON CACHE BOOL "" FORCE) # so that it can go into a shared library too
set(CARES_INSTALL OFF CACHE BOOL "" FORCE)
set(CARES_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(CARES_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
FetchContent_Declare(cares
    GIT_REPOSITORY https://github.com/c-ares/c-ares.git
    GIT_TAG        v1.34.9 # .github/upstream-check.sh reads and bumps this line
    GIT_SHALLOW    TRUE
)
FetchContent_MakeAvailable(cares)

# C++17 stand-ins for std::expected and std::span (header-only; the header picks std:: when it can).
# SOURCE_SUBDIR points nowhere on purpose: we only need their headers, not their CMake projects.
FetchContent_Declare(tl_expected
    GIT_REPOSITORY https://github.com/TartanLlama/expected.git
    GIT_TAG        v1.3.1
    GIT_SHALLOW    TRUE
    SOURCE_SUBDIR  none)
FetchContent_Declare(span_lite
    GIT_REPOSITORY https://github.com/martinmoene/span-lite.git
    GIT_TAG        v0.11.0
    GIT_SHALLOW    TRUE
    SOURCE_SUBDIR  none)
FetchContent_MakeAvailable(tl_expected span_lite)

find_package(Threads REQUIRED)
add_library(c-ares_cpp INTERFACE)
add_library(c-ares_cpp::c-ares_cpp ALIAS c-ares_cpp) # same name as after find_package
target_include_directories(c-ares_cpp INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${tl_expected_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${span_lite_SOURCE_DIR}/include>
    # c-ares_cpp/ first: our ares.h and stand-ins win over other copies in the same prefix
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/c-ares_cpp>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
target_link_libraries(c-ares_cpp INTERFACE c-ares Threads::Threads)
target_compile_features(c-ares_cpp INTERFACE cxx_std_17)

# cmake --install, then find_package(c-ares_cpp CONFIG) + c-ares_cpp::c-ares_cpp.
install(FILES include/cares.hpp DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
# c-ares's headers, its library and the stand-ins in subdirectories, so they never overwrite another
# package's copy of the same files (a system c-ares installs ares.h and libcares too).
install(FILES
    ${cares_SOURCE_DIR}/include/ares.h
    ${cares_SOURCE_DIR}/include/ares_dns_record.h
    ${cares_SOURCE_DIR}/include/ares_version.h
    ${cares_BINARY_DIR}/ares_build.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/c-ares_cpp)
install(FILES ${tl_expected_SOURCE_DIR}/include/tl/expected.hpp DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/c-ares_cpp/tl)
install(FILES ${span_lite_SOURCE_DIR}/include/nonstd/span.hpp DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/c-ares_cpp/nonstd)
install(TARGETS c-ares_cpp c-ares EXPORT c-ares_cpp-targets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}/c-ares_cpp)
install(EXPORT c-ares_cpp-targets NAMESPACE c-ares_cpp:: DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/c-ares_cpp)
install(FILES cmake/c-ares_cpp-config.cmake DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/c-ares_cpp)

enable_testing()
add_executable(cares_test test/cares_test.cpp)
target_link_libraries(cares_test PRIVATE c-ares_cpp)
add_test(NAME cares_test COMMAND cares_test)
set_tests_properties(cares_test PROPERTIES TIMEOUT 300) # a lost callback would hang it
