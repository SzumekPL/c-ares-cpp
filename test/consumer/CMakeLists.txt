# Uses the installed package the way other projects will. CI: cmake --install, then build and run this.
cmake_minimum_required(VERSION 3.24)
project(c-ares_cpp_consumer LANGUAGES CXX)

find_package(c-ares_cpp CONFIG REQUIRED)
add_executable(consumer main.cpp)
target_link_libraries(consumer PRIVATE c-ares_cpp::c-ares_cpp)

enable_testing()
add_test(NAME consumer COMMAND consumer)
