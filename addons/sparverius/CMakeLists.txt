cmake_minimum_required(VERSION 3.31)

project(Sparverius
  VERSION 0.1.0
  DESCRIPTION "Service manager for FreeBSD: services, jails and bhyve VMs"
  HOMEPAGE_URL "https://example.invalid/sparverius"
  LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 26)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

option(SPARV_BUILD_TESTS "Build the test suite" ON)
option(SPARV_WERROR "Treat compiler warnings as errors" OFF)

add_library(sparv_warnings INTERFACE)
target_compile_options(sparv_warnings INTERFACE
  -Wall
  -Wextra
  -Wpedantic
  -Wshadow
  -Wformat=2
  -Wnon-virtual-dtor)
if(SPARV_WERROR)
  target_compile_options(sparv_warnings INTERFACE -Werror)
endif()

add_subdirectory(src)

if(SPARV_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()
