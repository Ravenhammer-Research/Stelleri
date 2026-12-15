cmake_minimum_required(VERSION 3.31)

project(stelleri
    VERSION 0.1.0
    DESCRIPTION "YANG datastore and NETCONF server for FreeBSD networking"
    LANGUAGES C CXX
)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "FreeBSD")
    message(WARNING "stelleri targets FreeBSD; kernel plugins will be disabled on ${CMAKE_SYSTEM_NAME}")
endif()

set(CMAKE_CXX_STANDARD 26)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

include(GNUInstallDirs)
include(CTest)
include(cmake/Dependencies.cmake)

add_subdirectory(src)
add_subdirectory(tests)

install(DIRECTORY yang/ DESTINATION ${CMAKE_INSTALL_DATADIR}/stelleri/yang)

# Sparverius service units for running the daemon.
install(DIRECTORY etc/ DESTINATION ${CMAKE_INSTALL_SYSCONFDIR}/sparverius/units)

