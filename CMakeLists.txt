cmake_minimum_required(VERSION 3.31)

project(stelleri
    VERSION 0.1.0
    DESCRIPTION "YANG datastore and NETCONF server for FreeBSD networking"
    LANGUAGES C CXX
)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "FreeBSD")
    message(WARNING "stelleri targets FreeBSD; kernel and plugin functionality depends on FreeBSD APIs")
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

option(STELLERI_BUILD_PYTHON "Build the CPython bindings" ON)
if(STELLERI_BUILD_PYTHON)
    find_package(Python 3.9 COMPONENTS Interpreter Development.Module)
    if(Python_FOUND)
        add_subdirectory(addons/cpython)
    else()
        message(STATUS "Python development files not found: skipping addons/cpython")
    endif()
endif()

install(DIRECTORY yang/ DESTINATION ${CMAKE_INSTALL_DATADIR}/stelleri/yang)

# Sparverius service units for running the daemon.
install(FILES
    etc/stellerid.service
    etc/stellerid-wait-online.service
    etc/stellerid-dtls-sctp.service
    etc/lldpd.service
    DESTINATION ${CMAKE_INSTALL_SYSCONFDIR}/sparverius/units)

# PAM service for DTLS-over-SCTP NETCONF password authentication.
install(FILES etc/pam.d/stelleri-netconf DESTINATION ${CMAKE_INSTALL_SYSCONFDIR}/pam.d)

