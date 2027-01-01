cmake_minimum_required(VERSION 3.31)

project(stelleri
    VERSION 0.1.0
    DESCRIPTION "YANG datastore and NETCONF server for FreeBSD networking"
    LANGUAGES C CXX
)

# FreeBSD only, unconditionally: src/CMakeLists.txt always builds the
# kernel and plugin targets, which use FreeBSD headers/APIs. There is no
# supported non-FreeBSD build (not even a datastore-only one); configuring
# elsewhere will fail when those targets compile.
if(NOT CMAKE_SYSTEM_NAME STREQUAL "FreeBSD")
    message(WARNING "stelleri targets FreeBSD only; the kernel/plugin targets will not build on ${CMAKE_SYSTEM_NAME}")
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

# Sparverius service units for stellerid and the daemons it
# configures over control sockets (lldpd/chrony/unbound/gpsd/
# wpa_supplicant/hostapd; cmake/units/*.service.in, installed by
# the per-daemon cmake files below) plus their static bootstrap
# configs (cmake/bootstrap/*-bootstrap.conf.in, installed to
# ${CMAKE_INSTALL_SYSCONFDIR}/stelleri). Defined before
# Dependencies/src so every per-daemon file can use it. The
# stellerid unit files in etc/ name /usr/local/sbin paths;
# packagers installing under a different prefix must adjust the
# units, or override these destinations to match where
# Sparverius/PAM actually look. Note FreeBSD PAM reads
# /etc/pam.d, so a /usr/local install needs
# STELLERI_PAMDIR=/etc/pam.d (or a copy).
set(STELLERI_UNITDIR "${CMAKE_INSTALL_SYSCONFDIR}/sparverius/units" CACHE PATH
    "Directory for Sparverius service units")
set(STELLERI_PAMDIR "${CMAKE_INSTALL_SYSCONFDIR}/pam.d" CACHE PATH
    "Directory for the stelleri-netconf PAM service file")

include(cmake/Services.cmake)
include(cmake/Dependencies.cmake)

add_subdirectory(src)

# Defined before tests/ so tests/CMakeLists.txt can wire the CPython
# bindings tests when the module will be built.
option(STELLERI_BUILD_PYTHON "Build the CPython bindings" ON)
add_subdirectory(tests)

if(STELLERI_BUILD_PYTHON)
    find_package(Python 3.9 COMPONENTS Interpreter Development.Module)
    if(Python_FOUND)
        add_subdirectory(addons/cpython)
    else()
        message(STATUS "Python development files not found: skipping addons/cpython")
    endif()
endif()

# Sparverius (PID 1 service manager) is vendored as a subtree in
# addons/sparverius (gitlab.com/IAmPaigeAT/sparverius). It is the
# supervisor stellerid requests restart/shutdown and jail/VM/ZFS
# lifecycle from over the SPARVERIUS/1+2 IPC (docs/sparverius-ipc.md).
# Part of the system: built by default with everything else
# (unlike the services category, which stays on demand).
option(STELLERI_BUILD_SPARVERIUS "Build the vendored sparverius supervisor" ON)
if(STELLERI_BUILD_SPARVERIUS)
    add_subdirectory(addons/sparverius)
endif()

install(DIRECTORY yang/ DESTINATION ${CMAKE_INSTALL_DATADIR}/stelleri/yang)

# stellerid's own units; the configured daemons' units are
# installed by cmake/{Lldpd,Chrony,Unbound,Gpsd,WpaSupplicant}.cmake
# from cmake/units/.
install(FILES
    etc/stellerid.service
    etc/stellerid-wait-online.service
    etc/stellerid-dtls-sctp.service
    DESTINATION ${STELLERI_UNITDIR})

# PAM service for DTLS-over-SCTP NETCONF password authentication.
install(FILES etc/pam.d/stelleri-netconf DESTINATION ${STELLERI_PAMDIR})

