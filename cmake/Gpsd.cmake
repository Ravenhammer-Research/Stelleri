# ---------------------------------------------------------------------------
# gpsd - GNSS receiver daemon
# ---------------------------------------------------------------------------
# stelleri talks to gpsd over its control socket (device
# add/remove, -F) and its client socket (JSON ?WATCH/TPV reports
# on 127.0.0.1:2947); see src/kernel/System.cpp and the
# stelleri-system:gps YANG augment. gpsd has no configuration
# file at all: sources are command-line arguments or control
# socket commands, so this is the cleanest of the three daemons
# for the no-managed-config-files rule. Launch owner is the
# service manager (sparverius); the unit starts gpsd with a
# control socket and no devices, stellerid adds the configured
# devices over the socket. stellerid never execs gpsd.
#
# Vendoring status (assessed 2026-12-27): gpsd is NOT vendored
# into 3rdparty/gpsd and was not staged by this change (snapshot
# is not a git checkout, 3rdparty/ outside scope). Pinned
# release measured exactly: gpsd-3.28.tar.gz 6268085 bytes, 859
# files, 44613287 bytes extracted (of which test/ alone is
# ~36 MB of captured receiver logs), sha256
# 72f7937f36d98fb348e9fa044ad1e72955982ec5938609b18e4ee7c9e04f83f2.
# A GitLab Commits-API push of 859 actions / ~45 MB content
# (~60 MB base64 in JSON) is impractical against documented
# limits and produces no subtree merge metadata, so
# `git subtree pull` could not update it. The import remains a
# local git operation in a real checkout, then a normal push:
#
#   git subtree add --prefix=3rdparty/gpsd \
#       https://gitlab.com/gpsd/gpsd.git release-3.28 --squash
#
# Until that lands, -DSTELLERI_BUILD_GPSD=ON builds the pinned
# release tarball via ExternalProject (hash-verified, nothing
# vendored) and switches to the subtree automatically when a
# complete 3rdparty/gpsd exists (SConstruct + gpsd/; incomplete
# is a configure error, not a silent fallback). gpsd builds
# with scons (needs scons + Python at build time; FreeBSD is a
# supported platform upstream, NMEA2000/CAN excepted). Not
# required to build stellerid.
#
# Coordinator wiring still needed (outside this file's scope):
# include(cmake/Gpsd.cmake) from src/CMakeLists.txt or
# cmake/Dependencies.cmake.

set(STELLERI_GPSD_VERSION "3.28" CACHE STRING
    "Pinned gpsd release for the ExternalProject build")
set(STELLERI_GPSD_SHA256
    "72f7937f36d98fb348e9fa044ad1e72955982ec5938609b18e4ee7c9e04f83f2")
option(STELLERI_BUILD_GPSD
    "Build gpsd (3rdparty/gpsd subtree if present, else pinned release tarball)"
    OFF)

if(STELLERI_BUILD_GPSD)
    set(_gpsd_subtree ${CMAKE_SOURCE_DIR}/3rdparty/gpsd)
    set(_gpsd_build ${CMAKE_BINARY_DIR}/gpsd-build)
    include(ExternalProject)
    if(EXISTS ${_gpsd_subtree})
        foreach(_required SConstruct gpsd)
            if(NOT EXISTS ${_gpsd_subtree}/${_required})
                message(FATAL_ERROR
                    "3rdparty/gpsd exists but ${_required} is "
                    "missing: incomplete gpsd subtree import "
                    "(expected git subtree add --prefix="
                    "3rdparty/gpsd https://gitlab.com/gpsd/gpsd.git "
                    "release-3.28 --squash); refusing to fall back "
                    "to the tarball and mask it")
            endif()
        endforeach()
        set(_gpsd_source SOURCE_DIR ${_gpsd_subtree})
        message(STATUS "gpsd: building from 3rdparty/gpsd subtree")
    else()
        set(_gpsd_source
            URL https://download-mirror.savannah.gnu.org/releases/gpsd/gpsd-${STELLERI_GPSD_VERSION}.tar.gz
            URL_HASH SHA256=${STELLERI_GPSD_SHA256}
            DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
        message(STATUS
            "gpsd: building pinned ${STELLERI_GPSD_VERSION} "
            "release tarball (gpsd not vendored as subtree yet)")
    endif()
    # scons builds in-tree; copy the source first so a vendored
    # tree is never edited. Daemon only: no clients, no Python
    # bindings, no Qt, no ncurses UI.
    ExternalProject_Add(gpsd-external
        ${_gpsd_source}
        CONFIGURE_COMMAND ${CMAKE_COMMAND} -E copy_directory
            <SOURCE_DIR> ${_gpsd_build}
        BUILD_COMMAND scons -C ${_gpsd_build}
            prefix=${CMAKE_INSTALL_PREFIX}
            gpsdclients=False python=False qt=False ncurses=False
            gpsd
        INSTALL_COMMAND ${CMAKE_COMMAND} -E copy
            ${_gpsd_build}/gpsd ${CMAKE_BINARY_DIR}/gpsd
        BUILD_BYPRODUCTS ${CMAKE_BINARY_DIR}/gpsd)
    install(PROGRAMS ${CMAKE_BINARY_DIR}/gpsd
        DESTINATION ${CMAKE_INSTALL_SBINDIR})
endif()

# Sparverius service unit: control socket, loopback client
# socket, no devices (stellerid adds them over the control
# socket).
configure_file(${CMAKE_SOURCE_DIR}/cmake/gpsd.service.in
    ${CMAKE_BINARY_DIR}/gpsd.service @ONLY)
install(FILES ${CMAKE_BINARY_DIR}/gpsd.service
    DESTINATION ${CMAKE_INSTALL_SYSCONFDIR}/sparverius/units)
