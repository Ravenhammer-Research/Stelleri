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
# Vendored as a git subtree in 3rdparty/gpsd at the pinned
# tag release-3.28 (STELLERI_GPSD_VERSION below; keep the two
# in sync on update -- the version also names gpsd's scons
# variant build directory, gpsd-<version>/, under the copied
# tree, which is where the built daemon lands):
#
#   git subtree pull --prefix=3rdparty/gpsd \
#       https://gitlab.com/gpsd/gpsd.git release-3.28 --squash
#
# -DSTELLERI_BUILD_GPSD=ON builds from that subtree only
# (ExternalProject copies it into the build tree first; the
# vendored tree is never edited). A missing or incomplete
# subtree (SConstruct and SConscript at the upstream root,
# plus gpsd/gpsd.c, are the layout markers) is a configure
# error naming what is missing; there is no download
# fallback. gpsd builds with scons (needs scons + Python at
# build time; FreeBSD is a supported platform upstream,
# NMEA2000/CAN excepted). Not required to build stellerid.
#
# Wired in: src/CMakeLists.txt includes this file.

set(STELLERI_GPSD_VERSION "3.28" CACHE STRING
    "Pinned gpsd subtree version (tag release-3.28; keep in sync)")
option(STELLERI_BUILD_GPSD
    "Build gpsd from the 3rdparty/gpsd subtree"
    OFF)

if(STELLERI_BUILD_GPSD)
    set(_gpsd_subtree ${CMAKE_SOURCE_DIR}/3rdparty/gpsd)
    set(_gpsd_build ${CMAKE_BINARY_DIR}/gpsd-build)
    include(ExternalProject)
    foreach(_required SConstruct SConscript gpsd/gpsd.c)
        if(NOT EXISTS ${_gpsd_subtree}/${_required})
            message(FATAL_ERROR
                "3rdparty/gpsd/${_required} is missing: "
                "missing or incomplete gpsd subtree "
                "(expected git subtree pull --prefix="
                "3rdparty/gpsd https://gitlab.com/gpsd/gpsd.git "
                "release-3.28 --squash); refusing to build "
                "gpsd from anything else")
        endif()
    endforeach()
    message(STATUS
        "gpsd: building from 3rdparty/gpsd subtree "
        "(${STELLERI_GPSD_VERSION})")
    # scons builds into its variant directory
    # gpsd-<version>/ inside the source tree (upstream
    # SConstruct variantdir; programs land under their source
    # subdirectory there, so the daemon is
    # gpsd-<version>/gpsd/gpsd, not gpsd at the tree root --
    # that path is the gpsd/ source directory). Copy the
    # subtree first (fresh copy, so a subtree pull leaves no
    # stale files) so the vendored tree is never edited.
    # Daemon only: no clients, no Python bindings, no Qt, no
    # ncurses UI.
    ExternalProject_Add(gpsd-external
        SOURCE_DIR ${_gpsd_subtree}
        CONFIGURE_COMMAND ${CMAKE_COMMAND} -E rm -rf ${_gpsd_build}
        COMMAND ${CMAKE_COMMAND} -E copy_directory
            <SOURCE_DIR> ${_gpsd_build}
        BUILD_COMMAND scons -C ${_gpsd_build}
            prefix=${CMAKE_INSTALL_PREFIX}
            gpsdclients=False python=False qt=False ncurses=False
            gpsd-${STELLERI_GPSD_VERSION}/gpsd/gpsd
        INSTALL_COMMAND ${CMAKE_COMMAND} -E copy
            ${_gpsd_build}/gpsd-${STELLERI_GPSD_VERSION}/gpsd/gpsd
            ${CMAKE_BINARY_DIR}/gpsd
        BUILD_BYPRODUCTS ${CMAKE_BINARY_DIR}/gpsd)
    install(PROGRAMS ${CMAKE_BINARY_DIR}/gpsd
        DESTINATION ${CMAKE_INSTALL_SBINDIR})
endif()

# Sparverius service unit: control socket, loopback client
# socket, no devices (stellerid adds them over the control
# socket).
configure_file(${CMAKE_SOURCE_DIR}/cmake/units/gpsd.service.in
    ${CMAKE_BINARY_DIR}/gpsd.service @ONLY)
install(FILES ${CMAKE_BINARY_DIR}/gpsd.service
    DESTINATION ${STELLERI_UNITDIR})
