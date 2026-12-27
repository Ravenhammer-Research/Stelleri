# ---------------------------------------------------------------------------
# chrony (chronyd/chronyc) - NTP daemon
# ---------------------------------------------------------------------------
# stelleri configures NTP on the running chronyd over its Unix
# command socket (src/kernel/System.cpp, candm protocol v6); it
# never writes chrony.conf/ntp.conf and never execs chronyd.
# Launch owner is the service manager (sparverius), as for lldpd.
# The unit (cmake/units/chronyd.service.in) starts chronyd
# from the static bootstrap config installed below
# (cmake/bootstrap/chrony-bootstrap.conf.in: command socket
# path, cmdport 0, driftfile, makestep, no sources): every
# source is added/removed by stellerid over the socket and
# reconciled on commit/boot.
#
# Vendored as a git subtree in 3rdparty/chrony at the pinned
# tag 4.9 (STELLERI_CHRONY_VERSION below; keep the two in sync
# on update):
#
#   git subtree pull --prefix=3rdparty/chrony \
#       https://gitlab.com/chrony/chrony.git 4.9 --squash
#
# -DSTELLERI_BUILD_CHRONY=ON builds from that subtree only
# (ExternalProject copies it into the build tree first; the
# vendored tree is never edited). A missing or incomplete
# subtree (configure, Makefile.in and candm.h at the upstream
# root are the layout markers) is a configure error naming
# what is missing; there is no download fallback. Not required
# to build stellerid; the command-socket client works with a
# system chronyd meanwhile, but the protocol is versioned
# (v6) -- keep the pinned chrony and src/kernel/System.cpp in
# sync. Building from the git subtree needs bison at build
# time (the generated parser is not in the git tree).
#
# Wired in: src/CMakeLists.txt includes this file.

set(STELLERI_CHRONY_VERSION "4.9" CACHE STRING
    "Pinned chrony subtree version (tag 4.9; keep in sync)")
option(STELLERI_BUILD_CHRONY
    "Build chronyd/chronyc from the 3rdparty/chrony subtree"
    OFF)

if(STELLERI_BUILD_CHRONY)
    set(_chrony_subtree ${CMAKE_SOURCE_DIR}/3rdparty/chrony)
    set(_chrony_build ${CMAKE_BINARY_DIR}/chrony-build)
    include(ExternalProject)
    foreach(_required configure Makefile.in candm.h)
        if(NOT EXISTS ${_chrony_subtree}/${_required})
            message(FATAL_ERROR
                "3rdparty/chrony/${_required} is missing: "
                "missing or incomplete chrony subtree "
                "(expected git subtree pull --prefix="
                "3rdparty/chrony "
                "https://gitlab.com/chrony/chrony.git "
                "4.9 --squash); refusing to build chrony "
                "from anything else")
        endif()
    endforeach()
    message(STATUS
        "chrony: building from 3rdparty/chrony subtree "
        "(${STELLERI_CHRONY_VERSION})")
    # chrony's configure builds in-tree; copy the subtree first
    # (fresh copy, so a subtree pull leaves no stale files) so
    # the vendored tree is never edited.
    ExternalProject_Add(chrony-external
        SOURCE_DIR ${_chrony_subtree}
        CONFIGURE_COMMAND ${CMAKE_COMMAND} -E rm -rf ${_chrony_build}
        COMMAND ${CMAKE_COMMAND} -E copy_directory
            <SOURCE_DIR> ${_chrony_build}
        # chrony's configure opens Makefile.in files relative to
        # the cwd, so it must run inside the copied tree, not in
        # ExternalProject's configure-step working directory.
        COMMAND ${CMAKE_COMMAND} -E chdir ${_chrony_build}
            ./configure
            --prefix=${CMAKE_INSTALL_PREFIX}
            --sysconfdir=${CMAKE_INSTALL_FULL_SYSCONFDIR}
            --localstatedir=/var
        BUILD_COMMAND ${CMAKE_MAKE_PROGRAM} -C ${_chrony_build} chronyd chronyc
        INSTALL_COMMAND ${CMAKE_COMMAND} -E copy
            ${_chrony_build}/chronyd ${CMAKE_BINARY_DIR}/chronyd
        COMMAND ${CMAKE_COMMAND} -E copy
            ${_chrony_build}/chronyc ${CMAKE_BINARY_DIR}/chronyc
        BUILD_BYPRODUCTS ${CMAKE_BINARY_DIR}/chronyd ${CMAKE_BINARY_DIR}/chronyc)
    install(PROGRAMS ${CMAKE_BINARY_DIR}/chronyd ${CMAKE_BINARY_DIR}/chronyc
        DESTINATION ${CMAKE_INSTALL_SBINDIR})
endif()

# Static bootstrap config + Sparverius service unit (see
# header: fixed, installed once, never generated from NETCONF
# configuration; no sources, stellerid adds them over the
# command socket).
configure_file(${CMAKE_SOURCE_DIR}/cmake/bootstrap/chrony-bootstrap.conf.in
    ${CMAKE_BINARY_DIR}/chrony-bootstrap.conf @ONLY)
install(FILES ${CMAKE_BINARY_DIR}/chrony-bootstrap.conf
    DESTINATION ${CMAKE_INSTALL_SYSCONFDIR}/stelleri)
configure_file(${CMAKE_SOURCE_DIR}/cmake/units/chronyd.service.in
    ${CMAKE_BINARY_DIR}/chronyd.service @ONLY)
install(FILES ${CMAKE_BINARY_DIR}/chronyd.service
    DESTINATION ${STELLERI_UNITDIR})
