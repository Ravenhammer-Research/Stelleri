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
# Vendoring status (assessed 2026-12-27): chrony is NOT vendored
# into 3rdparty/chrony and was not staged by this change: the
# working snapshot is not a git checkout and 3rdparty/ was
# outside the change scope, so no subtree import could honestly
# be made. Pinned release measured exactly: chrony-4.9.tar.gz
# 663809 bytes, 320 files (331 tar entries), 2791098 bytes
# extracted, sha256
# 4924c6f530105bcd5b9e9e33c48a2ae1bfd889222c8480bc41601110efc864d0.
# That is small enough that a GitLab Commits-API push of the
# tree would fit documented request limits, but it would still
# produce a plain commit with no subtree merge metadata, so
# `git subtree pull` could not update it; size is not the
# blocker, subtree metadata is. The import remains a local git
# operation in a real checkout, then a normal push:
#
#   git subtree add --prefix=3rdparty/chrony \
#       https://gitlab.com/chrony/chrony.git 4.9 --squash
#
# Until that lands, -DSTELLERI_BUILD_CHRONY=ON builds the pinned
# release tarball via ExternalProject (hash-verified download
# into the build tree, nothing vendored) and switches to the
# subtree automatically when a complete 3rdparty/chrony exists
# (configure + candm.h; an incomplete tree is a configure error,
# not a silent tarball fallback). Not required to build
# stellerid; the command-socket client works with a system
# chronyd meanwhile, but the protocol is versioned (v6) -- keep
# the pinned chrony and src/kernel/System.cpp in sync.
# Building from the subtree (unlike the tarball, which ships
# the generated parser) needs bison at build time.
#
# Wired in: src/CMakeLists.txt includes this file.

set(STELLERI_CHRONY_VERSION "4.9" CACHE STRING
    "Pinned chrony release for the ExternalProject build")
set(STELLERI_CHRONY_SHA256
    "4924c6f530105bcd5b9e9e33c48a2ae1bfd889222c8480bc41601110efc864d0")
option(STELLERI_BUILD_CHRONY
    "Build chronyd/chronyc (3rdparty/chrony subtree if present, else pinned release tarball)"
    OFF)

if(STELLERI_BUILD_CHRONY)
    set(_chrony_subtree ${CMAKE_SOURCE_DIR}/3rdparty/chrony)
    set(_chrony_build ${CMAKE_BINARY_DIR}/chrony-build)
    include(ExternalProject)
    if(EXISTS ${_chrony_subtree})
        foreach(_required configure candm.h)
            if(NOT EXISTS ${_chrony_subtree}/${_required})
                message(FATAL_ERROR
                    "3rdparty/chrony exists but ${_required} is "
                    "missing: incomplete chrony subtree import "
                    "(expected git subtree add --prefix="
                    "3rdparty/chrony "
                    "https://gitlab.com/chrony/chrony.git "
                    "4.9 --squash); refusing to fall back to the "
                    "tarball and mask it")
            endif()
        endforeach()
        set(_chrony_source SOURCE_DIR ${_chrony_subtree})
        message(STATUS "chrony: building from 3rdparty/chrony subtree")
    else()
        set(_chrony_source
            URL https://chrony-project.org/releases/chrony-${STELLERI_CHRONY_VERSION}.tar.gz
            URL_HASH SHA256=${STELLERI_CHRONY_SHA256}
            DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
        message(STATUS
            "chrony: building pinned ${STELLERI_CHRONY_VERSION} "
            "release tarball (chrony not vendored as subtree yet)")
    endif()
    # chrony's configure builds in-tree; copy the source first so
    # a vendored tree is never edited.
    ExternalProject_Add(chrony-external
        ${_chrony_source}
        CONFIGURE_COMMAND ${CMAKE_COMMAND} -E copy_directory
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
