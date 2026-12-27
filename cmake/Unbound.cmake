# ---------------------------------------------------------------------------
# unbound - validating recursive DNS resolver
# ---------------------------------------------------------------------------
# stelleri configures DNS forwarding on the running unbound over
# its control socket (src/kernel/System.cpp, UBCT1 protocol:
# list_forwards / forward_add / forward_remove of the root zone);
# it never writes resolv.conf or unbound.conf and never execs
# unbound. Launch owner is the service manager (sparverius).
#
# GAP, stated plainly: unbound cannot be bootstrapped entirely
# over its socket. Remote control is off by default
# (control-enable defaults to no, control-use-cert to yes) and
# there is no command-line directive mechanism like chronyd's:
# `unbound` takes only -c/-d/-p/-v. Something must ship a static
# bootstrap config enabling the control socket (and the listen
# interface/port, chroot, trust anchor) before stellerid can
# configure anything at runtime. That file is NOT generated or
# managed by stelleri -- cmake/bootstrap/unbound-bootstrap.conf.in is the
# fixed template the service unit points at, installed once,
# identical on every host; all variable configuration (the root
# forwarders) goes over the socket. If even a static bootstrap
# file is unacceptable, unbound is the wrong daemon and this
# needs a Paige decision (TODO for the coordinator); do not
# silently start generating unbound.conf from commits.
# Likewise the stub side needs a static base-system
# /etc/resolv.conf naming 127.0.0.1; stelleri does not manage it,
# and ietf-system search/timeout/attempts are rejected at commit
# (no unbound equivalent).
#
# Vendoring status (assessed 2026-12-27): unbound is NOT
# vendored into 3rdparty/unbound and was not staged by this
# change (snapshot is not a git checkout, 3rdparty/ outside
# scope). Pinned release measured exactly:
# unbound-1.26.3.tar.gz 6943431 bytes, 2085 files (2256 tar
# entries), 25826311 bytes extracted, sha256
# 9a5d920d9bfbfda561a9e14fad286f3d76906d037c5a152c75c895539da5df04.
# A GitLab Commits-API push of ~2085 actions / ~26 MB content
# (~35 MB base64 in JSON) is one giant request against
# documented limits (requests over 20 MB rate-limited) and --
# decisively -- produces no subtree merge metadata, so
# `git subtree pull` could not update it. The import remains a
# local git operation in a real checkout, then a normal push:
#
#   git subtree add --prefix=3rdparty/unbound \
#       https://github.com/NLnetLabs/unbound.git \
#       release-1.26.3 --squash
#
# Until that lands, -DSTELLERI_BUILD_UNBOUND=ON builds the
# pinned release tarball via ExternalProject (hash-verified,
# nothing vendored) and switches to the subtree automatically
# when a complete 3rdparty/unbound exists (configure.ac +
# daemon/remote.c; incomplete is a configure error, not a
# silent fallback). Not required to build stellerid. Building
# from the subtree (unlike the tarball, which ships the
# generated lexer/parser) needs flex and bison at build time;
# unbound's configure says so itself when they are missing.
#
# Wired in: src/CMakeLists.txt includes this file.

set(STELLERI_UNBOUND_VERSION "1.26.3" CACHE STRING
    "Pinned unbound release for the ExternalProject build")
set(STELLERI_UNBOUND_SHA256
    "9a5d920d9bfbfda561a9e14fad286f3d76906d037c5a152c75c895539da5df04")
option(STELLERI_BUILD_UNBOUND
    "Build unbound/unbound-control (3rdparty/unbound subtree if present, else pinned release tarball)"
    OFF)

if(STELLERI_BUILD_UNBOUND)
    set(_unbound_subtree ${CMAKE_SOURCE_DIR}/3rdparty/unbound)
    set(_unbound_build ${CMAKE_BINARY_DIR}/unbound-build)
    include(ExternalProject)
    if(EXISTS ${_unbound_subtree})
        foreach(_required configure daemon/remote.c)
            if(NOT EXISTS ${_unbound_subtree}/${_required})
                message(FATAL_ERROR
                    "3rdparty/unbound exists but ${_required} is "
                    "missing: incomplete unbound subtree import "
                    "(expected git subtree add --prefix="
                    "3rdparty/unbound "
                    "https://github.com/NLnetLabs/unbound.git "
                    "release-1.26.3 --squash); refusing to fall "
                    "back to the tarball and mask it")
            endif()
        endforeach()
        set(_unbound_source SOURCE_DIR ${_unbound_subtree})
        message(STATUS "unbound: building from 3rdparty/unbound subtree")
    else()
        set(_unbound_source
            URL https://nlnetlabs.nl/downloads/unbound/unbound-${STELLERI_UNBOUND_VERSION}.tar.gz
            URL_HASH SHA256=${STELLERI_UNBOUND_SHA256}
            DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
        message(STATUS
            "unbound: building pinned ${STELLERI_UNBOUND_VERSION} "
            "release tarball (unbound not vendored as subtree yet)")
    endif()
    # Autotools, in-tree build: copy the source first so a
    # vendored tree is never edited. Needs OpenSSL + expat at
    # build time (FreeBSD base/ports); libevent is optional
    # upstream and left to configure's default detection.
    ExternalProject_Add(unbound-external
        ${_unbound_source}
        CONFIGURE_COMMAND ${CMAKE_COMMAND} -E copy_directory
            <SOURCE_DIR> ${_unbound_build}
        # Run configure inside the copied tree: autotools would
        # otherwise generate the Makefiles in ExternalProject's
        # configure-step working directory, where the BUILD_COMMAND
        # make -C ${_unbound_build} cannot find them.
        COMMAND ${CMAKE_COMMAND} -E chdir ${_unbound_build}
            ./configure
            --prefix=${CMAKE_INSTALL_PREFIX}
            --sysconfdir=${CMAKE_INSTALL_FULL_SYSCONFDIR}
            --localstatedir=/var
            --with-conf-file=${CMAKE_INSTALL_FULL_SYSCONFDIR}/stelleri/unbound-bootstrap.conf
            --with-pidfile=/var/run/unbound/unbound.pid
        BUILD_COMMAND ${CMAKE_MAKE_PROGRAM} -C ${_unbound_build}
            unbound unbound-control
        INSTALL_COMMAND ${CMAKE_COMMAND} -E copy
            ${_unbound_build}/unbound ${CMAKE_BINARY_DIR}/unbound
        COMMAND ${CMAKE_COMMAND} -E copy
            ${_unbound_build}/unbound-control ${CMAKE_BINARY_DIR}/unbound-control
        BUILD_BYPRODUCTS ${CMAKE_BINARY_DIR}/unbound ${CMAKE_BINARY_DIR}/unbound-control)
    install(PROGRAMS ${CMAKE_BINARY_DIR}/unbound ${CMAKE_BINARY_DIR}/unbound-control
        DESTINATION ${CMAKE_INSTALL_SBINDIR})
endif()

# Static bootstrap config + service unit (see header: fixed,
# installed once, never generated from NETCONF configuration).
configure_file(${CMAKE_SOURCE_DIR}/cmake/bootstrap/unbound-bootstrap.conf.in
    ${CMAKE_BINARY_DIR}/unbound-bootstrap.conf @ONLY)
install(FILES ${CMAKE_BINARY_DIR}/unbound-bootstrap.conf
    DESTINATION ${CMAKE_INSTALL_SYSCONFDIR}/stelleri)
configure_file(${CMAKE_SOURCE_DIR}/cmake/units/unbound.service.in
    ${CMAKE_BINARY_DIR}/unbound.service @ONLY)
install(FILES ${CMAKE_BINARY_DIR}/unbound.service
    DESTINATION ${STELLERI_UNITDIR})
