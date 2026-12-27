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
# Vendored as a git subtree in 3rdparty/unbound at the pinned
# tag release-1.26.3 (STELLERI_UNBOUND_VERSION below; keep the
# two in sync on update):
#
#   git subtree pull --prefix=3rdparty/unbound \
#       https://github.com/NLnetLabs/unbound.git \
#       release-1.26.3 --squash
#
# -DSTELLERI_BUILD_UNBOUND=ON builds from that subtree only
# (ExternalProject copies it into the build tree first; the
# vendored tree is never edited). A missing or incomplete
# subtree (configure, configure.ac and Makefile.in at the
# upstream root, plus daemon/remote.c, are the layout
# markers) is a configure error naming what is missing; there
# is no download fallback. Not required to build stellerid.
# Upstream commits the generated configure script, so it runs
# directly, but the generated lexer/parser are not in the git
# tree: building from the subtree needs flex and bison at
# build time; unbound's configure says so itself when they
# are missing.
#
# Wired in: src/CMakeLists.txt includes this file.

set(STELLERI_UNBOUND_VERSION "1.26.3" CACHE STRING
    "Pinned unbound subtree version (tag release-1.26.3; keep in sync)")
option(STELLERI_BUILD_UNBOUND
    "Build unbound/unbound-control from the 3rdparty/unbound subtree"
    OFF)

if(STELLERI_BUILD_UNBOUND)
    set(_unbound_subtree ${CMAKE_SOURCE_DIR}/3rdparty/unbound)
    set(_unbound_build ${CMAKE_BINARY_DIR}/unbound-build)
    include(ExternalProject)
    foreach(_required configure configure.ac Makefile.in daemon/remote.c)
        if(NOT EXISTS ${_unbound_subtree}/${_required})
            message(FATAL_ERROR
                "3rdparty/unbound/${_required} is missing: "
                "missing or incomplete unbound subtree "
                "(expected git subtree pull --prefix="
                "3rdparty/unbound "
                "https://github.com/NLnetLabs/unbound.git "
                "release-1.26.3 --squash); refusing to build "
                "unbound from anything else")
        endif()
    endforeach()
    message(STATUS
        "unbound: building from 3rdparty/unbound subtree "
        "(${STELLERI_UNBOUND_VERSION})")
    # Autotools, in-tree build: copy the subtree first (fresh
    # copy, so a subtree pull leaves no stale files) so the
    # vendored tree is never edited. Needs OpenSSL + expat at
    # build time (FreeBSD base/ports); libevent is optional
    # upstream and left to configure's default detection.
    ExternalProject_Add(unbound-external
        SOURCE_DIR ${_unbound_subtree}
        CONFIGURE_COMMAND ${CMAKE_COMMAND} -E rm -rf ${_unbound_build}
        COMMAND ${CMAKE_COMMAND} -E copy_directory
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
