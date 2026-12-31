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
# Built directly as CMake targets from that subtree (no
# autotools, no GNU make, no compiler other than CMake's C
# compiler). A missing or incomplete subtree (candm.h and the
# source files below are the layout markers) is a configure
# error naming what is missing; there is no download fallback.
# Building chronyd/chronyc needs bison at build time (the
# generated getdate.c parser is not in the git tree).
#
# Wired in: src/CMakeLists.txt includes this file.

set(STELLERI_CHRONY_VERSION "4.9" CACHE STRING
    "Pinned chrony subtree version (tag 4.9; keep in sync)")
option(STELLERI_BUILD_CHRONY
    "Build chronyd/chronyc from the 3rdparty/chrony subtree"
    ON)

if(STELLERI_BUILD_CHRONY)
    set(_chrony_subtree ${CMAKE_SOURCE_DIR}/3rdparty/chrony)
    set(_chrony_gen ${CMAKE_BINARY_DIR}/chrony-generated)
    include(FindBISON)
    find_package(BISON REQUIRED)
    foreach(_required configure Makefile.in candm.h getdate.y sys_generic.c sys_netbsd.c)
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

    file(MAKE_DIRECTORY ${_chrony_gen})
    configure_file(${CMAKE_SOURCE_DIR}/cmake/chrony-config.h.in
        ${_chrony_gen}/config.h @ONLY)
    # Bison's -d header must not be named getdate.h: that would
    # shadow the subtree's getdate.h (which supplies <time.h>).
    BISON_TARGET(ChronyGetDate
        ${_chrony_subtree}/getdate.y ${_chrony_gen}/getdate.c
        DEFINES_FILE ${_chrony_gen}/chrony-getdate-tab.h)

    set(_chrony_common
        array.c cmdparse.c hash_intmd5.c memory.c nameserv.c pktlength.c
        socket.c util.c)
    set(_chrony_daemon_srcs
        ${_chrony_common}
        addrfilt.c clientlog.c conf.c keys.c leapdb.c local.c logging.c
        main.c nameserv_async.c ntp_auth.c ntp_core.c ntp_ext.c ntp_io.c
        ntp_sources.c quantiles.c reference.c regress.c rtc.c samplefilt.c
        sched.c sources.c sourcestats.c stubs.c smooth.c sys.c sys_null.c
        tempcomp.c sys_generic.c sys_netbsd.c sys_timex.c sys_posix.c
        cmdmon.c manual.c refclock.c refclock_phc.c refclock_pps.c
        refclock_rtc.c refclock_sensor.c refclock_shm.c refclock_sock.c privops.c)
    list(TRANSFORM _chrony_daemon_srcs PREPEND ${_chrony_subtree}/)
    set(_chrony_client_srcs client.c ${_chrony_common})
    list(TRANSFORM _chrony_client_srcs PREPEND ${_chrony_subtree}/)
    list(APPEND _chrony_client_srcs ${BISON_ChronyGetDate_OUTPUTS})

    add_executable(chronyd ${_chrony_daemon_srcs})
    # Do NOT add the subtree as an include directory: chrony ships
    # its own sched.h, which would shadow the system <sched.h>
    # included by sys_posix.c. All subtree headers are included
    # via quotes relative to their source directory.
    target_include_directories(chronyd PRIVATE ${_chrony_gen})
    target_compile_options(chronyd PRIVATE -pthread)
    target_link_libraries(chronyd PRIVATE m pthread)
    set_target_properties(chronyd PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})

    add_executable(chronyc ${_chrony_client_srcs})
    # chronyc's generated getdate.c includes "getdate.h" from the
    # subtree (which pulls in <time.h>); chronyc has no sched.h clash.
    target_include_directories(chronyc PRIVATE ${_chrony_gen} ${_chrony_subtree})
    target_compile_options(chronyc PRIVATE -pthread -fwrapv)
    target_link_libraries(chronyc PRIVATE m pthread)
    set_target_properties(chronyc PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})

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
