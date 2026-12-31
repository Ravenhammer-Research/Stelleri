# ---------------------------------------------------------------------------
# unbound - validating recursive DNS resolver
# ---------------------------------------------------------------------------
# stelleri configures DNS forwarding on the running unbound over
# its control socket (src/kernel/System.cpp, UBCT1 protocol). It
# never writes resolv.conf or unbound.conf and never execs unbound.
# Launch owner is the service manager (sparverius).
#
# See previous notes in git history: unbound cannot be fully
# bootstrapped over its socket; a static bootstrap config is
# shipped (cmake/bootstrap/unbound-bootstrap.conf.in).
#
# Vendored as a git subtree in 3rdparty/unbound at the pinned
# tag release-1.26.3 (STELLERI_UNBOUND_VERSION below; keep the
# two in sync on update):
#
#   git subtree pull --prefix=3rdparty/unbound \
#       https://github.com/NLnetLabs/unbound.git \
#       release-1.26.3 --squash
#
# Built from the subtree with CMake (no gmake/scons). configure is
# run once to generate config.h for the target platform; the actual
# build is driven by CMake. Not required to build stellerid.

set(STELLERI_UNBOUND_VERSION "1.26.3" CACHE STRING
    "Pinned unbound subtree version (tag release-1.26.3; keep in sync)")
option(STELLERI_BUILD_UNBOUND
    "Build unbound/unbound-control from the 3rdparty/unbound subtree"
    ON)

if(STELLERI_BUILD_UNBOUND)
    find_package(FLEX REQUIRED)
    find_program(YACC_EXECUTABLE NAMES yacc byacc bison REQUIRED)
    find_package(OpenSSL REQUIRED)
    find_package(EXPAT)

    set(_unbound_src ${CMAKE_SOURCE_DIR}/3rdparty/unbound)
    set(_unbound_build ${CMAKE_BINARY_DIR}/unbound-build)
    set(_unbound_gen ${CMAKE_BINARY_DIR}/unbound-generated)

    foreach(_required configure configure.ac Makefile.in daemon/remote.c util/configparser.y util/configlexer.lex config.h.in)
        if(NOT EXISTS ${_unbound_src}/${_required})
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

    # Generate config.h from a CMake template (no configure/gmake/scons).
    file(MAKE_DIRECTORY ${_unbound_build})
    configure_file(${CMAKE_SOURCE_DIR}/cmake/unbound-config.h.in
        ${_unbound_build}/config.h @ONLY)

    file(MAKE_DIRECTORY ${_unbound_gen}/util)

    add_custom_command(
        OUTPUT ${_unbound_gen}/util/configparser.c ${_unbound_gen}/util/configparser.h
        COMMAND ${YACC_EXECUTABLE} -d -o ${_unbound_gen}/util/configparser.c ${_unbound_src}/util/configparser.y
        DEPENDS ${_unbound_src}/util/configparser.y
        COMMENT "Generating unbound configparser")
    add_custom_command(
        OUTPUT ${_unbound_gen}/util/configlexer.c
        COMMAND sh -c "printf '#include \"config.h\"\\n#include \"util/configyyrename.h\"\\n' > ${_unbound_gen}/util/configlexer.c && ${FLEX_EXECUTABLE} -t ${_unbound_src}/util/configlexer.lex >> ${_unbound_gen}/util/configlexer.c"
        DEPENDS ${_unbound_src}/util/configlexer.lex ${_unbound_gen}/util/configparser.h
        WORKING_DIRECTORY ${_unbound_build}
        COMMENT "Generating unbound configlexer"
        VERBATIM)

    set(_unbound_common
        services/cache/dns.c services/cache/infra.c services/cache/rrset.c
        util/as112.c util/data/dname.c util/data/msgencode.c util/data/msgparse.c
        util/data/msgreply.c util/data/packed_rrset.c iterator/iterator.c
        iterator/iter_delegpt.c iterator/iter_donotq.c iterator/iter_fwd.c
        iterator/iter_hints.c iterator/iter_priv.c iterator/iter_resptype.c
        iterator/iter_scrub.c iterator/iter_utils.c services/listen_dnsport.c
        services/localzone.c services/mesh.c services/modstack.c services/view.c
        services/rpz.c util/rfc_1982.c
        services/outbound_list.c services/outside_network.c util/alloc.c
        util/config_file.c util/shm_side/shm_main.c services/authzone.c
        util/fptr_wlist.c util/locks.c util/log.c util/mini_event.c util/module.c
        util/netevent.c util/net_help.c util/random.c util/rbtree.c util/regional.c
        util/rtt.c util/siphash.c util/edns.c util/storage/dnstree.c util/storage/lookup3.c
        util/storage/lruhash.c util/storage/slabhash.c util/tcp_conn_limit.c
        util/timehist.c util/tube.c util/proxy_protocol.c util/timeval_func.c
        util/ub_event.c util/winsock_event.c
        validator/autotrust.c validator/val_anchor.c validator/validator.c
        validator/val_kcache.c validator/val_kentry.c validator/val_neg.c
        validator/val_nsec3.c validator/val_nsec.c validator/val_secalgo.c
        validator/val_sigcrypt.c validator/val_utils.c dns64/dns64.c
        edns-subnet/edns-subnet.c edns-subnet/subnetmod.c
        edns-subnet/addrtree.c edns-subnet/subnet-whitelist.c
        respip/respip.c
        sldns/keyraw.c sldns/sbuffer.c sldns/wire2str.c sldns/parse.c
        sldns/parseutil.c sldns/rrdef.c sldns/str2wire.c
        compat/arc4_lock.c compat/arc4random.c compat/arc4random_uniform.c
        compat/explicit_bzero.c compat/sha512.c compat/reallocarray.c compat/strlcpy.c compat/strlcat.c
        compat/strsep.c compat/ctime_r.c compat/gmtime_r.c compat/inet_aton.c
        compat/inet_ntop.c compat/inet_pton.c compat/memcmp.c compat/memmove.c
        compat/snprintf.c compat/strptime.c compat/isblank.c
    )

    if(CMAKE_SYSTEM_NAME STREQUAL "FreeBSD")
        list(APPEND _unbound_common compat/getentropy_freebsd.c)
    elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        list(APPEND _unbound_common compat/getentropy_linux.c)
    elseif(APPLE)
        list(APPEND _unbound_common compat/getentropy_osx.c)
    elseif(WIN32)
        list(APPEND _unbound_common compat/getentropy_win.c)
    endif()

    set(_unbound_daemon
        daemon/acl_list.c daemon/cachedump.c daemon/daemon.c
        daemon/remote.c daemon/stats.c daemon/unbound.c daemon/worker.c)

    # Prefix sources with subtree path.
    set(_common_abs)
    foreach(_s IN LISTS _unbound_common)
        list(APPEND _common_abs ${_unbound_src}/${_s})
    endforeach()
    set(_daemon_abs)
    foreach(_s IN LISTS _unbound_daemon)
        list(APPEND _daemon_abs ${_unbound_src}/${_s})
    endforeach()

    add_executable(unbound
        ${_daemon_abs}
        ${_common_abs}
        ${_unbound_gen}/util/configparser.c
        ${_unbound_gen}/util/configlexer.c)
    target_include_directories(unbound PRIVATE
        ${_unbound_build}
        ${_unbound_src}
        ${_unbound_src}/util
        ${_unbound_src}/sldns
        ${_unbound_src}/dnscrypt
        ${_unbound_src}/dnstap
        ${_unbound_gen}
        ${OPENSSL_INCLUDE_DIR})
    if(EXPAT_FOUND)
        target_include_directories(unbound PRIVATE ${EXPAT_INCLUDE_DIRS})
    endif()
    if(WIN32)
        target_compile_definitions(unbound PRIVATE UB_ON_WINDOWS=1)
    endif()
    find_package(Threads REQUIRED)
    target_link_libraries(unbound PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads m)
    if(EXPAT_LIBRARIES)
        target_link_libraries(unbound PRIVATE ${EXPAT_LIBRARIES})
    endif()
    if(CMAKE_SYSTEM_NAME STREQUAL "FreeBSD")
        target_link_libraries(unbound PRIVATE util)
    endif()

    set(_control_daemon ${_daemon_abs})
    list(REMOVE_ITEM _control_daemon ${_unbound_src}/daemon/unbound.c)
    file(WRITE ${_unbound_gen}/stubs.c
        "/* stubs for fptr_wlist symbols not needed by unbound-control */\n"
        "int replay_var_compare(const void*a,const void*b){(void)a;(void)b;return 0;}\n"
        "int replay_scenario_cmp(const void*a,const void*b){(void)a;(void)b;return 0;}\n")
    add_executable(unbound-control
        ${_unbound_src}/smallapp/unbound-control.c
        ${_control_daemon}
        ${_common_abs}
        ${_unbound_gen}/util/configparser.c
        ${_unbound_gen}/util/configlexer.c
        ${_unbound_gen}/stubs.c)
    target_include_directories(unbound-control PRIVATE
        ${_unbound_build}
        ${_unbound_src}
        ${_unbound_src}/util
        ${_unbound_src}/sldns
        ${_unbound_src}/dnscrypt
        ${_unbound_src}/dnstap
        ${_unbound_gen}
        ${OPENSSL_INCLUDE_DIR})
    if(EXPAT_FOUND)
        target_include_directories(unbound-control PRIVATE ${EXPAT_INCLUDE_DIRS})
    endif()
    if(WIN32)
        target_compile_definitions(unbound-control PRIVATE UB_ON_WINDOWS=1)
    endif()
    target_link_libraries(unbound-control PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads m)
    if(EXPAT_LIBRARIES)
        target_link_libraries(unbound-control PRIVATE ${EXPAT_LIBRARIES})
    endif()
    if(CMAKE_SYSTEM_NAME STREQUAL "FreeBSD")
        target_link_libraries(unbound-control PRIVATE util)
    endif()

    install(TARGETS unbound unbound-control DESTINATION ${CMAKE_INSTALL_SBINDIR})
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
