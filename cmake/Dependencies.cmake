# Vendored dependency wiring.
#
# Dependencies are git subtrees under 3rdparty/. Upstream ships the C++
# bindings as separate projects which locate the C libraries through pkg-config.
# Inside a single CMake tree there are no installed .pc files yet, so we build
# the C++ bindings as first-party targets here, linking directly to the in-tree
# C targets.

set(STELLERI_3RDPARTY ${CMAKE_SOURCE_DIR}/3rdparty)

# ---------------------------------------------------------------------------
# libyang (C)
# ---------------------------------------------------------------------------
set(ENABLE_TESTS OFF)
set(ENABLE_VALGRIND_TESTS OFF)
set(ENABLE_TOOLS OFF)
set(ENABLE_COMMON_TARGETS OFF)
set(BUILD_SHARED_LIBS OFF)

# Optional libyang dependencies, vendored so the build never picks up ports
# libraries (the static xxhash from ports is not PIC either).
set(XXHASH_BUILD_XXHSUM OFF)
add_subdirectory(${STELLERI_3RDPARTY}/xxhash/build/cmake ${CMAKE_BINARY_DIR}/3rdparty/xxhash EXCLUDE_FROM_ALL)
unset(XXHASH_BUILD_XXHSUM)

set(WITH_EXAMPLES OFF CACHE BOOL "" FORCE)
set(WITH_TESTS OFF CACHE BOOL "" FORCE)
set(SANITIZE OFF CACHE BOOL "" FORCE)
add_subdirectory(${STELLERI_3RDPARTY}/libcbor ${CMAKE_BINARY_DIR}/3rdparty/libcbor EXCLUDE_FROM_ALL)
unset(WITH_EXAMPLES)
unset(SANITIZE)

# Point libyang's FindCBOR/FindXXHash modules at the vendored targets.
set(XXHASH_INCLUDE_DIR ${STELLERI_3RDPARTY}/xxhash CACHE PATH "vendored xxhash" FORCE)
set(XXHASH_LIBRARY xxhash CACHE FILEPATH "vendored xxhash target" FORCE)
set(CBOR_INCLUDE_DIR ${STELLERI_3RDPARTY}/libcbor/src CACHE PATH "vendored libcbor" FORCE)
set(CBOR_LIBRARY cbor CACHE FILEPATH "vendored libcbor target" FORCE)

# PCRE2 is required by libyang; only the 8-bit library is needed.
set(PCRE2_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(PCRE2_BUILD_PCRE2GREP OFF CACHE BOOL "" FORCE)
set(PCRE2_STATIC_PIC ON CACHE BOOL "" FORCE)
add_subdirectory(${STELLERI_3RDPARTY}/pcre2 ${CMAKE_BINARY_DIR}/3rdparty/pcre2 EXCLUDE_FROM_ALL)
# libyang's FindPCRE2 short-circuits when the plural variables are set.
set(PCRE2_INCLUDE_DIRS ${STELLERI_3RDPARTY}/pcre2/src ${CMAKE_BINARY_DIR}/3rdparty/pcre2)
set(PCRE2_LIBRARIES pcre2-8)

# libyang v6.5.2 links LibYANG::pcre2/cbor/xxhash imported targets its
# Find modules create from the variables above (IMPORTED_LOCATION would
# be a bare target name); alias them to the vendored targets instead.
foreach(_ly_dep pcre2 cbor xxhash)
    add_library(LibYANG::${_ly_dep} INTERFACE IMPORTED)
endforeach()
target_link_libraries(LibYANG::pcre2 INTERFACE pcre2-8)
target_link_libraries(LibYANG::cbor INTERFACE cbor)
target_link_libraries(LibYANG::xxhash INTERFACE xxhash)

add_subdirectory(${STELLERI_3RDPARTY}/libyang ${CMAKE_BINARY_DIR}/3rdparty/libyang EXCLUDE_FROM_ALL)
unset(ENABLE_TESTS)
unset(ENABLE_VALGRIND_TESTS)
unset(ENABLE_TOOLS)
unset(ENABLE_COMMON_TARGETS)

# <libyang/libyang.h> only exists after installation upstream. Expose the
# source headers under that name through a generated include root.
set(STELLERI_LIBYANG_INCLUDE_ROOT ${CMAKE_BINARY_DIR}/include/libyang-root)
file(REMOVE_RECURSE ${STELLERI_LIBYANG_INCLUDE_ROOT})
file(MAKE_DIRECTORY ${STELLERI_LIBYANG_INCLUDE_ROOT})
file(CREATE_LINK ${STELLERI_3RDPARTY}/libyang/src ${STELLERI_LIBYANG_INCLUDE_ROOT}/libyang SYMBOLIC)

set(STELLERI_LIBYANG_INCLUDES
    ${STELLERI_LIBYANG_INCLUDE_ROOT}
    ${CMAKE_BINARY_DIR}/3rdparty/libyang
    ${CMAKE_BINARY_DIR}/3rdparty/libyang/include
    ${CMAKE_BINARY_DIR}/3rdparty/libyang/include/libyang
    ${CMAKE_BINARY_DIR}/3rdparty/libyang/libyang
    ${STELLERI_3RDPARTY}/libyang/src
)

# ---------------------------------------------------------------------------
# libnetconf2 (C)
# ---------------------------------------------------------------------------
# Satisfy libnetconf2's find_package(LibYANG CONFIG) with the in-tree
# target instead of a system library: libyang v6.5.2 dropped
# FindLibYANG.cmake and its generated config includes an install-only
# targets file, so generate a stub package pointing at `yang`.
set(STELLERI_LIBYANG_PACKAGE ${CMAKE_BINARY_DIR}/cmake-packages/LibYANG)
file(MAKE_DIRECTORY ${STELLERI_LIBYANG_PACKAGE})
file(WRITE ${STELLERI_LIBYANG_PACKAGE}/LibYANGConfig.cmake
    "if(NOT TARGET LibYANG::yang)\n"
    "    add_library(LibYANG::yang ALIAS yang)\n"
    "endif()\n"
    "set(LibYANG_FOUND TRUE)\n")
file(WRITE ${STELLERI_LIBYANG_PACKAGE}/LibYANGConfigVersion.cmake
    "set(PACKAGE_VERSION \"5.13.21\")\n"
    "if(PACKAGE_VERSION VERSION_LESS PACKAGE_FIND_VERSION)\n"
    "    set(PACKAGE_VERSION_COMPATIBLE FALSE)\n"
    "else()\n"
    "    set(PACKAGE_VERSION_COMPATIBLE TRUE)\n"
    "endif()\n")
set(LibYANG_DIR ${STELLERI_LIBYANG_PACKAGE})

set(ENABLE_TESTS OFF)
set(ENABLE_VALGRIND_TESTS OFF)
set(ENABLE_EXAMPLES OFF)
set(ENABLE_COMMON_TARGETS OFF)
set(ENABLE_PAM ON)
# SSH-never, explicitly: stellerid will never serve SSH (or plain TLS)
# NETCONF endpoints, and plain SCTP does not exist. libnetconf2 v4.8.2
# split the old ENABLE_SSH_TLS into ENABLE_SSH/ENABLE_TLS, and the local
# DTLS-over-SCTP delta inside 3rdparty/libnetconf2 is compiled under the
# TLS guard (NC_TLS: session_p.h ti.dtls, the OpenSSL crypto backend,
# the accept dispatch and libnetconf2's own CMake source list), so SSH
# is off entirely -- no libssh dependency -- and TLS stays on as a
# build-time coupling only: no SSH/TLS endpoint is ever configured by
# stellerid. PAM is for the optional in-tunnel DTLS password check;
# upstream only detects libpam inside its SSH block, so the delta
# repeats that detection for the TLS build in libnetconf2's CMakeLists
# (see docs/libnetconf2-sctp-delta.md).
# Force the OpenSSL backend: the DTLS-over-SCTP support uses a custom
# OpenSSL datagram BIO over SCTP; the MbedTLS backend has no equivalent,
# only failing stubs for the delta's wrap functions.
set(CMAKE_DISABLE_FIND_PACKAGE_MbedTLS TRUE)
set(ENABLE_SSH OFF)
set(ENABLE_TLS ON)
add_subdirectory(${STELLERI_3RDPARTY}/libnetconf2 ${CMAKE_BINARY_DIR}/3rdparty/libnetconf2 EXCLUDE_FROM_ALL)
if(CMAKE_SYSTEM_NAME STREQUAL "FreeBSD")
    # FreeBSD's clang predefines `unix`, which collides with a struct member
    # in session_p.h. Undefine it for this target only.
    target_compile_options(netconf2 PRIVATE -Uunix)
endif()
unset(ENABLE_TESTS)
unset(ENABLE_VALGRIND_TESTS)
unset(ENABLE_EXAMPLES)
unset(ENABLE_COMMON_TARGETS)
unset(ENABLE_PAM)
unset(ENABLE_SSH)
unset(ENABLE_TLS)
unset(CMAKE_DISABLE_FIND_PACKAGE_MbedTLS)
unset(LibYANG_DIR)

set(STELLERI_LIBNETCONF2_INCLUDES
    ${CMAKE_BINARY_DIR}/3rdparty/libnetconf2/include
    ${STELLERI_3RDPARTY}/libnetconf2/src
)

# ---------------------------------------------------------------------------
# libyang-cpp
# ---------------------------------------------------------------------------
include(GenerateExportHeader)

set(STELLERI_LIBYANG_CPP_GENERATED ${CMAKE_BINARY_DIR}/3rdparty/libyang-cpp/include)
set(STELLERI_LIBYANG_CPP_INCLUDES
    ${STELLERI_3RDPARTY}/libyang-cpp/include
    ${STELLERI_LIBYANG_CPP_GENERATED}
    ${STELLERI_LIBYANG_INCLUDES}
)

add_library(yang-cpp STATIC
    ${STELLERI_3RDPARTY}/libyang-cpp/src/ChildInstantiables.cpp
    ${STELLERI_3RDPARTY}/libyang-cpp/src/Collection.cpp
    ${STELLERI_3RDPARTY}/libyang-cpp/src/Context.cpp
    ${STELLERI_3RDPARTY}/libyang-cpp/src/DataNode.cpp
    ${STELLERI_3RDPARTY}/libyang-cpp/src/Enum.cpp
    ${STELLERI_3RDPARTY}/libyang-cpp/src/Module.cpp
    ${STELLERI_3RDPARTY}/libyang-cpp/src/Regex.cpp
    ${STELLERI_3RDPARTY}/libyang-cpp/src/SchemaNode.cpp
    ${STELLERI_3RDPARTY}/libyang-cpp/src/Set.cpp
    ${STELLERI_3RDPARTY}/libyang-cpp/src/Type.cpp
    ${STELLERI_3RDPARTY}/libyang-cpp/src/Utils.cpp
    ${STELLERI_3RDPARTY}/libyang-cpp/src/utils/exception.cpp
    ${STELLERI_3RDPARTY}/libyang-cpp/src/utils/newPath.cpp
    ${STELLERI_3RDPARTY}/libyang-cpp/src/utils/ref_count.cpp
)
target_include_directories(yang-cpp
    PUBLIC ${STELLERI_LIBYANG_CPP_INCLUDES}
    PRIVATE ${STELLERI_3RDPARTY}/libyang-cpp/src
)
target_link_libraries(yang-cpp PUBLIC yang)
generate_export_header(yang-cpp
    BASE_NAME libyang_cpp
    EXPORT_FILE_NAME ${STELLERI_LIBYANG_CPP_GENERATED}/libyang-cpp/export.h
)

# ---------------------------------------------------------------------------
# libnetconf2-cpp
# ---------------------------------------------------------------------------
add_library(netconf2-cpp STATIC
    ${STELLERI_3RDPARTY}/libnetconf2-cpp/src/netconf-client.cpp
)
target_include_directories(netconf2-cpp
    PUBLIC ${STELLERI_3RDPARTY}/libnetconf2-cpp/include
    PRIVATE
        ${STELLERI_3RDPARTY}/libnetconf2-cpp/src
        ${STELLERI_LIBNETCONF2_INCLUDES}
)
target_link_libraries(netconf2-cpp
    PUBLIC yang-cpp
    PRIVATE netconf2 yang
)

# ---------------------------------------------------------------------------
# Third-party build hygiene
# ---------------------------------------------------------------------------
set_target_properties(yang-cpp netconf2-cpp PROPERTIES
    SYSTEM TRUE
    CXX_CLANG_TIDY ""
)

# ---------------------------------------------------------------------------
# libevent (the lldpd daemon event loop)
# ---------------------------------------------------------------------------
set(EVENT__DISABLE_OPENSSL ON CACHE BOOL "" FORCE)
set(EVENT__DISABLE_BENCHMARK ON CACHE BOOL "" FORCE)
set(EVENT__DISABLE_TESTS ON CACHE BOOL "" FORCE)
set(EVENT__DISABLE_REGRESS ON CACHE BOOL "" FORCE)
set(EVENT__DISABLE_SAMPLES ON CACHE BOOL "" FORCE)
add_subdirectory(${STELLERI_3RDPARTY}/libevent ${CMAKE_BINARY_DIR}/3rdparty/libevent EXCLUDE_FROM_ALL)
unset(EVENT__DISABLE_OPENSSL)
unset(EVENT__DISABLE_BENCHMARK)
unset(EVENT__DISABLE_TESTS)
unset(EVENT__DISABLE_REGRESS)
unset(EVENT__DISABLE_SAMPLES)

# ---------------------------------------------------------------------------
# lldpd
# ---------------------------------------------------------------------------
include(${PROJECT_SOURCE_DIR}/cmake/Lldpd.cmake)
