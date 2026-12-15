# Vendored dependency wiring.
#
# The four dependencies are git subtrees under 3rdparty/. Upstream ships the
# C++ bindings as separate projects which locate the C libraries through
# pkg-config. Inside a single CMake tree there are no installed .pc files yet,
# so we build the C++ bindings as first-party targets here, linking directly to
# the in-tree C targets. No vendored file is modified.

set(STELLERI_3RDPARTY ${CMAKE_SOURCE_DIR}/3rdparty)

# ---------------------------------------------------------------------------
# libyang (C)
# ---------------------------------------------------------------------------
set(ENABLE_TESTS OFF)
set(ENABLE_VALGRIND_TESTS OFF)
set(ENABLE_TOOLS OFF)
set(ENABLE_COMMON_TARGETS OFF)
set(BUILD_SHARED_LIBS OFF)
# libyang links libcbor and libxxhash when they are installed. Stelleri does
# not use either and the binaries should not depend on ports libraries (the
# static xxhash archive is also not PIC), so the lookups are disabled.
set(CMAKE_DISABLE_FIND_PACKAGE_CBOR ON)
set(CMAKE_DISABLE_FIND_PACKAGE_XXHash ON)
add_subdirectory(${STELLERI_3RDPARTY}/libyang ${CMAKE_BINARY_DIR}/3rdparty/libyang EXCLUDE_FROM_ALL)
unset(CMAKE_DISABLE_FIND_PACKAGE_CBOR)
unset(CMAKE_DISABLE_FIND_PACKAGE_XXHash)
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
    ${CMAKE_BINARY_DIR}/3rdparty/libyang/libyang
    ${STELLERI_3RDPARTY}/libyang/src
)

# ---------------------------------------------------------------------------
# libnetconf2 (C)
# ---------------------------------------------------------------------------
# Satisfy FindLibYANG with the in-tree target instead of the system library.
set(LIBYANG_LIBRARIES yang)
set(LIBYANG_INCLUDE_DIRS ${STELLERI_LIBYANG_INCLUDES})
set(LIBYANG_FOUND TRUE)

set(ENABLE_TESTS OFF)
set(ENABLE_VALGRIND_TESTS OFF)
set(ENABLE_EXAMPLES OFF)
set(ENABLE_COMMON_TARGETS OFF)
set(ENABLE_PAM OFF)
# NETCONF over SSH/TLS is not used: sessions come in over the UNIX socket
# (and other transports are added to libnetconf2 itself). This also removes
# the libssh and libcurl dependencies.
set(ENABLE_SSH_TLS OFF)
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
unset(ENABLE_SSH_TLS)
unset(LIBYANG_LIBRARIES)
unset(LIBYANG_INCLUDE_DIRS)
unset(LIBYANG_FOUND)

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
# lldpd
# ---------------------------------------------------------------------------
include(${PROJECT_SOURCE_DIR}/cmake/Lldpd.cmake)
