# ---------------------------------------------------------------------------
# wpa_supplicant (hostap) - station-mode supplicant daemon
# ---------------------------------------------------------------------------
# stelleri talks to wpa_supplicant over its control socket
# (src/kernel/Wireless.cpp); it never shells out to wpa_cli. The
# supplicant itself is a daemon stelleri does not start yet.
#
# Vendoring status: hostap is NOT in 3rdparty/ yet. It cannot be
# subtree-imported from the agent workspace that wrote the wireless
# support (no git credentials for the stelleri repository there), and
# vendoring the tree through an API push was explicitly not done.
# Upstream is clonable (https://git.w1.fi/hostap.git); the import is:
#
#   git subtree add --prefix=3rdparty/hostap \
#       https://git.w1.fi/hostap.git <tag> --squash
#
# with <tag> a pinned hostap release (e.g. hostap_2_11), matching the
# pinned-tag convention of the other subtrees. Until that lands, the
# control-socket client works with a system wpa_supplicant (FreeBSD
# base /usr/sbin/wpa_supplicant or the ports build) run with
# ctrl_interface=/var/run/wpa_supplicant.
#
# Two ways to ship a binary alongside stellerid meanwhile:
#   -DSTELLERI_WPA_SUPPLICANT_PATH=/path/to/wpa_supplicant
#       install that prebuilt binary as <prefix>/sbin/wpa_supplicant
#   -DSTELLERI_BUILD_WPA_SUPPLICANT=ON   (needs 3rdparty/hostap)
#       build wpa_supplicant from the vendored tree with the BSD
#       driver and control interface, install it the same way.
# Neither is required to build stellerid.

set(STELLERI_WPA_SUPPLICANT_PATH "" CACHE FILEPATH
    "Prebuilt wpa_supplicant binary to install alongside stellerid (empty: none)")
option(STELLERI_BUILD_WPA_SUPPLICANT
    "Build wpa_supplicant from 3rdparty/hostap (git subtree, not yet imported)"
    OFF)

if(STELLERI_WPA_SUPPLICANT_PATH)
    if(NOT EXISTS "${STELLERI_WPA_SUPPLICANT_PATH}")
        message(FATAL_ERROR
            "STELLERI_WPA_SUPPLICANT_PATH=${STELLERI_WPA_SUPPLICANT_PATH} does not exist")
    endif()
    install(PROGRAMS "${STELLERI_WPA_SUPPLICANT_PATH}"
        DESTINATION ${CMAKE_INSTALL_SBINDIR}
        RENAME wpa_supplicant)
    message(STATUS
        "wpa_supplicant: installing ${STELLERI_WPA_SUPPLICANT_PATH}")
endif()

if(STELLERI_BUILD_WPA_SUPPLICANT)
    set(_hostap_dir ${CMAKE_SOURCE_DIR}/3rdparty/hostap)
    if(NOT EXISTS ${_hostap_dir}/wpa_supplicant/Makefile)
        message(FATAL_ERROR
            "STELLERI_BUILD_WPA_SUPPLICANT=ON but 3rdparty/hostap is not "
            "imported yet. Import it first:\n"
            "  git subtree add --prefix=3rdparty/hostap "
            "https://git.w1.fi/hostap.git <tag> --squash\n"
            "or point STELLERI_WPA_SUPPLICANT_PATH at a system "
            "wpa_supplicant binary.")
    endif()
    # Upstream is Makefile + .config driven, like lldpd is autotools:
    # generate the config in the build tree (never edit the vendored
    # tree) and build out of a copied source dir, because the
    # upstream Makefile builds in-tree.
    set(_wpa_build ${CMAKE_BINARY_DIR}/wpa-supplicant-build)
    file(WRITE ${CMAKE_BINARY_DIR}/wpa-supplicant.config
        "CONFIG_DRIVER_BSD=y\n"
        "CONFIG_CTRL_IFACE=y\n"
        "CONFIG_EAP_PEAP=y\n"
        "CONFIG_EAP_TTLS=y\n"
        "CONFIG_EAP_TLS=y\n"
        "CONFIG_EAP_PWD=y\n"
        "CONFIG_EAP_MSCHAPV2=y\n"
        "CONFIG_SAE=y\n"
        "CONFIG_OWE=y\n"
        "CONFIG_IEEE80211W=y\n"
        "CONFIG_TLS=openssl\n"
        "CFLAGS += -I/usr/local/include\n"
        "LIBS += -L/usr/local/lib\n")
    include(ExternalProject)
    ExternalProject_Add(wpa-supplicant
        SOURCE_DIR ${_hostap_dir}
        CONFIGURE_COMMAND ${CMAKE_COMMAND} -E copy_directory
            ${_hostap_dir} ${_wpa_build}
        COMMAND ${CMAKE_COMMAND} -E copy
            ${CMAKE_BINARY_DIR}/wpa-supplicant.config
            ${_wpa_build}/wpa_supplicant/.config
        BUILD_COMMAND ${CMAKE_MAKE_PROGRAM} -C ${_wpa_build}/wpa_supplicant
            wpa_supplicant
        INSTALL_COMMAND ${CMAKE_COMMAND} -E copy
            ${_wpa_build}/wpa_supplicant/wpa_supplicant
            ${CMAKE_BINARY_DIR}/wpa_supplicant
        BUILD_BYPRODUCTS ${CMAKE_BINARY_DIR}/wpa_supplicant)
    install(PROGRAMS ${CMAKE_BINARY_DIR}/wpa_supplicant
        DESTINATION ${CMAKE_INSTALL_SBINDIR})
    message(STATUS "wpa_supplicant: building from 3rdparty/hostap")
endif()
