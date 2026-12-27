# ---------------------------------------------------------------------------
# wpa_supplicant / hostapd (hostap) - wireless daemons
# ---------------------------------------------------------------------------
# stelleri talks to wpa_supplicant and hostapd over their
# control sockets (src/kernel/Wireless.cpp); it never shells out
# to wpa_cli/hostapd_cli and never execs either daemon
# (AGENTS.md bans exec*/posix_spawn). Launch/restart owner is
# the service manager (sparverius), exactly as for lldpd
# (cmake/units/lldpd.service.in). No daemon configuration file
# is generated or managed (Paige: no config-file management):
# both daemons start from the static bootstrap configs
# installed below (cmake/bootstrap/wpa-supplicant-bootstrap.conf.in,
# cmake/bootstrap/hostapd-bootstrap.conf.in -- ctrl_interface only,
# hostapd start_disabled=1 so its bootstrap SSID never
# beacons), and stellerid applies all desired state over the
# control sockets: SET blob (EAP credential PEM; hostap has
# no SET_BLOB command, blob is a SET variable) +
# ADD_NETWORK/SET_NETWORK for wpa_supplicant, DISABLE + SET +
# ENABLE for hostapd (its SET parser is its config-file
# parser, but SET alone does not re-run interface setup;
# RELOAD is never used, it would revert runtime SETs to the
# bootstrap file). The association path is therefore: commit
# -> control socket -> daemon already running from bootstrap
# under the sparverius unit template (below); stellerid only
# ever connects. Multi-BSS is several hostap VAPs cloned from
# one parent radio, one hostapd process each.
#
# Vendoring status (assessed 2026-12-27): hostap is NOT vendored
# into 3rdparty/hostap, and it was not staged by this change:
# the working snapshot this was assessed in is not a git
# checkout and 3rdparty/ was outside the change scope, so there
# was nowhere a subtree import could honestly be made. The
# pinned 2.11 release tarballs were fetched and verified
# (wpa_supplicant-2.11.tar.gz 3841433 bytes, 933 files, sha256
# 912ea06f...; hostapd-2.11.tar.gz 2708343 bytes, 691 files,
# sha256 2b3facb6...), but they are split per-daemon subsets
# (19 MB / 14 MB extracted, overlapping src/), not the unified
# hostap tree; the needed parts of the unified tree are
# wpa_supplicant/ + hostapd/ + src/, which those two subsets
# bound at 1624 files / 6548776 compressed bytes / ~33 MB
# extracted with the src/ overlap counted twice. An exact
# unified-tree count could not be obtained from here: the w1.fi
# cgit tree was access-blocked and the GitHub mirror carries no
# tags to pin hostap_2_11 against, so no exact number is
# claimed. AGENTS.md requires 3rdparty/ dependencies to be git
# subtree imports of pinned tags so they can be updated with
# `git subtree pull`; extracting tarballs into 3rdparty/hostap
# would be a hand-vendored non-subtree no subtree pull can
# update.
#
# GitLab API push practicality (checked 2026-12-27): the
# Commits API can create one commit with many file actions,
# but ~1600 actions / ~33 MB of content (~44 MB base64 in JSON)
# is one giant request against documented limits (requests over
# 20 MB rate-limited, default request cap 300 MB, instance push
# limits vary), risks timeouts, and -- decisively -- produces a
# plain commit with no subtree merge metadata, so
# `git subtree pull` still cannot update it. It is not a
# subtree import mechanism. The import remains a local git
# operation in a real checkout, then a normal push:
#
#   git subtree add --prefix=3rdparty/hostap \
#       https://git.w1.fi/hostap.git hostap_2_11 --squash
#
# Until that lands, -DSTELLERI_BUILD_WPA_SUPPLICANT=ON /
# -DSTELLERI_BUILD_HOSTAPD=ON build the pinned release tarballs
# via ExternalProject (hash-verified download into the build
# tree, nothing vendored), and switch to the subtree
# automatically when a complete 3rdparty/hostap exists (both
# daemon Makefiles plus src/; an incomplete tree is a configure
# error naming what is missing, not a silent tarball fallback
# that would mask a broken import). Neither option is required
# to build stellerid; the control-socket client works with a
# system wpa_supplicant/hostapd meanwhile.
#
# lib80211 (regdomain database for regdomain/country SET in
# src/kernel/Wireless.cpp) is linked in src/CMakeLists.txt.

set(STELLERI_HOSTAP_VERSION "2.11" CACHE STRING
    "Pinned hostap release for the ExternalProject build")
set(STELLERI_WPA_SUPPLICANT_SHA256
    "912ea06f74e30a8e36fbb68064d6cdff218d8d591db0fc5d75dee6c81ac7fc0a")
set(STELLERI_HOSTAPD_SHA256
    "2b3facb632fd4f65e32f4bf82a76b4b72c501f995a4f62e330219fe7aed1747a")

set(STELLERI_WPA_SUPPLICANT_PATH "" CACHE FILEPATH
    "Prebuilt wpa_supplicant binary to install alongside stellerid (empty: none)")
option(STELLERI_BUILD_WPA_SUPPLICANT
    "Build wpa_supplicant (3rdparty/hostap subtree if present, else pinned release tarball)"
    OFF)
option(STELLERI_BUILD_HOSTAPD
    "Build hostapd the same way (hostap VAPs are cloned by stelleri and configured over the control socket)"
    OFF)

# lib80211 linked in src/CMakeLists.txt (stelleri-kernel).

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

# .config for the BSD driver build. Feature set matches what
# stelleri-wireless can configure: EAP PEAP/TTLS/TLS/PWD/FAST/
# SIM/AKA(+prime, needs PC/SC at runtime), SAE/OWE, PMF, FT, FILS,
# WPS, DPP, IBSS RSN and mesh. CONFIG_NO_CONFIG_BLOBS must stay
# unset: EAP credential PEM reaches wpa_supplicant as SET blob
# configuration blobs, never as files. CONFIG_PCSC is left off: it needs
# pcsc-lite headers/libs that a base FreeBSD install may not have;
# enable it in a local build for real SIM/USIM cards.
set(_hostap_wpa_config
    "CONFIG_DRIVER_BSD=y\n"
    "CONFIG_CTRL_IFACE=y\n"
    "CONFIG_EAP_PEAP=y\n"
    "CONFIG_EAP_TTLS=y\n"
    "CONFIG_EAP_TLS=y\n"
    "CONFIG_EAP_PWD=y\n"
    "CONFIG_EAP_FAST=y\n"
    "CONFIG_EAP_SIM=y\n"
    "CONFIG_EAP_AKA=y\n"
    "CONFIG_EAP_AKA_PRIME=y\n"
    "CONFIG_EAP_MSCHAPV2=y\n"
    "CONFIG_SAE=y\n"
    "CONFIG_OWE=y\n"
    "CONFIG_IEEE80211W=y\n"
    "CONFIG_IEEE80211R=y\n"
    "CONFIG_FILS=y\n"
    "CONFIG_WPS=y\n"
    "CONFIG_DPP=y\n"
    "CONFIG_DPP2=y\n"
    "CONFIG_IBSS_RSN=y\n"
    "CONFIG_MESH=y\n"
    "CONFIG_BGSCAN_SIMPLE=y\n"
    "CONFIG_TLS=openssl\n"
    "CFLAGS += -I/usr/local/include\n"
    "LIBS += -L/usr/local/lib\n")
# hostapd feature set matches stelleri-wireless hostap: FT
# (IEEE80211R), FILS, DPP, SAE/OWE/PMF, WPS, and the integrated
# EAP server methods (eap_server=1) alongside RADIUS.
set(_hostap_hostapd_config
    "CONFIG_DRIVER_BSD=y\n"
    "CONFIG_IEEE80211W=y\n"
    "CONFIG_IEEE80211R=y\n"
    "CONFIG_FILS=y\n"
    "CONFIG_SAE=y\n"
    "CONFIG_OWE=y\n"
    "CONFIG_WPS=y\n"
    "CONFIG_DPP=y\n"
    "CONFIG_DPP2=y\n"
    "CONFIG_EAP_TLS=y\n"
    "CONFIG_EAP_PEAP=y\n"
    "CONFIG_EAP_TTLS=y\n"
    "CONFIG_EAP_FAST=y\n"
    "CONFIG_EAP_PWD=y\n"
    "CONFIG_EAP_SIM=y\n"
    "CONFIG_EAP_AKA=y\n"
    "CONFIG_TLS=openssl\n"
    "CFLAGS += -I/usr/local/include\n"
    "LIBS += -L/usr/local/lib\n")

# Build one hostap daemon (<name> = wpa_supplicant|hostapd) from
# the subtree when present, else the pinned release tarball.
# Upstream is Makefile + .config driven and builds in-tree, so
# the source is copied into the build tree first; the vendored
# tree is never edited.
function(stelleri_build_hostap_daemon name config_text sha256)
    set(_subtree ${CMAKE_SOURCE_DIR}/3rdparty/hostap)
    set(_build ${CMAKE_BINARY_DIR}/${name}-build)
    file(WRITE ${CMAKE_BINARY_DIR}/${name}.config ${config_text})
    include(ExternalProject)
    if(EXISTS ${_subtree})
        foreach(_required wpa_supplicant/Makefile hostapd/Makefile src)
            if(NOT EXISTS ${_subtree}/${_required})
                message(FATAL_ERROR
                    "3rdparty/hostap exists but ${_required} is "
                    "missing: incomplete hostap subtree import "
                    "(expected git subtree add --prefix="
                    "3rdparty/hostap https://git.w1.fi/hostap.git "
                    "hostap_2_11 --squash); refusing to fall back "
                    "to the tarball and mask it")
            endif()
        endforeach()
    endif()
    if(EXISTS ${_subtree}/${name}/Makefile)
        ExternalProject_Add(${name}-external
            SOURCE_DIR ${_subtree}
            CONFIGURE_COMMAND ${CMAKE_COMMAND} -E copy_directory
                ${_subtree} ${_build}
            COMMAND ${CMAKE_COMMAND} -E copy
                ${CMAKE_BINARY_DIR}/${name}.config
                ${_build}/${name}/.config
            BUILD_COMMAND ${CMAKE_MAKE_PROGRAM} -C ${_build}/${name} ${name}
            INSTALL_COMMAND ${CMAKE_COMMAND} -E copy
                ${_build}/${name}/${name} ${CMAKE_BINARY_DIR}/${name}
            BUILD_BYPRODUCTS ${CMAKE_BINARY_DIR}/${name})
        message(STATUS "${name}: building from 3rdparty/hostap subtree")
    else()
        ExternalProject_Add(${name}-external
            URL https://w1.fi/releases/${name}-${STELLERI_HOSTAP_VERSION}.tar.gz
            URL_HASH SHA256=${sha256}
            DOWNLOAD_EXTRACT_TIMESTAMP TRUE
            CONFIGURE_COMMAND ${CMAKE_COMMAND} -E copy
                ${CMAKE_BINARY_DIR}/${name}.config
                <SOURCE_DIR>/${name}/.config
            BUILD_COMMAND ${CMAKE_MAKE_PROGRAM} -C <SOURCE_DIR>/${name}
                ${name}
            INSTALL_COMMAND ${CMAKE_COMMAND} -E copy
                <SOURCE_DIR>/${name}/${name} ${CMAKE_BINARY_DIR}/${name}
            BUILD_BYPRODUCTS ${CMAKE_BINARY_DIR}/${name})
        message(STATUS
            "${name}: building pinned ${STELLERI_HOSTAP_VERSION} "
            "release tarball (hostap not vendored as subtree yet)")
    endif()
    install(PROGRAMS ${CMAKE_BINARY_DIR}/${name}
        DESTINATION ${CMAKE_INSTALL_SBINDIR})
endfunction()

if(STELLERI_BUILD_WPA_SUPPLICANT)
    stelleri_build_hostap_daemon(wpa_supplicant "${_hostap_wpa_config}"
        ${STELLERI_WPA_SUPPLICANT_SHA256})
endif()
if(STELLERI_BUILD_HOSTAPD)
    stelleri_build_hostap_daemon(hostapd "${_hostap_hostapd_config}"
        ${STELLERI_HOSTAPD_SHA256})
endif()

# Static bootstrap configs (ctrl_interface only; hostapd
# start_disabled=1). Installed unconditionally: a system
# wpa_supplicant/hostapd needs them just as much as a built
# one, and stellerid never writes daemon config itself.
configure_file(${CMAKE_SOURCE_DIR}/cmake/bootstrap/wpa-supplicant-bootstrap.conf.in
    ${CMAKE_BINARY_DIR}/wpa-supplicant-bootstrap.conf @ONLY)
install(FILES ${CMAKE_BINARY_DIR}/wpa-supplicant-bootstrap.conf
    DESTINATION ${CMAKE_INSTALL_SYSCONFDIR}/stelleri)
configure_file(${CMAKE_SOURCE_DIR}/cmake/bootstrap/hostapd-bootstrap.conf.in
    ${CMAKE_BINARY_DIR}/hostapd-bootstrap.conf @ONLY)
install(FILES ${CMAKE_BINARY_DIR}/hostapd-bootstrap.conf
    DESTINATION ${CMAKE_INSTALL_SYSCONFDIR}/stelleri)

# Sparverius service unit templates for the per-interface
# supplicant and hostapd. The interface name is substituted by
# the service manager / operator (wlan0 default); both units
# point at the shared static bootstrap config above.
configure_file(${CMAKE_SOURCE_DIR}/cmake/units/wpa-supplicant.service.in
    ${CMAKE_BINARY_DIR}/wpa-supplicant.service @ONLY)
install(FILES ${CMAKE_BINARY_DIR}/wpa-supplicant.service
    DESTINATION ${STELLERI_UNITDIR})
configure_file(${CMAKE_SOURCE_DIR}/cmake/units/hostapd.service.in
    ${CMAKE_BINARY_DIR}/hostapd.service @ONLY)
install(FILES ${CMAKE_BINARY_DIR}/hostapd.service
    DESTINATION ${STELLERI_UNITDIR})
