# Services category: vendored daemons stellerid configures over
# control sockets (chrony/unbound/gpsd/lldpd/wpa_supplicant/hostapd).
# Each is enabled on demand only, never by default: a build that
# only needs the datastore/NETCONF/client does not compile or
# install any daemon. Enabling one builds the vendored daemon from
# 3rdparty/ (CMake only, no vendored build scripts) and installs
# its Sparverius unit plus static bootstrap config; stellerid
# still manages no daemon config files, socket configuration only.
#
#   -DSTELLERI_SERVICE_CHRONY=ON          chronyd + chronyc
#   -DSTELLERI_SERVICE_UNBOUND=ON         unbound + unbound-control
#   -DSTELLERI_SERVICE_GPSD=ON            gpsd
#   -DSTELLERI_SERVICE_LLDPD=ON           lldpd + lldpcli
#                                         (liblldpctl always builds:
#                                         client LLDP discovery and
#                                         the kernel wrapper link it)
#   -DSTELLERI_SERVICE_WPA_SUPPLICANT=ON  wpa_supplicant + hostapd
option(STELLERI_SERVICE_CHRONY "Build the vendored chrony service (chronyd)" OFF)
option(STELLERI_SERVICE_UNBOUND "Build the vendored unbound service" OFF)
option(STELLERI_SERVICE_GPSD "Build the vendored gpsd service" OFF)
option(STELLERI_SERVICE_LLDPD "Build the vendored lldpd service" OFF)
option(STELLERI_SERVICE_WPA_SUPPLICANT
    "Build the vendored wpa_supplicant/hostapd services" OFF)
