# Target layout (all targets are built unconditionally; the kernel and
# plugin targets use FreeBSD APIs, so there is no non-FreeBSD build):
#   stelleri-core    datastore, NACM, schema context/mount, yang-library, logger
#   stelleri-kernel  FreeBSD kernel wrappers (ioctl/PF_ROUTE/ipfw/lldpd ctl,
#                    net80211 ioctls + wpa_supplicant control socket)
#   stelleri-plugins YANG-to-kernel providers (system/hardware/interfaces/routing/firewall/LLDP)
#   stelleri-netconf NETCONF server, sessions/subscriptions, notifications
#                    (wraps libnetconf2's C server API; its private include
#                    path exposes session_p.h for the DTLS-over-SCTP delta)
#   stelleri-client  NETCONF client session + LLDP instance discovery
#                    (shrike/CPython); NETCONF only except discovery,
#                    which queries the local lldpd (client/Lldp.cpp;
#                    its sole lldpctl link); never links kernel wrappers
#   stellerid        the daemon
# Sessions and subscriptions live in netconf/, not core/.

# Optional wpa_supplicant binary (system path or, once the hostap
# subtree lands, the vendored build); the control-socket client in
# kernel/Wireless.cpp works with any wpa_supplicant meanwhile.
# Services category (cmake/Services.cmake): vendored daemons are
# enabled on demand only, never by default. stellerid configures
# them over their control sockets only; it manages no config files.
if(STELLERI_SERVICE_WPA_SUPPLICANT)
    include(${CMAKE_SOURCE_DIR}/cmake/WpaSupplicant.cmake)
endif()
if(STELLERI_SERVICE_CHRONY)
    include(${CMAKE_SOURCE_DIR}/cmake/Chrony.cmake)
endif()
if(STELLERI_SERVICE_UNBOUND)
    include(${CMAKE_SOURCE_DIR}/cmake/Unbound.cmake)
endif()
if(STELLERI_SERVICE_GPSD)
    include(${CMAKE_SOURCE_DIR}/cmake/Gpsd.cmake)
endif()

add_library(stelleri-core STATIC
    core/Datastore.cpp
    core/Log.cpp
    core/ModInfo.cpp
    core/Nacm.cpp
    core/SchemaContext.cpp
    core/YangLibrary.cpp
    core/SchemaMount.cpp
)
# SchemaContext.cpp loads libnetconf2's server-configuration module set.
target_include_directories(stelleri-core
    PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}
    PRIVATE ${STELLERI_LIBNETCONF2_INCLUDES}
)
target_link_libraries(stelleri-core PUBLIC yang-cpp netconf2-cpp yang netconf2)
target_compile_options(stelleri-core PRIVATE -Wall -Wextra -Wpedantic)

add_library(stelleri-kernel STATIC
    kernel/Hardware.cpp
    kernel/Interface.cpp
    kernel/Module.cpp
    kernel/Ipfw.cpp
    kernel/Lldpd.cpp
    kernel/Neighbor.cpp
    kernel/Netgraph.cpp
    kernel/Route.cpp
    kernel/Sparverius.cpp
    kernel/System.cpp
    kernel/Jail.cpp
    kernel/Wireless.cpp
    kernel/WlanLongTail.cpp
)
target_include_directories(stelleri-kernel PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
# devinfo: libdevinfo device-tree snapshot for kernel/Hardware.cpp.
# nv: libnv nvlist packing for kernel/Interface.cpp (wg, pfsync NV, IFCAP2, ovpn).
# 80211: lib80211 regdata for kernel/Wireless.cpp regdomain/country SET.
target_link_libraries(stelleri-kernel PUBLIC stelleri-core PRIVATE lldpctl devinfo nv 80211)
target_compile_options(stelleri-kernel PRIVATE -Wall -Wextra -Wpedantic)

add_library(stelleri-plugins STATIC
    plugins/FirewallPlugin.cpp
    plugins/HardwarePlugin.cpp
    plugins/InterfacesPlugin.cpp
    plugins/LldpPlugin.cpp
    plugins/NetgraphPlugin.cpp
    plugins/RoutingPlugin.cpp
    plugins/JailPlugin.cpp
    plugins/SystemPlugin.cpp
    plugins/VmPlugin.cpp
    plugins/VnetPlugin.cpp
    plugins/ZfsPlugin.cpp
    plugins/WirelessPlugin.cpp
)
target_include_directories(stelleri-plugins PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(stelleri-plugins PUBLIC stelleri-kernel)
target_compile_options(stelleri-plugins PRIVATE -Wall -Wextra -Wpedantic)

add_library(stelleri-netconf STATIC
    netconf/ConfigChange.cpp
    netconf/Filter.cpp
    netconf/Keystore.cpp
    netconf/NotificationLog.cpp
    netconf/Notifications.cpp
    netconf/Server.cpp
)
target_include_directories(stelleri-netconf
    PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}
    PRIVATE ${STELLERI_LIBNETCONF2_INCLUDES}
)
# stelleri-kernel for the ietf-system set-current-datetime RPC.
# OpenSSL::Crypto for Keystore.cpp (CMS/X509/EVP key material).
find_package(OpenSSL REQUIRED)
target_link_libraries(stelleri-netconf PUBLIC stelleri-core stelleri-kernel PRIVATE netconf2 yang OpenSSL::Crypto pam)
target_compile_options(stelleri-netconf PRIVATE -Wall -Wextra -Wpedantic)

add_library(stelleri-client STATIC
    client/DomainEdit.cpp
    client/Jail.cpp
    client/Vm.cpp
    client/Zfs.cpp
    client/Lldp.cpp
    client/Netgraph.cpp
    client/Netconf.cpp
    client/Vnet.cpp
    client/Wireless.cpp
)
target_include_directories(stelleri-client
    PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}
    PRIVATE ${STELLERI_LIBNETCONF2_INCLUDES}
)
target_link_libraries(stelleri-client PUBLIC stelleri-core PRIVATE lldpctl)
target_compile_options(stelleri-client PRIVATE -Wall -Wextra -Wpedantic)

add_executable(stellerid daemon/main.cpp)
target_link_libraries(stellerid PRIVATE stelleri-netconf stelleri-plugins stelleri-client)
target_compile_definitions(stellerid PRIVATE
    STELLERI_DEFAULT_YANG_DIR="${CMAKE_INSTALL_FULL_DATADIR}/stelleri/yang"
    STELLERI_SOURCE_YANG_DIR="${CMAKE_SOURCE_DIR}/yang"
)

install(TARGETS stellerid RUNTIME DESTINATION ${CMAKE_INSTALL_SBINDIR})
