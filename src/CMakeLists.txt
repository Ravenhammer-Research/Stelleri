# Target layout (all targets are built unconditionally; the kernel and
# plugin targets use FreeBSD APIs, so there is no non-FreeBSD build):
#   stelleri-core    datastore, NACM, schema context/mount, yang-library
#   stelleri-kernel  FreeBSD kernel wrappers (ioctl/PF_ROUTE/ipfw/lldpd ctl)
#   stelleri-plugins YANG-to-kernel providers (interfaces/routing/firewall/LLDP)
#   stelleri-netconf NETCONF server, sessions/subscriptions, notifications
#                    (wraps libnetconf2's C server API; its private include
#                    path exposes session_p.h for the DTLS-over-SCTP delta)
#   stelleri-client  client session + LLDP discovery (shrike/CPython)
#   stellerid        the daemon
# Sessions and subscriptions live in netconf/, not core/.

add_library(stelleri-core STATIC
    core/Datastore.cpp
    core/ModInfo.cpp
    core/Nacm.cpp
    core/SchemaContext.cpp
    core/YangLibrary.cpp
    core/SchemaMount.cpp
)
target_include_directories(stelleri-core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(stelleri-core PUBLIC yang-cpp netconf2-cpp yang netconf2)
target_compile_options(stelleri-core PRIVATE -Wall -Wextra -Wpedantic)

add_library(stelleri-kernel STATIC
    kernel/Interface.cpp
    kernel/Ipfw.cpp
    kernel/Lldpd.cpp
    kernel/Neighbor.cpp
    kernel/Route.cpp
)
target_include_directories(stelleri-kernel PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(stelleri-kernel PUBLIC stelleri-core PRIVATE lldpctl)
target_compile_options(stelleri-kernel PRIVATE -Wall -Wextra -Wpedantic)

add_library(stelleri-plugins STATIC
    plugins/FirewallPlugin.cpp
    plugins/InterfacesPlugin.cpp
    plugins/LldpPlugin.cpp
    plugins/RoutingPlugin.cpp
)
target_include_directories(stelleri-plugins PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(stelleri-plugins PUBLIC stelleri-kernel)
target_compile_options(stelleri-plugins PRIVATE -Wall -Wextra -Wpedantic)

add_library(stelleri-netconf STATIC
    netconf/ConfigChange.cpp
    netconf/Filter.cpp
    netconf/NotificationLog.cpp
    netconf/Notifications.cpp
    netconf/Server.cpp
)
target_include_directories(stelleri-netconf
    PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}
    PRIVATE ${STELLERI_LIBNETCONF2_INCLUDES}
)
target_link_libraries(stelleri-netconf PUBLIC stelleri-core PRIVATE netconf2 yang)
target_compile_options(stelleri-netconf PRIVATE -Wall -Wextra -Wpedantic)

add_library(stelleri-client STATIC
    client/Lldp.cpp
    client/Netconf.cpp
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
