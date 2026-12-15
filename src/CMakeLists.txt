add_library(netrepo-core STATIC
    core/Datastore.cpp
    core/ModInfo.cpp
    core/Nacm.cpp
    core/SchemaContext.cpp
    core/YangLibrary.cpp
    core/SchemaMount.cpp
)
target_include_directories(netrepo-core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(netrepo-core PUBLIC yang-cpp netconf2-cpp yang netconf2)
target_compile_options(netrepo-core PRIVATE -Wall -Wextra -Wpedantic)

add_library(netrepo-kernel STATIC
    kernel/Interface.cpp
    kernel/Ipfw.cpp
    kernel/Neighbor.cpp
    kernel/Route.cpp
)
target_include_directories(netrepo-kernel PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(netrepo-kernel PUBLIC netrepo-core)
target_compile_options(netrepo-kernel PRIVATE -Wall -Wextra -Wpedantic)

add_library(netrepo-plugins STATIC
    plugins/FirewallPlugin.cpp
    plugins/InterfacesPlugin.cpp
    plugins/RoutingPlugin.cpp
)
target_include_directories(netrepo-plugins PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(netrepo-plugins PUBLIC netrepo-kernel)
target_compile_options(netrepo-plugins PRIVATE -Wall -Wextra -Wpedantic)

add_library(netrepo-netconf STATIC
    netconf/ConfigChange.cpp
    netconf/Filter.cpp
    netconf/NotificationLog.cpp
    netconf/Notifications.cpp
    netconf/Server.cpp
)
target_include_directories(netrepo-netconf
    PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}
    PRIVATE ${NETREPO_LIBNETCONF2_INCLUDES}
)
target_link_libraries(netrepo-netconf PUBLIC netrepo-core PRIVATE netconf2 yang)
target_compile_options(netrepo-netconf PRIVATE -Wall -Wextra -Wpedantic)

add_executable(netrepod daemon/main.cpp)
target_link_libraries(netrepod PRIVATE netrepo-netconf netrepo-plugins)
target_compile_definitions(netrepod PRIVATE
    NETREPO_DEFAULT_YANG_DIR="${CMAKE_INSTALL_FULL_DATADIR}/netrepo/yang"
    NETREPO_SOURCE_YANG_DIR="${CMAKE_SOURCE_DIR}/yang"
)

install(TARGETS netrepod RUNTIME DESTINATION ${CMAKE_INSTALL_SBINDIR})
