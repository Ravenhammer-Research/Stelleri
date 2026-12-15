include(CTest)

if(NOT BUILD_TESTING)
    return()
endif()

find_package(GTest REQUIRED)

add_executable(netrepo-tests
    core/DatastoreTest.cpp
    core/ExamplesTest.cpp
    core/ModInfoTest.cpp
    core/NacmTest.cpp
    core/SchemaMountOperationalTest.cpp
    core/SchemaMountTest.cpp
    core/YangLibraryTest.cpp
    kernel/InterfaceTest.cpp
    kernel/IpfwTest.cpp
    kernel/RouteTest.cpp
    netconf/ConfigChangeTest.cpp
    netconf/FilterTest.cpp
    netconf/NetconfE2ETest.cpp
    netconf/NetconfMountE2ETest.cpp
    netconf/NotificationLogTest.cpp
    netconf/NotificationsTest.cpp
    plugins/InterfacesPluginTest.cpp
    plugins/NetworkInstanceTest.cpp
    plugins/RoutingPluginTest.cpp
)
target_link_libraries(netrepo-tests PRIVATE netrepo-plugins netrepo-netconf GTest::gtest_main)
target_include_directories(netrepo-tests PRIVATE ${NETREPO_LIBNETCONF2_INCLUDES})
target_compile_definitions(netrepo-tests PRIVATE
    NETREPO_YANG_DIR="${CMAKE_SOURCE_DIR}/yang"
    NETREPO_EXAMPLES_DIR="${CMAKE_SOURCE_DIR}/examples"
)

include(GoogleTest)
gtest_discover_tests(netrepo-tests)

add_executable(netrepo-privileged-tests
    privileged/FirewallPluginTest.cpp
    privileged/InterfacesPluginTest.cpp
    privileged/KernelTest.cpp
    privileged/RoutingPluginTest.cpp
)
target_link_libraries(netrepo-privileged-tests PRIVATE netrepo-plugins GTest::gtest_main)
target_compile_definitions(netrepo-privileged-tests PRIVATE
    NETREPO_YANG_DIR="${CMAKE_SOURCE_DIR}/yang"
    NETREPO_EXAMPLES_DIR="${CMAKE_SOURCE_DIR}/examples"
)
gtest_discover_tests(netrepo-privileged-tests)
