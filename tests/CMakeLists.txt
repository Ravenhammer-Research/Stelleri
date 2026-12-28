include(CTest)

if(NOT BUILD_TESTING)
    return()
endif()

find_package(GTest REQUIRED)

add_executable(stelleri-tests
    main.cpp
    client/LldpTest.cpp
    client/NetgraphTest.cpp
    client/NetconfClientTest.cpp
    client/JailVmZfsTest.cpp
    client/VnetTest.cpp
    core/DatastoreTest.cpp
    core/ModInfoTest.cpp
    core/NacmTest.cpp
    core/SchemaMountOperationalTest.cpp
    core/SchemaMountTest.cpp
    core/YangLibraryTest.cpp
    kernel/HardwareTest.cpp
    kernel/JailTest.cpp
    kernel/SparveriusTest.cpp
    kernel/InterfaceTest.cpp
    kernel/IpfwTest.cpp
    kernel/NetgraphTest.cpp
    kernel/RouteTest.cpp
    kernel/SystemTest.cpp
    kernel/WirelessTest.cpp
    kernel/WlanLongTailTest.cpp
    netconf/ConfigChangeTest.cpp
    netconf/FilterTest.cpp
    netconf/NetconfE2ETest.cpp
    netconf/NetconfMountE2ETest.cpp
    netconf/NotificationLogTest.cpp
    netconf/NotificationsTest.cpp
    netconf/SctpE2ETest.cpp
    plugins/HardwarePluginTest.cpp
    plugins/JailVmZfsPluginTest.cpp
    plugins/InterfacesPluginTest.cpp
    plugins/LldpPluginTest.cpp
    plugins/NetgraphPluginTest.cpp
    plugins/NetworkInstanceTest.cpp
    plugins/RoutingPluginTest.cpp
    plugins/SystemPluginTest.cpp
    plugins/VnetPluginTest.cpp
    plugins/WirelessPluginTest.cpp
)
target_link_libraries(stelleri-tests PRIVATE stelleri-plugins stelleri-netconf stelleri-client GTest::gtest)
target_include_directories(stelleri-tests PRIVATE ${STELLERI_LIBNETCONF2_INCLUDES})
target_compile_definitions(stelleri-tests PRIVATE
    STELLERI_YANG_DIR="${CMAKE_SOURCE_DIR}/yang"
    STELLERI_TEST_DATA_DIR="${CMAKE_SOURCE_DIR}/tests/data"
)

include(GoogleTest)
gtest_discover_tests(stelleri-tests)

add_executable(stelleri-privileged-tests
    main.cpp
    privileged/FirewallPluginTest.cpp
    privileged/InterfacesPluginTest.cpp
    privileged/KernelTest.cpp
    privileged/NetgraphTest.cpp
    privileged/RoutingPluginTest.cpp
    privileged/VnetPluginTest.cpp
)
target_link_libraries(stelleri-privileged-tests PRIVATE stelleri-plugins GTest::gtest)
target_include_directories(stelleri-privileged-tests PRIVATE ${STELLERI_LIBNETCONF2_INCLUDES})
target_compile_definitions(stelleri-privileged-tests PRIVATE
    STELLERI_YANG_DIR="${CMAKE_SOURCE_DIR}/yang"
)
gtest_discover_tests(stelleri-privileged-tests)

find_package(Python3 COMPONENTS Interpreter)
if(Python3_FOUND)
    add_test(NAME shrike-tests
        COMMAND ${Python3_EXECUTABLE} -m unittest discover -s ${CMAKE_SOURCE_DIR}/addons/shrike/tests -p "test_*.py"
    )
    set_tests_properties(shrike-tests PROPERTIES
        ENVIRONMENT "PYTHONPATH=${CMAKE_SOURCE_DIR}/addons/shrike"
    )
    # CPython bindings tests: only meaningful when the stelleri_python
    # module target was built (addons/cpython is added after tests/ in
    # the top-level CMakeLists, so check the option and Python here;
    # the module lands in ${CMAKE_BINARY_DIR}/addons/cpython).
    if(STELLERI_BUILD_PYTHON)
        add_test(NAME cpython-tests
            COMMAND ${Python3_EXECUTABLE} -m unittest discover -s ${CMAKE_SOURCE_DIR}/addons/cpython/tests -p "test_*.py"
        )
        set_tests_properties(cpython-tests PROPERTIES
            ENVIRONMENT "PYTHONPATH=${CMAKE_BINARY_DIR}/addons/cpython"
        )
    endif()
endif()
