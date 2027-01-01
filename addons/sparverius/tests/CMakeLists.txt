cmake_minimum_required(VERSION 3.31)

find_package(GTest REQUIRED)
include(GoogleTest)

add_executable(sparv_tests
  unit/test_config.cpp
  unit/test_device.cpp
  unit/test_graph.cpp
  unit/test_ipc.cpp
  unit/test_jail.cpp
  unit/test_process.cpp
  unit/test_raven.cpp
  unit/test_text_protocol.cpp
  unit/test_vm.cpp
  unit/test_zfs.cpp
)
target_link_libraries(sparv_tests PRIVATE sparv GTest::gtest_main sparv_warnings)
gtest_discover_tests(sparv_tests)

add_executable(sparv_notify_helper helpers/notify_helper.cpp)
target_link_libraries(sparv_notify_helper PRIVATE sparv_warnings)

add_executable(sparv_socket_echo_helper helpers/socket_echo_helper.cpp)
target_link_libraries(sparv_socket_echo_helper PRIVATE sparv_warnings)

add_executable(sparv_devd_sender helpers/devd_sender.cpp)
target_link_libraries(sparv_devd_sender PRIVATE sparv_warnings)

add_test(NAME integration_smoke
  COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/integration/smoke.sh
          $<TARGET_FILE:sparvd> $<TARGET_FILE:sparvctl> $<TARGET_FILE:sparv_notify_helper>
          $<TARGET_FILE:sparv_socket_echo_helper>)
set_tests_properties(integration_smoke PROPERTIES TIMEOUT 90)

add_test(NAME devd_integration
  COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/integration/devd.sh
          $<TARGET_FILE:sparvd> $<TARGET_FILE:sparvctl> $<TARGET_FILE:sparv_devd_sender>)
set_tests_properties(devd_integration PROPERTIES TIMEOUT 60)

add_test(NAME raven_integration
  COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/integration/raven.sh
          $<TARGET_FILE:ravend> $<TARGET_FILE:raven>)
set_tests_properties(raven_integration PROPERTIES TIMEOUT 60)

add_test(NAME jail_integration
  COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/integration/jail.sh
          $<TARGET_FILE:sparvd> $<TARGET_FILE:sparvctl>)
set_tests_properties(jail_integration PROPERTIES TIMEOUT 120 SKIP_RETURN_CODE 77)

add_test(NAME init_integration
  COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/integration/init.sh
          $<TARGET_FILE:sparv-init> $<TARGET_FILE:sparvd> $<TARGET_FILE:sparvctl>)
set_tests_properties(init_integration PROPERTIES TIMEOUT 120 SKIP_RETURN_CODE 77)
