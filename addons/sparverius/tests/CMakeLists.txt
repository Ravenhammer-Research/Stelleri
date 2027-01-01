cmake_minimum_required(VERSION 3.31)

# Unit tests are plain asserts (CHECK_*/REQUIRE_* in unit/check.hpp), no
# external test framework: each unit/*.cpp is its own executable with its
# own main(), registered as one CTest test per file.
foreach(unit IN ITEMS config device graph ipc jail process raven text_protocol vm zfs)
  add_executable(sparv_unit_${unit} unit/test_${unit}.cpp)
  target_link_libraries(sparv_unit_${unit} PRIVATE sparv sparv_warnings)
  add_test(NAME unit_${unit} COMMAND sparv_unit_${unit})
endforeach()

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
