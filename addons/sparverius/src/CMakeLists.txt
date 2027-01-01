add_library(sparv
  libsparv/config.cpp
  libsparv/device.cpp
  libsparv/graph.cpp
  libsparv/ipc.cpp
  libsparv/jail.cpp
  libsparv/log.cpp
  libsparv/platform.cpp
  libsparv/text_protocol.cpp
  libsparv/process.cpp
  libsparv/raven.cpp
  libsparv/unit.cpp
  libsparv/value.cpp
  libsparv/vm.cpp
  libsparv/zfs.cpp
)
add_library(Sparverius::sparv ALIAS sparv)

target_include_directories(sparv
  PUBLIC
    $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${PROJECT_BINARY_DIR}/include>
    $<INSTALL_INTERFACE:include>)

configure_file(
  ${PROJECT_SOURCE_DIR}/include/sparv/version.hpp.in
  ${PROJECT_BINARY_DIR}/include/sparv/version.hpp
  @ONLY)

target_link_libraries(sparv PRIVATE sparv_warnings)
target_compile_features(sparv PUBLIC cxx_std_26)

if(CMAKE_SYSTEM_NAME STREQUAL "FreeBSD")
  find_library(JAIL_LIBRARY jail REQUIRED)
  target_link_libraries(sparv PUBLIC ${JAIL_LIBRARY})
  # The base libzfs headers are OpenZFS headers that reference a few headers
  # the base install does not ship; compat/ vendors them from the source tree.
  target_include_directories(sparv PRIVATE ${PROJECT_SOURCE_DIR}/compat/include)
  find_library(ZFS_LIBRARY zfs REQUIRED)
  find_library(NVPAIR_LIBRARY nvpair REQUIRED)
  target_link_libraries(sparv PUBLIC ${ZFS_LIBRARY} ${NVPAIR_LIBRARY})
endif()

add_executable(sparvd
  sparvd/main.cpp
  sparvd/manager.cpp
)
target_link_libraries(sparvd PRIVATE sparv sparv_warnings)

add_executable(sparvctl
  sparvctl/main.cpp
)
target_link_libraries(sparvctl PRIVATE sparv sparv_warnings)

add_executable(sparv-init
  sparv-init/main.cpp
)
target_link_libraries(sparv-init PRIVATE sparv sparv_warnings)

add_executable(ravend
  ravend/main.cpp
  ravend/daemon.cpp
)
target_link_libraries(ravend PRIVATE sparv sparv_warnings)

add_executable(raven
  raven/main.cpp
)
target_link_libraries(raven PRIVATE sparv sparv_warnings)

install(TARGETS sparvd sparvctl sparv-init ravend raven RUNTIME DESTINATION bin)
install(TARGETS sparv LIBRARY DESTINATION lib ARCHIVE DESTINATION lib)
install(DIRECTORY ${PROJECT_SOURCE_DIR}/include/sparv
        DESTINATION include
        FILES_MATCHING PATTERN "*.hpp")
install(FILES ${PROJECT_BINARY_DIR}/include/sparv/version.hpp DESTINATION include/sparv)
install(DIRECTORY ${PROJECT_SOURCE_DIR}/contrib/units/
        DESTINATION etc/sparverius/units)
install(FILES ${PROJECT_SOURCE_DIR}/contrib/newsyslog.conf.d/sparverius.conf
        DESTINATION etc/newsyslog.conf.d)
