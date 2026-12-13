add_library(netrepo-core STATIC
    core/Datastore.cpp
    core/SchemaContext.cpp
)
target_include_directories(netrepo-core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(netrepo-core PUBLIC yang-cpp netconf2-cpp yang netconf2)
target_compile_options(netrepo-core PRIVATE -Wall -Wextra -Wpedantic)

add_executable(netrepo-smoke daemon/smoke.cpp)
target_link_libraries(netrepo-smoke PRIVATE netrepo-core)
target_compile_definitions(netrepo-smoke PRIVATE NETREPO_YANG_DIR="${CMAKE_SOURCE_DIR}/yang")
