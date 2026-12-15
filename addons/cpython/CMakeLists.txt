# CPython bindings for the Stelleri client library.
find_package(Python 3.9 COMPONENTS Interpreter Development.Module REQUIRED)

add_subdirectory(3rdparty/pybind11 ${CMAKE_BINARY_DIR}/3rdparty/pybind11 EXCLUDE_FROM_ALL)

pybind11_add_module(stelleri_python MODULE bindings.cpp)
set_target_properties(stelleri_python PROPERTIES OUTPUT_NAME stelleri)
target_link_libraries(stelleri_python PRIVATE stelleri-client)
