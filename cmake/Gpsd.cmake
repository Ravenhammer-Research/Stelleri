# ---------------------------------------------------------------------------
# gpsd - GNSS receiver daemon (pure CMake, no scons)
# ---------------------------------------------------------------------------
# stelleri talks to gpsd over its control socket (src/kernel/System.cpp).
# Vendored as a git subtree in 3rdparty/gpsd at tag release-3.28.
# Built with CMake (no scons/make). Generated files (packet_names.h,
# gps_maskdump.c, ais_json.i) are produced via python/sed custom commands.

set(STELLERI_GPSD_VERSION "3.28" CACHE STRING
    "Pinned gpsd subtree version (tag release-3.28; keep in sync)")
option(STELLERI_BUILD_GPSD
    "Build gpsd from the 3rdparty/gpsd subtree"
    ON)

if(STELLERI_BUILD_GPSD)
    find_package(Python3 COMPONENTS Interpreter REQUIRED)

    set(_gpsd ${CMAKE_SOURCE_DIR}/3rdparty/gpsd)
    set(_gpsd_build ${CMAKE_BINARY_DIR}/gpsd-build)
    file(MAKE_DIRECTORY ${_gpsd_build}/include)
    file(MAKE_DIRECTORY ${_gpsd_build}/libgps)

    foreach(_required SConstruct SConscript gpsd/gpsd.c include/gpsd.h)
        if(NOT EXISTS ${_gpsd}/${_required})
            message(FATAL_ERROR
                "3rdparty/gpsd/${_required} is missing: "
                "missing or incomplete gpsd subtree")
        endif()
    endforeach()

    configure_file(${CMAKE_SOURCE_DIR}/cmake/gpsd_config.h.in
        ${_gpsd_build}/include/gpsd_config.h @ONLY)

    # packet_names.h: sed transform from packet_states.h (same as SConscript)
    add_custom_command(
        OUTPUT ${_gpsd_build}/include/packet_names.h
        COMMAND sh -c "sed -e '/^ *\\([A-Z][A-Z0-9_]*\\),/s//   \"\\1\",/' < ${_gpsd}/include/packet_states.h > ${_gpsd_build}/include/packet_names.h"
        DEPENDS ${_gpsd}/include/packet_states.h
        VERBATIM)

    # gps_maskdump.c generated via maskaudit.py
    add_custom_command(
        OUTPUT ${_gpsd_build}/libgps/gps_maskdump.c
        COMMAND ${Python3_EXECUTABLE} ${_gpsd}/maskaudit.py ${_gpsd} > ${_gpsd_build}/libgps/gps_maskdump.c
        DEPENDS ${_gpsd}/maskaudit.py ${_gpsd}/include/gps.h ${_gpsd}/include/gpsd.h
        WORKING_DIRECTORY ${_gpsd}
        VERBATIM)

    # ais_json.i generated via jsongen.py
    add_custom_command(
        OUTPUT ${_gpsd_build}/libgps/ais_json.i
        COMMAND ${Python3_EXECUTABLE} ${_gpsd}/libgps/jsongen.py --ais --target=parser > ${_gpsd_build}/libgps/ais_json.i
        DEPENDS ${_gpsd}/libgps/jsongen.py
        WORKING_DIRECTORY ${_gpsd}
        VERBATIM)

    set(_gpsd_includes
        ${_gpsd_build}/include
        ${_gpsd_build}/libgps
        ${_gpsd}/include
        ${_gpsd}/libgps
        ${_gpsd}
        /usr/local/include)

    set(_gpsd_defs
        _GNU_SOURCE
        HAVE_CONFIG_H=0)

    # libgps (client/static) - no dbus, no qt
    file(WRITE ${_gpsd_build}/libgps/gps_dbus_stub.c
        "#include \"gpsd_config.h\"\n#include \"gps.h\"\nint gps_dbus_open(struct gps_data_t *gpsdata, const char *name){(void)gpsdata;(void)name;return -1;}\nint gps_dbus_mainloop(struct gps_data_t *gpsdata,int timeout, void (*hook)(struct gps_data_t *)){(void)gpsdata;(void)timeout;(void)hook;return -1;}\n")
    add_library(gps STATIC
        ${_gpsd}/libgps/ais_json.c
        ${_gpsd}/libgps/bits.c
        ${_gpsd}/libgps/gpsdclient.c
        ${_gpsd_build}/libgps/gps_maskdump.c
        ${_gpsd}/libgps/gpsutils.c
        ${_gpsd}/libgps/hex.c
        ${_gpsd}/libgps/json.c
        ${_gpsd}/libgps/libgps_core.c
        ${_gpsd_build}/libgps/gps_dbus_stub.c
        ${_gpsd}/libgps/libgps_json.c
        ${_gpsd}/libgps/libgps_shm.c
        ${_gpsd}/libgps/libgps_sock.c
        ${_gpsd}/libgps/netlib.c
        ${_gpsd}/libgps/ntpshmread.c
        ${_gpsd}/libgps/os_compat.c
        ${_gpsd}/libgps/rtcm2_json.c
        ${_gpsd}/libgps/rtcm3_json.c
        ${_gpsd}/libgps/shared_json.c
        ${_gpsd}/libgps/timespec_str.c
        ${_gpsd_build}/libgps/ais_json.i
        ${_gpsd_build}/include/packet_names.h)
    target_include_directories(gps PRIVATE ${_gpsd_includes})
    target_compile_definitions(gps PRIVATE ${_gpsd_defs})
    target_link_libraries(gps PUBLIC m)

    # libgpsd (daemon core/static)
    add_library(gpsd-lib STATIC
        ${_gpsd}/drivers/driver_ais.c
        ${_gpsd}/drivers/driver_allystar.c
        ${_gpsd}/drivers/driver_casic.c
        ${_gpsd}/drivers/driver_evermore.c
        ${_gpsd}/drivers/driver_garmin.c
        ${_gpsd}/drivers/driver_garmin_txt.c
        ${_gpsd}/drivers/driver_geostar.c
        ${_gpsd}/drivers/driver_greis.c
        ${_gpsd}/drivers/driver_greis_checksum.c
        ${_gpsd}/drivers/driver_italk.c
        ${_gpsd}/drivers/driver_navcom.c
        ${_gpsd}/drivers/driver_nmea0183.c
        ${_gpsd}/drivers/driver_nmea2000.c
        ${_gpsd}/drivers/driver_oncore.c
        ${_gpsd}/drivers/driver_rtcm2.c
        ${_gpsd}/drivers/driver_rtcm3.c
        ${_gpsd}/drivers/drivers.c
        ${_gpsd}/drivers/driver_sirf.c
        ${_gpsd}/drivers/driver_skytraq.c
        ${_gpsd}/drivers/driver_spartn.c
        ${_gpsd}/drivers/driver_superstar2.c
        ${_gpsd}/drivers/driver_tsip.c
        ${_gpsd}/drivers/driver_ubx.c
        ${_gpsd}/drivers/driver_zodiac.c
        ${_gpsd}/gpsd/bsd_base64.c
        ${_gpsd}/gpsd/crc24q.c
        ${_gpsd}/gpsd/geoid.c
        ${_gpsd}/gpsd/gpsd_json.c
        ${_gpsd}/gpsd/isgps.c
        ${_gpsd}/gpsd/libgpsd_core.c
        ${_gpsd}/gpsd/matrix.c
        ${_gpsd}/gpsd/net_dgpsip.c
        ${_gpsd}/gpsd/net_gnss_dispatch.c
        ${_gpsd}/gpsd/net_ntrip.c
        ${_gpsd}/gpsd/ntpshmwrite.c
        ${_gpsd}/gpsd/packet.c
        ${_gpsd}/gpsd/ppsthread.c
        ${_gpsd}/gpsd/pseudoais.c
        ${_gpsd}/gpsd/pseudonmea.c
        ${_gpsd}/gpsd/serial.c
        ${_gpsd}/gpsd/subframe.c
        ${_gpsd}/gpsd/timebase.c
        ${_gpsd_build}/include/packet_names.h)
    target_include_directories(gpsd-lib PRIVATE ${_gpsd_includes})
    target_compile_definitions(gpsd-lib PRIVATE ${_gpsd_defs})
    target_link_libraries(gpsd-lib PUBLIC gps m)

    file(WRITE ${_gpsd_build}/gpsd_dbus_stub.c
        "#include \"gpsd_config.h\"\n#include \"gpsd.h\"\nvoid send_dbus_fix(struct gps_device_t *device){(void)device;}\nint initialize_dbus_connection(void){return 0;}\nvoid shutdown_dbus_connection(void){}\n")
    file(WRITE ${_gpsd_build}/gpsd_sd_stub.c
        "int sd_get_socket_count(void){return 0;}\nint sd_get_socket_fd(int i){(void)i;return -1;}\n")

    add_executable(gpsd
        ${_gpsd}/gpsd/gpsd.c
        ${_gpsd}/gpsd/shmexport.c
        ${_gpsd}/gpsd/timehint.c
        ${_gpsd_build}/gpsd_dbus_stub.c
        ${_gpsd_build}/gpsd_sd_stub.c)
    target_include_directories(gpsd PRIVATE ${_gpsd_includes})
    target_compile_definitions(gpsd PRIVATE ${_gpsd_defs})
    target_link_libraries(gpsd PRIVATE gpsd-lib gps m pthread)
    if(CMAKE_SYSTEM_NAME STREQUAL "FreeBSD")
        target_link_libraries(gpsd PRIVATE util)
    endif()
    install(TARGETS gpsd DESTINATION ${CMAKE_INSTALL_SBINDIR})
endif()

# Sparverius service unit
configure_file(${CMAKE_SOURCE_DIR}/cmake/units/gpsd.service.in
    ${CMAKE_BINARY_DIR}/gpsd.service @ONLY)
install(FILES ${CMAKE_BINARY_DIR}/gpsd.service
    DESTINATION ${STELLERI_UNITDIR})
