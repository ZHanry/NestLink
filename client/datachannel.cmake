# Pin the published Windows C ABI archive. No extra service, package manager or
# system-wide runtime installation is required on the user's computer.
set(rtc_version "0.25.0")
set(rtc_name "libdatachannel-v${rtc_version}-windows-x64")
set(rtc_root "${CMAKE_BINARY_DIR}/deps/${rtc_name}")
set(rtc_zip "${CMAKE_BINARY_DIR}/deps/datachannel.zip")
set(rtc_sha "9b7b0bc1446af329290adccde2bc17034991b09ec23321e64115ac8fd9330e52")
if(EXISTS "${rtc_zip}")
    file(SHA256 "${rtc_zip}" rtc_hash)
endif()
if(NOT rtc_hash STREQUAL rtc_sha)
    file(DOWNLOAD "https://github.com/paullouisageneau/libdatachannel/releases/download/v${rtc_version}/${rtc_name}.zip"
        "${rtc_zip}" EXPECTED_HASH SHA256=${rtc_sha} TLS_VERIFY ON TIMEOUT 180)
endif()
file(ARCHIVE_EXTRACT INPUT "${rtc_zip}" DESTINATION "${CMAKE_BINARY_DIR}/deps")
find_package(LibDataChannel CONFIG REQUIRED PATHS "${rtc_root}" NO_DEFAULT_PATH)
set(CMAKE_INSTALL_SYSTEM_RUNTIME_LIBS_SKIP ON)
include(InstallRequiredSystemLibraries)
add_custom_target(channel_runtime ALL
    COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/$<CONFIG>"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different "$<TARGET_FILE:LibDataChannel::LibDataChannel>"
        ${CMAKE_INSTALL_SYSTEM_RUNTIME_LIBS} "${CMAKE_CURRENT_BINARY_DIR}/$<CONFIG>"
    VERBATIM)
file(WRITE "${CMAKE_BINARY_DIR}/deps/rtc-path.txt" "${rtc_root}")
