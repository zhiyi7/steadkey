# ESP-IDF stores the version in a 32-byte NUL-terminated descriptor field.
if(NOT DEFINED STEADKEY_FIRMWARE_VERSION)
    if(DEFINED ENV{STEADKEY_FIRMWARE_VERSION})
        set(STEADKEY_FIRMWARE_VERSION "$ENV{STEADKEY_FIRMWARE_VERSION}")
    else()
        set(STEADKEY_FIRMWARE_VERSION "dev")
    endif()
endif()
string(LENGTH "${STEADKEY_FIRMWARE_VERSION}" version_length)
if(version_length GREATER 31 OR NOT "${STEADKEY_FIRMWARE_VERSION}" MATCHES "^[A-Za-z0-9][A-Za-z0-9.+_-]*$")
    message(FATAL_ERROR "Invalid STEADKEY_FIRMWARE_VERSION (1-31 ASCII version characters required)")
endif()

# CTAP 2.3 §6.4. Reserve a range above the historical constant 0x00050800.
# Three 10-bit fields preserve numeric release ordering within signed int.
# The optional field is absent for dev, prereleases and other custom labels.
set(STEADKEY_CTAP_FIRMWARE_VERSION 0)
if(STEADKEY_FIRMWARE_VERSION MATCHES "^(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)$")
    foreach(part IN ITEMS CMAKE_MATCH_1 CMAKE_MATCH_2 CMAKE_MATCH_3)
        if(${part} GREATER 1023)
            message(FATAL_ERROR "CTAP release version components must fit in 10 bits (0-1023)")
        endif()
    endforeach()
    math(EXPR STEADKEY_CTAP_FIRMWARE_VERSION
        "0x40000000 + (${CMAKE_MATCH_1} << 20) + (${CMAKE_MATCH_2} << 10) + ${CMAKE_MATCH_3}")
endif()

function(steadkey_configure_ctap_version source)
    set_property(SOURCE "${source}" APPEND PROPERTY COMPILE_DEFINITIONS
        STEADKEY_CTAP_FIRMWARE_VERSION=${STEADKEY_CTAP_FIRMWARE_VERSION})
endfunction()
