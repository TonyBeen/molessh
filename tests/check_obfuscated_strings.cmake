# Inspect the actual executables: a constexpr initializer alone does not ensure
# that the compiler or linker has not emitted a plaintext copy.
if(NOT CONFIG STREQUAL "Release")
    message(STATUS "String scan is limited to Release executables")
    return()
endif()

set(endpoint_hex
    6e7472732e66697265666c792d6c696e6b2e636f6d
    6e6174642e66697265666c792d6c696e6b2e636f6d
    747261636b65722e66697265666c792d6c696e6b2e636f6d
    2f6170692f76312f
    2f2e77656c6c2d6b6e6f776e2f6c6962747261636b65722f747261636b65722d6b6579732e6a736f6e)
foreach(executable IN ITEMS "${CLIENT}" "${DAEMON}")
    if(NOT EXISTS "${executable}")
        message(FATAL_ERROR "Executable not found: ${executable}")
    endif()
    file(READ "${executable}" contents HEX)
    foreach(endpoint IN LISTS endpoint_hex)
        string(FIND "${contents}" "${endpoint}" position)
        if(NOT position EQUAL -1)
            message(FATAL_ERROR "Unobfuscated endpoint or Tracker API path in ${executable}")
        endif()
    endforeach()
endforeach()
