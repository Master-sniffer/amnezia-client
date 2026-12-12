if(CMAKE_SCRIPT_MODE_FILE STREQUAL CMAKE_CURRENT_LIST_FILE)
    file(SHA256 "${executable}" digest)
    file(WRITE "${receipt}" "${mode}:${digest}")
    return()
endif()

function(amnezia_track_include_build target role pin)
    set(receipt "${CMAKE_CURRENT_BINARY_DIR}/include-built-$<CONFIG>.txt")
    set(mode "$<BOOL:${AMNEZIA_WINDOWS_APP_INCLUDE}>:${pin}")
    add_custom_command(TARGET ${target} POST_BUILD
        BYPRODUCTS "${receipt}"
        COMMAND "${CMAKE_COMMAND}" "-Dexecutable=$<TARGET_FILE:${target}>" "-Dreceipt=${receipt}" "-Dmode=${mode}"
            -P "${CMAKE_CURRENT_FUNCTION_LIST_FILE}"
        VERBATIM
    )
    file(GENERATE OUTPUT "${CMAKE_BINARY_DIR}/check-include-${role}-$<CONFIG>.cmake" CONTENT "
        set(recorded \"\")
        if(EXISTS [==[${receipt}]==] AND EXISTS [==[$<TARGET_FILE:${target}>]==])
            file(SHA256 [==[$<TARGET_FILE:${target}>]==] digest)
            file(READ [==[${receipt}]==] recorded)
        endif()
        if(NOT recorded STREQUAL \"${mode}:\${digest}\")
            message(FATAL_ERROR [==[Rebuild the ${role} for the configured Windows Include mode before packaging.]==])
        endif()
    ")
endfunction()
