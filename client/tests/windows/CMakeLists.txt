add_executable(direct_session_probe EXCLUDE_FROM_ALL ../testWindowsDirectSession.cpp
    ../../platforms/windows/daemon/windowsdirect.cpp
    ../../platforms/windows/daemon/windowsexecutablepath.cpp)
target_compile_definitions(direct_session_probe PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX
    AMNEZIA_CLIENT_FILE_NAME="${CLIENT_TARGET_NAME}.exe")
target_include_directories(direct_session_probe PRIVATE ../..)
target_link_libraries(direct_session_probe PRIVATE Qt6::Core Qt6::Network advapi32 shell32 ole32 uuid)
