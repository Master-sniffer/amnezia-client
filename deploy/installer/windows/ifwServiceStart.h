#pragma once

#include <windows.h>

#include <chrono>

namespace ifw
{
    template<typename QueryStatus, typename RequestStart, typename Wait>
    bool ensurePreviousServiceRunning(QueryStatus queryStatus, RequestStart requestStart, Wait wait)
    {
        using namespace std::chrono_literals;

        SERVICE_STATUS status {};
        if (!queryStatus(status)) {
            return false;
        }
        for (int attempt = 0; attempt < 2; ++attempt) {
            if (status.dwCurrentState == SERVICE_RUNNING) {
                return true;
            }
            const bool requested = status.dwCurrentState == SERVICE_STOPPED;
            const DWORD requestError = requested ? requestStart(attempt != 0) : ERROR_SUCCESS;
            if (requestError != ERROR_SUCCESS && requestError != ERROR_SERVICE_ALREADY_RUNNING
                && requestError != ERROR_SERVICE_REQUEST_TIMEOUT) {
                return false;
            }

            const auto deadline = std::chrono::steady_clock::now() + 60s;
            DWORD previousState = status.dwCurrentState;
            for (;;) {
                if (!queryStatus(status)) {
                    return false;
                }
                if (status.dwCurrentState == SERVICE_RUNNING) {
                    return true;
                }
                if (status.dwCurrentState == SERVICE_STOPPED) {
                    break;
                }
                if (std::chrono::steady_clock::now() >= deadline) {
                    return false;
                }
                previousState = status.dwCurrentState;
                wait();
            }

            const bool statusTimedOut = status.dwWin32ExitCode == ERROR_SERVICE_REQUEST_TIMEOUT;
            const bool transientStart = previousState == SERVICE_START_PENDING
                    || requestError == ERROR_SERVICE_REQUEST_TIMEOUT || (requested && statusTimedOut);
            if (attempt != 0 || !transientStart || (!statusTimedOut && status.dwWin32ExitCode != ERROR_SUCCESS)) {
                return false;
            }
        }
        return false;
    }
}
