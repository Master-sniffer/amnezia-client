#include "../../deploy/installer/windows/ifwServiceStart.h"

#include <algorithm>
#include <cstdlib>
#include <initializer_list>
#include <iostream>
#include <iterator>

namespace
{
    struct StartRequest
    {
        bool retry;
        DWORD error;
    };

    SERVICE_STATUS serviceStatus(DWORD state, DWORD error = ERROR_SUCCESS)
    {
        SERVICE_STATUS status {};
        status.dwCurrentState = state;
        status.dwWin32ExitCode = error;
        return status;
    }

    bool verify(const char *name, std::initializer_list<SERVICE_STATUS> statuses,
                std::initializer_list<StartRequest> requests, bool expected)
    {
        auto nextStatus = statuses.begin();
        auto nextRequest = requests.begin();
        bool matchedRequests = true;
        const bool running = ifw::ensurePreviousServiceRunning(
                [&](SERVICE_STATUS &status) {
                    if (nextStatus == statuses.end()) {
                        return false;
                    }
                    status = *nextStatus++;
                    return true;
                },
                [&](bool retry) -> DWORD {
                    if (nextRequest == requests.end() || nextRequest->retry != retry) {
                        matchedRequests = false;
                        return ERROR_INVALID_DATA;
                    }
                    return (nextRequest++)->error;
                },
                [] {});
        if (running != expected || !matchedRequests || nextStatus != statuses.end() || nextRequest != requests.end()) {
            std::cerr << name << " failed\n";
            return false;
        }
        return true;
    }
}

int main()
{
    const auto stopped = serviceStatus(SERVICE_STOPPED);
    const auto pending = serviceStatus(SERVICE_START_PENDING);
    const auto timeout = serviceStatus(SERVICE_STOPPED, ERROR_SERVICE_REQUEST_TIMEOUT);
    const auto running = serviceStatus(SERVICE_RUNNING);
    const bool outcomes[] = {
        verify("SCM request times out", { stopped, pending, timeout, pending, running },
               { { false, ERROR_SERVICE_REQUEST_TIMEOUT }, { true, ERROR_SUCCESS } }, true),
        verify("pending start stops", { stopped, pending, stopped, pending, running },
               { { false, ERROR_SUCCESS }, { true, ERROR_SUCCESS } }, true),
        verify("existing start stops", { pending, timeout, pending, running }, { { true, ERROR_SUCCESS } }, true),
        verify("timed out request starts late", { stopped, pending, running },
               { { false, ERROR_SERVICE_REQUEST_TIMEOUT } }, true),
        verify("dependency failure from StartService", { stopped }, { { false, ERROR_SERVICE_DEPENDENCY_FAIL } }, false),
        verify("service-specific failure after pending",
               { stopped, pending, serviceStatus(SERVICE_STOPPED, ERROR_SERVICE_SPECIFIC_ERROR) },
               { { false, ERROR_SUCCESS } }, false),
        verify("retry still times out", { stopped, timeout, timeout },
               { { false, ERROR_SERVICE_REQUEST_TIMEOUT }, { true, ERROR_SERVICE_REQUEST_TIMEOUT } }, false),
        verify("retry lost the verified installation", { stopped, timeout },
               { { false, ERROR_SERVICE_REQUEST_TIMEOUT }, { true, ERROR_INSTALL_PACKAGE_REJECTED } }, false),
        verify("service already running", { running }, {}, true),
    };
    return std::all_of(std::begin(outcomes), std::end(outcomes), [](bool passed) { return passed; }) ? EXIT_SUCCESS
                                                                                                     : EXIT_FAILURE;
}
