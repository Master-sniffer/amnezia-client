#include "xrayipv6guard_linux.h"

#include <iostream>
#include <net/if.h>
#include <string>
#include <unistd.h>

namespace
{
    bool isolated(const char *path, const std::string &parent)
    {
        char buffer[128];
        const auto size = readlink(path, buffer, sizeof(buffer));
        return !parent.empty() && size > 0 && size < static_cast<ssize_t>(sizeof(buffer))
                && std::string(buffer, size) != parent;
    }

    bool testInterfacesOnly()
    {
        auto *interfaces = if_nameindex();
        if (!interfaces) {
            return false;
        }
        int count = 0;
        for (auto *iface = interfaces; iface->if_name; ++iface) {
            const std::string name = iface->if_name;
            if (name != "lo" && name != "guard-a") {
                count = -1;
                break;
            }
            ++count;
        }
        if_freenameindex(interfaces);
        return count == 2;
    }
}

int main(int argc, char **argv)
{
    if (argc != 3 || geteuid() != 0 || !isolated("/proc/self/ns/user", argv[1])
        || !isolated("/proc/self/ns/net", argv[2]) || !testInterfacesOnly()) {
        return 2;
    }
    XrayIpv6Guard guard;
    for (std::string command; std::getline(std::cin, command);) {
        if (command == "enable") {
            std::cout << guard.enable() << ' ' << guard.active() << std::endl;
        } else if (command == "disable") {
            std::cout << guard.disable() << ' ' << guard.active() << std::endl;
        } else {
            return 2;
        }
    }
}
