#pragma once

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>

#include <QHostAddress>
#include <cstring>

namespace windowsinclude
{
    inline SOCKADDR_INET socketAddress(const QHostAddress &address)
    {
        SOCKADDR_INET result {};
        if (address.protocol() == QAbstractSocket::IPv4Protocol) {
            result.Ipv4.sin_family = AF_INET;
            result.Ipv4.sin_addr.s_addr = htonl(address.toIPv4Address());
        } else if (address.protocol() == QAbstractSocket::IPv6Protocol) {
            result.Ipv6.sin6_family = AF_INET6;
            const auto bytes = address.toIPv6Address();
            std::memcpy(&result.Ipv6.sin6_addr, bytes.c, sizeof(bytes.c));
        }
        return result;
    }

    inline QString uplinkName(const QHostAddress &serverAddress, const QString &requiredInterface = {})
    {
        auto destination = socketAddress(serverAddress);
        if (destination.si_family == AF_UNSPEC) {
            return {};
        }
        NET_LUID luid {};
        if (!requiredInterface.isEmpty()
            && ConvertInterfaceAliasToLuid(reinterpret_cast<LPCWSTR>(requiredInterface.utf16()), &luid) != NO_ERROR) {
            return {};
        }
        MIB_IPFORWARD_ROW2 route {};
        SOCKADDR_INET source {};
        if (GetBestRoute2(requiredInterface.isEmpty() ? nullptr : &luid, 0, nullptr, &destination, 0, &route, &source)
            != NO_ERROR) {
            return {};
        }
        MIB_IF_ROW2 adapter {};
        adapter.InterfaceLuid = route.InterfaceLuid;
        if (GetIfEntry2(&adapter) != NO_ERROR || adapter.OperStatus != IfOperStatusUp
            || adapter.Type == IF_TYPE_SOFTWARE_LOOPBACK) {
            return {};
        }
        return QString::fromWCharArray(adapter.Alias);
    }
}
