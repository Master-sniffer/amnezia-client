#ifndef XRAYWINDOWSROUTES_H
#define XRAYWINDOWSROUTES_H

#include <winsock2.h>
#include <ws2tcpip.h>

#include <iphlpapi.h>
#include <netioapi.h>

#include "xrayipv6routepolicy.h"

#include <QHostAddress>
#include <cstring>

namespace XrayWindowsRoutes
{
    inline SOCKADDR_INET socketAddress(const QHostAddress &address)
    {
        SOCKADDR_INET result {};
        if (address.protocol() == QAbstractSocket::IPv4Protocol) {
            result.si_family = AF_INET;
            result.Ipv4.sin_addr.s_addr = htonl(address.toIPv4Address());
        } else if (address.protocol() == QAbstractSocket::IPv6Protocol) {
            result.si_family = AF_INET6;
            const auto bytes = address.toIPv6Address();
            std::memcpy(&result.Ipv6.sin6_addr, bytes.c, sizeof(bytes.c));
        }
        return result;
    }

    inline MIB_IPFORWARD_ROW2 route(const NET_LUID &luid, const QString &subnet)
    {
        const auto [address, length] = QHostAddress::parseSubnet(subnet);
        MIB_IPFORWARD_ROW2 row {};
        InitializeIpForwardEntry(&row);
        row.InterfaceLuid = luid;
        row.DestinationPrefix.Prefix = socketAddress(address);
        row.DestinationPrefix.PrefixLength = static_cast<UINT8>(length);
        row.NextHop.si_family = row.DestinationPrefix.Prefix.si_family;
        row.Metric = 0;
        row.Protocol = static_cast<NL_ROUTE_PROTOCOL>(MIB_IPPROTO_NETMGMT);
        return row;
    }

    inline MIB_UNICASTIPADDRESS_ROW unicast(const NET_LUID &luid, const QHostAddress &address)
    {
        MIB_UNICASTIPADDRESS_ROW row {};
        InitializeUnicastIpAddressEntry(&row);
        row.InterfaceLuid = luid;
        row.Address = socketAddress(address);
        row.OnLinkPrefixLength = row.Address.si_family == AF_INET ? 32 : 128;
        row.ValidLifetime = 0xffffffff;
        row.PreferredLifetime = 0xffffffff;
        row.DadState = IpDadStatePreferred;
        return row;
    }

    inline bool alreadyRemoved(DWORD status, const NET_LUID &interfaceLuid)
    {
        if (status == NO_ERROR || status == ERROR_NOT_FOUND || status == ERROR_FILE_NOT_FOUND) {
            return true;
        }
        NET_IFINDEX index = 0;
        const auto interfaceStatus = ConvertInterfaceLuidToIndex(&interfaceLuid, &index);
        return interfaceStatus == ERROR_NOT_FOUND || interfaceStatus == ERROR_FILE_NOT_FOUND;
    }

    inline bool ensure(const QList<MIB_IPFORWARD_ROW2> &routes, qsizetype expected)
    {
        return XrayIpv6RoutePolicy::ensureRoutes(
                routes, expected, [](MIB_IPFORWARD_ROW2 row) { return GetIpForwardEntry2(&row) == NO_ERROR; },
                [](const MIB_IPFORWARD_ROW2 &row) { return CreateIpForwardEntry2(&row) == NO_ERROR; });
    }

    inline bool remove(QList<MIB_IPFORWARD_ROW2> &routes)
    {
        return XrayIpv6RoutePolicy::removeOwnedRows(routes, [](const MIB_IPFORWARD_ROW2 &row) {
            return alreadyRemoved(DeleteIpForwardEntry2(&row), row.InterfaceLuid);
        });
    }
}

#endif
