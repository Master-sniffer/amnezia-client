#ifndef XRAYWINDOWSROUTES_H
#define XRAYWINDOWSROUTES_H

#include <winsock2.h>
#include <ws2tcpip.h>

#include <iphlpapi.h>
#include <netioapi.h>

#include "xrayipv6routepolicy.h"

#include <QDebug>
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
        row.Publish = FALSE;
        row.AutoconfigureAddress = FALSE;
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

    inline bool resolverRoutesUseTunnel(const QList<MIB_IPFORWARD_ROW2> &routes)
    {
        for (const auto &row : routes) {
            auto destination = row.DestinationPrefix.Prefix;
            if (row.DestinationPrefix.PrefixLength != (destination.si_family == AF_INET ? 32 : 128)) {
                continue;
            }
            DWORD index = 0;
            NET_LUID selected {};
            if (GetBestInterfaceEx(reinterpret_cast<sockaddr *>(&destination), &index) != NO_ERROR
                || ConvertInterfaceIndexToLuid(index, &selected) != NO_ERROR
                || selected.Value != row.InterfaceLuid.Value) {
                qWarning() << "Xray resolver route does not select Wintun" << destination.si_family;
                return false;
            }
        }
        return true;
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

    inline bool sameRoute(const MIB_IPFORWARD_ROW2 &current, const MIB_IPFORWARD_ROW2 &expected)
    {
        const auto sameAddress = [](const SOCKADDR_INET &lhs, const SOCKADDR_INET &rhs) {
            return lhs.si_family == rhs.si_family
                    && ((lhs.si_family == AF_INET && lhs.Ipv4.sin_addr.s_addr == rhs.Ipv4.sin_addr.s_addr)
                        || (lhs.si_family == AF_INET6 && IN6_ADDR_EQUAL(&lhs.Ipv6.sin6_addr, &rhs.Ipv6.sin6_addr)));
        };
        return current.InterfaceLuid.Value == expected.InterfaceLuid.Value
                && current.DestinationPrefix.PrefixLength == expected.DestinationPrefix.PrefixLength
                && sameAddress(current.DestinationPrefix.Prefix, expected.DestinationPrefix.Prefix)
                && sameAddress(current.NextHop, expected.NextHop) && current.Protocol == expected.Protocol
                && current.Metric == expected.Metric && current.Publish == expected.Publish
                && current.AutoconfigureAddress == expected.AutoconfigureAddress
                && current.ValidLifetime == expected.ValidLifetime
                && current.PreferredLifetime == expected.PreferredLifetime;
    }

    inline bool removeIfUnchanged(const MIB_IPFORWARD_ROW2 &expected)
    {
        auto current = expected;
        if (const auto status = GetIpForwardEntry2(&current); status != NO_ERROR) {
            return alreadyRemoved(status, expected.InterfaceLuid);
        }
        if (!sameRoute(current, expected)) {
            qWarning() << "Leaving an externally changed Xray route in place";
            return true;
        }
        return alreadyRemoved(DeleteIpForwardEntry2(&expected), expected.InterfaceLuid);
    }

    inline bool ensure(const QList<MIB_IPFORWARD_ROW2> &routes, qsizetype expected)
    {
        return XrayIpv6RoutePolicy::ensureRoutes(
                routes, expected,
                [](const MIB_IPFORWARD_ROW2 &row) {
                    auto current = row;
                    return GetIpForwardEntry2(&current) == NO_ERROR && sameRoute(current, row);
                },
                [](const MIB_IPFORWARD_ROW2 &row) { return CreateIpForwardEntry2(&row) == NO_ERROR; });
    }

    inline bool remove(QList<MIB_IPFORWARD_ROW2> &routes)
    {
        return XrayIpv6RoutePolicy::removeOwnedRows(routes, removeIfUnchanged);
    }
}

#endif
