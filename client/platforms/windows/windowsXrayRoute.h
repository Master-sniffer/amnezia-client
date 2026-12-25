#pragma once

#include "windowsAppIncludeRoute.h"

#include "../../core/protocols/windowsXrayPeer.h"

namespace WindowsXrayPeer
{
    struct Uplink
    {
        int index = -1;
        quint64 luid = 0;
    };

    inline Uplink coveredUplink(const QHostAddress &peer, quint64 preferredLuid = 0)
    {
        const auto destination = windowsinclude::socketAddress(peer);
        if (!usablePeerAddress(peer) || destination.si_family == AF_UNSPEC) {
            return {};
        }
        Uplink best;
        int bestPrefix = -1;
        quint64 bestMetric = 0;
        for (const auto &adapter : QNetworkInterface::allInterfaces()) {
            if (route(adapter) != Route::Uplink) {
                continue;
            }
            NET_LUID luid {};
            MIB_IPFORWARD_ROW2 row {};
            SOCKADDR_INET source {};
            if (ConvertInterfaceIndexToLuid(adapter.index(), &luid) != NO_ERROR
                || GetBestRoute2(&luid, 0, nullptr, &destination, 0, &row, &source) != NO_ERROR
                || row.InterfaceLuid.Value != luid.Value || row.Loopback || !row.ValidLifetime
                || source.si_family != destination.si_family
                || !usablePeerAddress(QHostAddress(reinterpret_cast<const sockaddr *>(&source)))) {
                continue;
            }
            MIB_IPINTERFACE_ROW ip {};
            InitializeIpInterfaceEntry(&ip);
            ip.Family = destination.si_family;
            ip.InterfaceLuid = luid;
            if (GetIpInterfaceEntry(&ip) != NO_ERROR || !ip.Connected) {
                continue;
            }
            const auto prefix = row.DestinationPrefix.PrefixLength;
            const auto metric = quint64(row.Metric) + ip.Metric;
            if (prefix > bestPrefix
                || (prefix == bestPrefix
                    && (metric < bestMetric || (metric == bestMetric && luid.Value == preferredLuid)))) {
                best = { adapter.index(), luid.Value };
                bestPrefix = prefix;
                bestMetric = metric;
            }
        }
        return best;
    }
}
