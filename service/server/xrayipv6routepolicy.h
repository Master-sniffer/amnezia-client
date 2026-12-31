#ifndef XRAYIPV6ROUTEPOLICY_H
#define XRAYIPV6ROUTEPOLICY_H

#include <QHostAddress>
#include <QStringList>

namespace XrayIpv6RoutePolicy
{
    enum class TunnelMode {
        Unset,
        Legacy,
        Full
    };

    inline constexpr bool canPrepareMode(TunnelMode existing, TunnelMode requested)
    {
        return requested != TunnelMode::Unset && (existing == TunnelMode::Unset || existing == requested);
    }

    inline constexpr quint32 windowsTun2SocksMtu = 1420;

    inline constexpr quint32 boundedWindowsTunMtu(quint32 current)
    {
        return current > windowsTun2SocksMtu ? windowsTun2SocksMtu : current;
    }

    inline constexpr bool shouldRestoreWindowsTunMtu(quint32 original, quint32 current)
    {
        return original > windowsTun2SocksMtu && current == windowsTun2SocksMtu;
    }

    inline const QStringList blockedPrefixes { QStringLiteral("2000::/4"), QStringLiteral("3000::/4"),
                                               QStringLiteral("fc00::/7") };
    inline const QStringList tunnelPrefixes { QStringLiteral("2000::/5"), QStringLiteral("2800::/5"),
                                              QStringLiteral("3000::/5"), QStringLiteral("3800::/5"),
                                              QStringLiteral("fc00::/8"), QStringLiteral("fd00::/8") };

    inline bool owns(qint64 token, qint64 ownerToken)
    {
        return token > 0 && token == ownerToken;
    }

    inline bool canStartTunnel(qint64 previousToken, qint64 ownerToken, bool ready)
    {
        return previousToken == 0 || (ready && owns(previousToken, ownerToken));
    }

    inline bool canRetryStartup(qint64 previous, qint64 current, qint64 last, qint64 expired, TunnelMode mode,
                                bool helperFailed)
    {
        if (!owns(previous, last) || mode != TunnelMode::Unset) {
            return false;
        }
        return current == 0 ? previous == expired : previous == current && helperFailed;
    }

    inline bool canTransferGuard(qint64 active, qint64 next, qsizetype guardCount)
    {
        return active > 0 && next > active && guardCount == blockedPrefixes.size();
    }

    template<typename Row, typename Present, typename Install>
    bool ensureRoutes(const QList<Row> &routes, qsizetype expected, Present present, Install install)
    {
        if (routes.size() != expected) {
            return false;
        }
        for (const auto &route : routes) {
            if (!present(route) && !install(route)) {
                return false;
            }
        }
        return true;
    }

    template<typename Row, typename Remove> bool removeOwnedRows(QList<Row> &routes, Remove remove)
    {
        while (!routes.isEmpty()) {
            if (!remove(routes.constLast())) {
                return false;
            }
            routes.removeLast();
        }
        return true;
    }

    inline bool canConfigure(qint64 token, qint64 ownerToken, bool appIncludeReserved)
    {
        return !appIncludeReserved && owns(token, ownerToken);
    }

    template<typename Resolve> bool isConfiguredPeer(const QHostAddress &peer, const QStringList &hosts, Resolve resolve)
    {
        bool ipv4 = false;
        peer.toIPv4Address(&ipv4);
        if (peer.protocol() != QAbstractSocket::IPv6Protocol || peer == QHostAddress::AnyIPv6 || ipv4
            || peer.isLinkLocal() || peer.isMulticast() || peer.isLoopback()) {
            return false;
        }

        for (const auto &host : hosts) {
            const QHostAddress literal(host);
            if (literal == peer || (literal.isNull() && resolve(host).contains(peer))) {
                return true;
            }
        }
        return false;
    }
}

#endif
