#ifndef XRAYROUTES_H
#define XRAYROUTES_H

#include <QHostAddress>
#include <QStringList>

#include <algorithm>

namespace amnezia::protocols::xray
{
    inline const QStringList fullTunnelIpv4Prefixes { QStringLiteral("1.0.0.0/8"),  QStringLiteral("2.0.0.0/7"),
                                                      QStringLiteral("4.0.0.0/6"),  QStringLiteral("8.0.0.0/5"),
                                                      QStringLiteral("16.0.0.0/4"), QStringLiteral("32.0.0.0/3"),
                                                      QStringLiteral("64.0.0.0/2"), QStringLiteral("128.0.0.0/1") };

    inline QStringList fullTunnelRoutes(const QList<QHostAddress> &resolvers, const QStringList &ipv6Prefixes)
    {
        auto prefixes = fullTunnelIpv4Prefixes + ipv6Prefixes;
        for (const auto &address : resolvers) {
            QString suffix;
            if (address.protocol() == QAbstractSocket::IPv4Protocol && address != QHostAddress::AnyIPv4
                && address != QHostAddress::Broadcast && !address.isMulticast() && !address.isLoopback()) {
                suffix = QStringLiteral("/32");
            } else if (address.protocol() == QAbstractSocket::IPv6Protocol && address.scopeId().isEmpty()
                       && std::any_of(ipv6Prefixes.cbegin(), ipv6Prefixes.cend(), [&](const auto &prefix) {
                              return address.isInSubnet(QHostAddress::parseSubnet(prefix));
                          })) {
                suffix = QStringLiteral("/128");
            }
            if (!suffix.isEmpty()) {
                const auto prefix = address.toString() + suffix;
                if (!prefixes.contains(prefix)) {
                    prefixes.append(prefix);
                }
            }
        }
        return prefixes;
    }
}

#endif
