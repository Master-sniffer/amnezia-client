#ifndef XRAYROUTES_H
#define XRAYROUTES_H

#include <QHostAddress>
#include <QStringList>

namespace amnezia::protocols::xray
{
    inline const QStringList fullTunnelIpv4Prefixes { QStringLiteral("1.0.0.0/8"),  QStringLiteral("2.0.0.0/7"),
                                                      QStringLiteral("4.0.0.0/6"),  QStringLiteral("8.0.0.0/5"),
                                                      QStringLiteral("16.0.0.0/4"), QStringLiteral("32.0.0.0/3"),
                                                      QStringLiteral("64.0.0.0/2"), QStringLiteral("128.0.0.0/1") };

    inline QStringList fullTunnelIpv4Routes(const QList<QHostAddress> &resolvers)
    {
        auto prefixes = fullTunnelIpv4Prefixes;
        for (const auto &address : resolvers) {
            if (address.protocol() == QAbstractSocket::IPv4Protocol && address != QHostAddress::AnyIPv4
                && address != QHostAddress::Broadcast && !address.isMulticast() && !address.isLoopback()) {
                const auto prefix = address.toString() + QStringLiteral("/32");
                if (!prefixes.contains(prefix)) {
                    prefixes.append(prefix);
                }
            }
        }
        return prefixes;
    }
}

#endif
