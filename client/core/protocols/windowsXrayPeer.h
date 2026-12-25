#ifndef WINDOWSXRAYPEER_H
#define WINDOWSXRAYPEER_H

#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkInterface>
#include <QUrl>

#include <algorithm>
#include <functional>
#include <initializer_list>
#include <optional>

namespace WindowsXrayPeer
{
    using namespace Qt::Literals::StringLiterals;

    struct Peer
    {
        QString host;
        QAbstractSocket::NetworkLayerProtocol family;
    };

    inline bool hasOnlyFields(const QJsonObject &object, std::initializer_list<QLatin1String> fields)
    {
        const auto names = object.keys();
        return std::all_of(names.cbegin(), names.cend(), [fields](const QString &name) {
            return std::find(fields.begin(), fields.end(), name) != fields.end();
        });
    }

    inline bool usablePeerAddress(const QHostAddress &address)
    {
        return !address.isNull() && address != QHostAddress::AnyIPv4 && address != QHostAddress::AnyIPv6
                && !address.isBroadcast() && !address.isMulticast() && !address.isLoopback() && !address.isLinkLocal()
                && address.scopeId().isEmpty();
    }

    inline std::optional<Peer> directPeer(const QJsonObject &configuration)
    {
        const auto outbounds = configuration.value("outbounds"_L1).toArray();
        if (outbounds.size() != 1
            || !hasOnlyFields(configuration, { "outbounds"_L1, "inbounds"_L1, "log"_L1, "policy"_L1, "stats"_L1 })) {
            return std::nullopt;
        }
        const auto outbound = outbounds.first().toObject();
        if (!hasOnlyFields(outbound,
                           { "protocol"_L1, "settings"_L1, "tag"_L1, "streamSettings"_L1, "mux"_L1, "sendThrough"_L1 })) {
            return std::nullopt;
        }
        const auto protocol = outbound.value("protocol"_L1).toString();
        const bool usesVnext = protocol == "vless"_L1 || protocol == "vmess"_L1;
        if (!usesVnext && protocol != "trojan"_L1 && protocol != "shadowsocks"_L1) {
            return std::nullopt;
        }
        const auto mode = usesVnext ? "vnext"_L1 : "servers"_L1;
        const auto settings = outbound.value("settings"_L1).toObject();
        const auto peers = settings.value(mode).toArray();
        if (peers.size() != 1 || settings.size() != 1) {
            return std::nullopt;
        }
        const auto entry = peers.first().toObject();
        if (usesVnext ? !hasOnlyFields(entry, { "address"_L1, "port"_L1, "users"_L1 })
                      : !hasOnlyFields(entry,
                                       { "address"_L1, "port"_L1, "password"_L1, "method"_L1, "level"_L1, "email"_L1,
                                         "flow"_L1 })) {
            return std::nullopt;
        }
        const auto streamValue = outbound.value("streamSettings"_L1);
        const auto stream = streamValue.toObject();
        const auto network = stream.value("network"_L1);
        const auto socketOptions = stream.value("sockopt"_L1);
        if ((!streamValue.isUndefined() && !streamValue.isObject())
            || !hasOnlyFields(stream,
                              { "network"_L1, "security"_L1, "tlsSettings"_L1, "realitySettings"_L1, "rawSettings"_L1,
                                "tcpSettings"_L1, "wsSettings"_L1, "grpcSettings"_L1, "httpupgradeSettings"_L1,
                                "sockopt"_L1 })
            || (!network.isUndefined() && network != "raw"_L1 && network != "tcp"_L1 && network != "ws"_L1
                && network != "grpc"_L1 && network != "httpupgrade"_L1 && network != ""_L1)
            || (!socketOptions.isUndefined() && (!socketOptions.isObject() || !socketOptions.toObject().isEmpty()))) {
            return std::nullopt;
        }

        const auto source = outbound.value("sendThrough"_L1);
        auto family = QAbstractSocket::UnknownNetworkLayerProtocol;
        if (source == "0.0.0.0"_L1) {
            family = QAbstractSocket::IPv4Protocol;
        } else if (source == "::"_L1) {
            family = QAbstractSocket::IPv6Protocol;
        } else if (!source.isUndefined()) {
            return std::nullopt;
        }
        const int port = entry.value("port"_L1).toInt();
        const auto host = entry.value("address"_L1).toString();
        if (port < 1 || port > 65535 || host.isEmpty() || host != host.trimmed()) {
            return std::nullopt;
        }
        const QHostAddress literal(host);
        if (!literal.isNull()) {
            if (!usablePeerAddress(literal)
                || (family != QAbstractSocket::UnknownNetworkLayerProtocol && family != literal.protocol())) {
                return std::nullopt;
            }
            return Peer { literal.toString(), family };
        }
        const auto domain = QString::fromLatin1(QUrl::toAce(host));
        if (domain.isEmpty() || domain.endsWith(u'.') || domain != host.toLower()) {
            return std::nullopt;
        }
        return Peer { domain, family };
    }

    enum class Route {
        Missing,
        Uplink,
        Tunnel
    };

    inline Route route(const QNetworkInterface &adapter)
    {
        if (!adapter.isValid() || !adapter.flags().testFlag(QNetworkInterface::IsUp)) {
            return Route::Missing;
        }
        return adapter.flags().testFlag(QNetworkInterface::IsLoopBack) || adapter.humanReadableName() == "tun2"_L1
                ? Route::Tunnel
                : Route::Uplink;
    }

    template<typename Resolve, typename Lookup>
    QHostAddress selectAddress(const Peer &peer, Resolve resolve, Lookup lookup,
                               const std::function<bool(const QHostAddress &)> &reachableBehindTunnel = {})
    {
        const QHostAddress literal(peer.host);
        const auto addresses = literal.isNull() ? resolve(peer.host) : QList<QHostAddress> { literal };
        QHostAddress previousTunnel;
        for (const auto &address : addresses) {
            bool mapped = false;
            address.toIPv4Address(&mapped);
            if ((peer.family != QAbstractSocket::UnknownNetworkLayerProtocol && peer.family != address.protocol())
                || !usablePeerAddress(address) || (address.protocol() == QAbstractSocket::IPv6Protocol && mapped)) {
                continue;
            }
            const auto path = lookup(address);
            if (path == Route::Uplink) {
                return address;
            }
            if (path == Route::Tunnel && previousTunnel.isNull()
                && (!reachableBehindTunnel || reachableBehindTunnel(address))) {
                previousTunnel = address;
            }
        }
        return previousTunnel;
    }

    inline QByteArray bindXrayPeer(QJsonObject configuration, const QString &host, const QHostAddress &address,
                                   const QString &uplink = {})
    {
        auto outbound = configuration.value("outbounds"_L1).toArray().first().toObject();
        auto stream = outbound.value("streamSettings"_L1).toObject();
        auto options = stream.value("sockopt"_L1).toObject();
        if (!uplink.isEmpty()) {
            options.insert("interface"_L1, uplink);
        }
        if (QHostAddress(host).isNull()) {
            const QJsonObject hosts { { "full:"_L1 + host, address.toString() } };
            configuration.insert("dns"_L1, QJsonObject { { "hosts"_L1, hosts } });
            options.insert("domainStrategy"_L1, "ForceIP"_L1);
        }
        stream.insert("sockopt"_L1, options);
        outbound.insert("streamSettings"_L1, stream);
        configuration.insert("outbounds"_L1, QJsonArray { outbound });
        return QJsonDocument(configuration).toJson(QJsonDocument::Compact);
    }

    inline QHostAddress pinnedAddress(const QJsonObject &config, const QString &host)
    {
        const auto dns = config.value("dns"_L1).toObject();
        const auto hosts = dns.value("hosts"_L1).toObject();
        const auto outbounds = config.value("outbounds"_L1).toArray();
        if (dns.size() != 1 || hosts.size() != 1 || outbounds.size() != 1) {
            return {};
        }
        const auto stream = outbounds.first().toObject().value("streamSettings"_L1).toObject();
        const auto options = stream.value("sockopt"_L1).toObject();
        if (options.value("domainStrategy"_L1) != "ForceIP"_L1) {
            return {};
        }
        return QHostAddress(hosts.value("full:"_L1 + QString::fromLatin1(QUrl::toAce(host))).toString());
    }

    inline QHostAddress tunnelPin(QJsonObject config, const QString &host)
    {
        const auto address = pinnedAddress(config, host);
        if (address.isNull()) {
            return {};
        }
        auto outbound = config.value("outbounds"_L1).toArray().first().toObject();
        auto stream = outbound.value("streamSettings"_L1).toObject();
        if (stream.take("sockopt"_L1).toObject().size() != 1) {
            return {};
        }
        outbound.insert("streamSettings"_L1, stream);
        config.insert("outbounds"_L1, QJsonArray { outbound });
        config.remove("dns"_L1);
        const auto peer = directPeer(config);
        if (!peer || peer->host != host.toLower()
            || (peer->family != QAbstractSocket::UnknownNetworkLayerProtocol && peer->family != address.protocol())) {
            return {};
        }
        return address;
    }
}

#endif
