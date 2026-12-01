#include "windowsappincludeprofile.h"

#include "core/utils/constants/configKeys.h"
#include "core/utils/constants/protocolConstants.h"

#include <QHostInfo>
#include <QJsonArray>
#include <QRegularExpression>
#include <QUrl>

#include <algorithm>
#include <limits>

namespace
{
    using namespace amnezia;
    using namespace Qt::Literals::StringLiterals;

    constexpr auto listenPort = "ListenPort"_L1;

    enum class ValueKind {
        Uint16,
        Uint32,
        Range16,
        Range32,
        Boolean,
        Key,
        Handshake
    };

    struct InterfaceOption
    {
        QLatin1String key;
        QLatin1String boxKey;
        ValueKind kind;
    };

    constexpr InterfaceOption interfaceOptions[] = {
        { listenPort, "listen_port"_L1, ValueKind::Uint16 },
        { configKey::junkPacketCount, "jc"_L1, ValueKind::Uint32 },
        { configKey::junkPacketMinSize, "jmin"_L1, ValueKind::Uint32 },
        { configKey::junkPacketMaxSize, "jmax"_L1, ValueKind::Uint32 },
        { configKey::initPacketJunkSize, "s1"_L1, ValueKind::Uint16 },
        { configKey::responsePacketJunkSize, "s2"_L1, ValueKind::Uint16 },
        { configKey::cookieReplyPacketJunkSize, "s3"_L1, ValueKind::Uint16 },
        { configKey::transportPacketJunkSize, "s4"_L1, ValueKind::Uint16 },
        { configKey::initPacketMagicHeader, "h1"_L1, ValueKind::Range32 },
        { configKey::responsePacketMagicHeader, "h2"_L1, ValueKind::Range32 },
        { configKey::underloadPacketMagicHeader, "h3"_L1, ValueKind::Range32 },
        { configKey::transportPacketMagicHeader, "h4"_L1, ValueKind::Range32 },
        { configKey::specialJunk1, "i1"_L1, ValueKind::Handshake },
        { configKey::specialJunk2, "i2"_L1, ValueKind::Handshake },
        { configKey::specialJunk3, "i3"_L1, ValueKind::Handshake },
        { configKey::specialJunk4, "i4"_L1, ValueKind::Handshake },
        { configKey::specialJunk5, "i5"_L1, ValueKind::Handshake },
        { configKey::headerProtectionKey, "header_protection_key"_L1, ValueKind::Key },
        { configKey::contentPaddingAddition, "content_padding_addition"_L1, ValueKind::Range32 },
        { configKey::rekeyAfterTime, "rekey_after_time"_L1, ValueKind::Range32 },
        { configKey::rekeyTimeout, "rekey_timeout"_L1, ValueKind::Range32 },
        { configKey::rejectAfterTime, "reject_after_time"_L1, ValueKind::Range32 },
        { configKey::keepaliveTimeout, "keepalive_timeout"_L1, ValueKind::Range32 },
        { configKey::maxHandshakeAttempts, "max_handshake_attempts"_L1, ValueKind::Range32 },
        { configKey::randomTrailers, "random_trailers"_L1, ValueKind::Boolean },
        { configKey::disableCookies, "disable_cookies"_L1, ValueKind::Boolean },
    };

    struct NativeField
    {
        QLatin1String nativeKey;
        QLatin1String modelKey;
    };

    constexpr NativeField interfaceFields[] = {
        { "PrivateKey"_L1, configKey::clientPrivKey },
        { "Address"_L1, configKey::clientIp },
        { "MTU"_L1, configKey::mtu },
        { "DNS"_L1, "DNS"_L1 },
    };

    constexpr NativeField peerFields[] = {
        { "PublicKey"_L1, configKey::serverPubKey },
        { "PresharedKey"_L1, configKey::pskKey },
        { "AllowedIPs"_L1, configKey::allowedIps },
        { "PersistentKeepalive"_L1, configKey::persistentKeepAlive },
    };

    std::optional<QString> profileText(const QJsonValue &value)
    {
        if (!value.isString()) {
            return std::nullopt;
        }
        QString text = value.toString();
        if (text.contains(u'\n') || text.contains(u'\r') || text.contains(QChar::Null)) {
            return std::nullopt;
        }
        if (const auto comment = text.indexOf(u'#'); comment >= 0) {
            text.truncate(comment);
        }
        return text.trimmed();
    }

    std::optional<quint32> decimal(QStringView text, quint32 maximum)
    {
        if (text.isEmpty()
            || !std::all_of(text.begin(), text.end(), [](QChar digit) { return digit >= u'0' && digit <= u'9'; })) {
            return std::nullopt;
        }
        bool ok = false;
        const auto value = text.toUInt(&ok);
        if (!ok || value > maximum) {
            return std::nullopt;
        }
        return value;
    }

    std::optional<quint32> integerValue(const QJsonValue &value, quint32 maximum)
    {
        if (value.isDouble()) {
            const auto number = value.toInteger(-1);
            if (number >= 0 && number <= maximum) {
                return static_cast<quint32>(number);
            }
        }
        if (const auto text = profileText(value)) {
            return decimal(*text, maximum);
        }
        return std::nullopt;
    }

    QJsonValue optionValue(const QJsonValue &value, ValueKind kind)
    {
        if (value.isUndefined()) {
            return value;
        }

        constexpr auto max16 = std::numeric_limits<quint16>::max();
        constexpr auto max32 = std::numeric_limits<quint32>::max();
        if (kind == ValueKind::Uint16 || kind == ValueKind::Uint32) {
            if (const auto number = integerValue(value, kind == ValueKind::Uint16 ? max16 : max32)) {
                return QJsonValue(static_cast<qint64>(*number));
            }
            return {};
        }

        if (kind == ValueKind::Boolean && (value.isBool() || value.isDouble())) {
            if (value.isBool()) {
                return value;
            }
            if (const auto number = integerValue(value, 1)) {
                return QJsonValue(*number != 0);
            }
            return {};
        }

        auto text = profileText(value);
        if ((kind == ValueKind::Range16 || kind == ValueKind::Range32) && value.isDouble()) {
            if (const auto number = integerValue(value, kind == ValueKind::Range16 ? max16 : max32)) {
                text = QString::number(*number);
            }
        }
        if (!text) {
            return {};
        }
        if (text->isEmpty()) {
            return QJsonValue(QJsonValue::Undefined);
        }

        switch (kind) {
        case ValueKind::Key: {
            const auto encoded = text->toLatin1();
            const auto decoded = QByteArray::fromBase64Encoding(encoded, QByteArray::AbortOnBase64DecodingErrors);
            if (!decoded || decoded.decoded.size() != 32 || encoded.size() != 44) {
                return {};
            }
            return QString::fromLatin1(decoded.decoded.toBase64());
        }
        case ValueKind::Boolean: {
            const QString toggle = text->toLower();
            if (toggle == "on"_L1 || toggle == "1"_L1 || toggle == "true"_L1 || toggle == "t"_L1 || toggle == "yes"_L1) {
                return true;
            }
            if (toggle == "off"_L1 || toggle == "0"_L1 || toggle == "false"_L1 || toggle == "f"_L1 || toggle == "no"_L1) {
                return false;
            }
            return {};
        }
        case ValueKind::Range16:
        case ValueKind::Range32: {
            if (kind == ValueKind::Range16 && (*text == "off"_L1 || *text == "(off)"_L1)) {
                return QStringLiteral("0");
            }
            const auto maximum = kind == ValueKind::Range16 ? max16 : max32;
            const auto parts = QStringView(*text).split(u'-');
            if (parts.size() > 2) {
                return {};
            }
            const auto first = decimal(parts.front(), maximum);
            const auto last = decimal(parts.back(), maximum);
            if (!first || !last || *last < *first) {
                return {};
            }
            return *first == *last ? QString::number(*first) : QStringLiteral("%1-%2").arg(*first).arg(*last);
        }
        case ValueKind::Handshake: {
            static const QRegularExpression tags(
                    QStringLiteral(R"(\A(?:<[ \t]*[a-z]+(?:[ \t]+[^<>\s]+)?[ \t]*>[ \t]*)+\z)"));
            return tags.match(*text).hasMatch() ? QJsonValue(*text) : QJsonValue();
        }
        default: return {};
        }
    }

    QHostAddress ipAddress(const QString &host)
    {
        QHostAddress address(host);
        if (!address.scopeId().isEmpty()) {
            return {};
        }
        if (address.protocol() == QAbstractSocket::IPv6Protocol) {
            bool mapped = false;
            const auto ipv4 = address.toIPv4Address(&mapped);
            if (mapped && address != QHostAddress::AnyIPv6) {
                return QHostAddress(ipv4);
            }
        }
        return address;
    }

    bool isUnicast(const QHostAddress &address)
    {
        return !address.isNull() && address != QHostAddress::AnyIPv4 && address != QHostAddress::AnyIPv6
                && !address.isMulticast() && !address.isBroadcast();
    }

    QString normalizedHost(const QJsonValue &value)
    {
        const auto text = profileText(value);
        if (!text || text->isEmpty()) {
            return {};
        }
        QString host = *text;
        if (host.startsWith(u'[') && host.endsWith(u']')) {
            host = host.sliced(1, host.size() - 2);
            if (!host.contains(u':')) {
                return {};
            }
        }
        if (const auto address = ipAddress(host); !address.isNull()) {
            return isUnicast(address) ? address.toString() : QString();
        }

        const auto encoded = QUrl::toAce(host);
        const auto asciiHost = QString::fromLatin1(encoded);
        static const QRegularExpression domain(QStringLiteral(
                R"(\A[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*\.?\z)"));
        return domain.match(asciiHost).hasMatch() ? asciiHost.toLower() : QString();
    }

    bool parsePeerEndpoint(const QString &text, QJsonObject &raw)
    {
        const auto separator = text.lastIndexOf(u':');
        if (separator <= 0 || raw.contains(configKey::hostName)) {
            return false;
        }
        const QString host = text.left(separator);
        const auto port = decimal(QStringView(text).sliced(separator + 1), std::numeric_limits<quint16>::max());
        if (!port || *port == 0 || (host.contains(u':') && !host.startsWith(u'['))) {
            return false;
        }
        raw.insert(configKey::hostName, host);
        raw.insert(configKey::port, static_cast<int>(*port));
        return true;
    }

    bool saveNativeField(const QString &key, const QString &value, bool peer, QJsonObject &raw)
    {
        if (peer && key.compare("Endpoint"_L1, Qt::CaseInsensitive) == 0) {
            return parsePeerEndpoint(value, raw);
        }
        const auto matches = [&key](QLatin1String field) { return key.compare(field, Qt::CaseInsensitive) == 0; };
        QLatin1String modelKey;
        if (peer) {
            for (const auto &field : peerFields) {
                if (matches(field.nativeKey)) {
                    modelKey = field.modelKey;
                }
            }
        } else {
            for (const auto &field : interfaceFields) {
                if (matches(field.nativeKey)) {
                    modelKey = field.modelKey;
                }
            }
            for (const auto &option : interfaceOptions) {
                if (matches(option.key)) {
                    modelKey = option.key;
                }
            }
        }
        if (modelKey.isEmpty() || raw.contains(modelKey)) {
            return false;
        }
        if (modelKey == "DNS"_L1) {
            const auto servers = value.split(u',');
            if (!std::all_of(servers.begin(), servers.end(),
                             [](const QString &server) { return isUnicast(ipAddress(server.trimmed())); })) {
                return false;
            }
        }
        raw.insert(modelKey, value);
        return true;
    }

    std::optional<QJsonObject> parseNativeProfile(const QJsonValue &value)
    {
        QJsonObject raw;
        if (value.isUndefined()) {
            return raw;
        }
        if (!value.isString()) {
            return std::nullopt;
        }
        QString text = value.toString();
        if (text.startsWith(QChar::ByteOrderMark)) {
            text.remove(0, 1);
        }
        bool interface = false;
        bool peer = false;
        for (auto line : QStringView(text).split(u'\n')) {
            if (const auto comment = line.indexOf(u'#'); comment >= 0) {
                line = line.first(comment);
            }
            line = line.trimmed();
            if (line.isEmpty()) {
                continue;
            }
            if (!interface && line.compare(u"[Interface]", Qt::CaseInsensitive) == 0) {
                interface = true;
                continue;
            }
            if (interface && !peer && line.compare(u"[Peer]", Qt::CaseInsensitive) == 0) {
                peer = true;
                continue;
            }
            const auto separator = line.indexOf(u'=');
            if (!interface || separator <= 0
                || !saveNativeField(line.first(separator).trimmed().toString(),
                                    line.sliced(separator + 1).trimmed().toString(), peer, raw)) {
                return std::nullopt;
            }
        }
        if (!peer || !raw.contains(configKey::clientPrivKey) || !raw.contains(configKey::clientIp)
            || !raw.contains(configKey::serverPubKey) || !raw.contains(configKey::hostName)
            || !raw.contains(configKey::allowedIps)) {
            return std::nullopt;
        }
        return raw;
    }

    bool isKnownTypedField(const QString &key)
    {
        return key == configKey::config || key == configKey::clientPubKey || key == configKey::clientId
                || key == configKey::hostName || key == configKey::port || key == configKey::cascadeEndpoint
                || key == configKey::cascadePort
                || std::any_of(std::begin(interfaceFields), std::end(interfaceFields),
                               [&](auto field) { return key == field.modelKey && key != "DNS"_L1; })
                || std::any_of(std::begin(peerFields), std::end(peerFields),
                               [&](auto field) { return key == field.modelKey; })
                || std::any_of(std::begin(interfaceOptions), std::end(interfaceOptions),
                               [&](auto option) { return key == option.key; });
    }

    struct Prefixes
    {
        QJsonArray addresses;
        bool ipv4 = false;
        bool ipv6 = false;
    };

    std::optional<Prefixes> parsePrefixes(const QJsonValue &value, bool local)
    {
        Prefixes prefixes;
        const auto list = value.isArray() ? value.toArray() : QJsonArray { value };
        for (const auto item : list) {
            const auto text = profileText(item);
            if (!text) {
                return std::nullopt;
            }
            for (const auto prefix : QStringView(*text).split(u',')) {
                const auto parts = prefix.trimmed().split(u'/');
                const auto ip = ipAddress(parts.front().toString());
                const bool ipv4 = ip.protocol() == QAbstractSocket::IPv4Protocol;
                const quint32 maximum = ipv4 ? 32 : 128;
                const auto length = parts.size() == 1 ? std::optional<quint32>(maximum) : decimal(parts.back(), maximum);
                if (parts.size() > 2 || !length || ip.isNull() || (local && !isUnicast(ip))) {
                    return std::nullopt;
                }
                prefixes.addresses.append(QStringLiteral("%1/%2").arg(ip.toString()).arg(*length));
                prefixes.ipv4 |= ipv4;
                prefixes.ipv6 |= !ipv4;
            }
        }
        return prefixes;
    }

    std::optional<Prefixes> profilePrefixes(const QJsonObject &typed, const QJsonObject &raw, QLatin1String key,
                                            bool local)
    {
        const auto typedValue = typed.value(key);
        const auto rawValue = raw.value(key);
        if (typedValue.isUndefined()) {
            return parsePrefixes(rawValue, local);
        }
        const auto typedPrefixes = parsePrefixes(typedValue, local);
        if (rawValue.isUndefined()) {
            return typedPrefixes;
        }
        const auto rawPrefixes = parsePrefixes(rawValue, local);
        if (!typedPrefixes || !rawPrefixes || typedPrefixes->addresses != rawPrefixes->addresses) {
            return std::nullopt;
        }
        return typedPrefixes;
    }

    QJsonValue profileOption(const QJsonObject &typed, const QJsonObject &raw, QLatin1String key, ValueKind kind,
                             bool typedOverride = false)
    {
        const auto typedValue = optionValue(typed.value(key), kind);
        const auto rawValue = optionValue(raw.value(key), kind);
        if (typedValue.isNull() || rawValue.isNull()) {
            return {};
        }
        if (!typedOverride && !typedValue.isUndefined() && !rawValue.isUndefined() && typedValue != rawValue) {
            return {};
        }
        return typed.contains(key) ? typedValue : rawValue;
    }

    struct PeerEndpoint
    {
        QString host;
        quint32 port;
    };

    std::optional<PeerEndpoint> peerEndpoint(const QJsonObject &typed, const QJsonObject &raw)
    {
        const auto typedHost = normalizedHost(typed.value(configKey::hostName));
        const auto rawHost = normalizedHost(raw.value(configKey::hostName));
        const auto cascadeHost = normalizedHost(typed.value(configKey::cascadeEndpoint));
        constexpr auto maximum = std::numeric_limits<quint16>::max();
        const auto typedPort = integerValue(typed.value(configKey::port), maximum).value_or(0);
        const auto rawPort = integerValue(raw.value(configKey::port), maximum).value_or(0);
        const auto cascadePort = integerValue(typed.value(configKey::cascadePort), maximum).value_or(0);
        if ((typed.contains(configKey::hostName) && typedHost.isEmpty())
            || (raw.contains(configKey::hostName) && rawHost.isEmpty())
            || (typed.contains(configKey::cascadeEndpoint) && cascadeHost.isEmpty())
            || (typed.contains(configKey::port) && typedPort == 0)
            || (typed.contains(configKey::cascadePort) && cascadePort == 0)) {
            return std::nullopt;
        }
        if (cascadeHost.isEmpty() && !typedHost.isEmpty() && !rawHost.isEmpty() && typedHost != rawHost) {
            return std::nullopt;
        }
        if (cascadePort == 0 && typedPort != 0 && rawPort != 0 && typedPort != rawPort) {
            return std::nullopt;
        }

        PeerEndpoint endpoint { cascadeHost.isEmpty() ? (typedHost.isEmpty() ? rawHost : typedHost) : cascadeHost,
                                cascadePort != 0 ? cascadePort : (typedPort != 0 ? typedPort : rawPort) };
        if (endpoint.host.isEmpty() || endpoint.port == 0) {
            return std::nullopt;
        }
        return endpoint;
    }

    QHostAddress resolvePeer(const QString &host)
    {
        const auto address = ipAddress(host);
        const auto candidates = address.isNull() ? QHostInfo::fromName(host).addresses() : QList { address };
        for (const auto &candidate : candidates) {
            if (isUnicast(candidate) && candidate.scopeId().isEmpty()
                && !(candidate.protocol() == QAbstractSocket::IPv6Protocol && candidate.isLinkLocal())) {
                return candidate;
            }
        }
        return {};
    }
}

namespace windowsinclude
{
    std::optional<AwgProfile> buildAwgProfile(const QJsonObject &connectionConfig)
    {
        if (connectionConfig.value(configKey::vpnProto).toString() != configKey::awg) {
            return std::nullopt;
        }
        const auto typed = connectionConfig.value(configKey::awg + "_config_data"_L1).toObject();
        for (auto it = typed.constBegin(); it != typed.constEnd(); ++it) {
            if (!isKnownTypedField(it.key())) {
                return std::nullopt;
            }
        }
        if ((typed.contains(configKey::clientPubKey)
             && !optionValue(typed.value(configKey::clientPubKey), ValueKind::Key).isString())
            || (typed.contains(configKey::clientId) && !profileText(typed.value(configKey::clientId)))) {
            return std::nullopt;
        }
        const auto raw = parseNativeProfile(typed.value(configKey::config));
        if (!raw) {
            return std::nullopt;
        }

        const auto local = profilePrefixes(typed, *raw, configKey::clientIp, true);
        const auto allowed = profilePrefixes(typed, *raw, configKey::allowedIps, false);
        const auto privateKey = profileOption(typed, *raw, configKey::clientPrivKey, ValueKind::Key);
        const auto publicKey = profileOption(typed, *raw, configKey::serverPubKey, ValueKind::Key);
        const auto psk = profileOption(typed, *raw, configKey::pskKey, ValueKind::Key);
        const auto keepalive = profileOption(typed, *raw, configKey::persistentKeepAlive, ValueKind::Range16);
        const auto endpoint = peerEndpoint(typed, *raw);
        if (!local || !allowed || !local->ipv4 || !allowed->ipv4 || !privateKey.isString() || !publicKey.isString()
            || psk.isNull() || keepalive.isNull() || !endpoint) {
            return std::nullopt;
        }
        const auto zeroKey = QString::fromLatin1(QByteArray(32, '\0').toBase64());
        if (privateKey.toString() == zeroKey || publicKey.toString() == zeroKey) {
            return std::nullopt;
        }

        const bool usesTunnelIpv6 = local->ipv6 && allowed->ipv6;
        const auto mtuValue = profileOption(typed, *raw, configKey::mtu, ValueKind::Uint16, true);
        const auto mtu =
                mtuValue.isUndefined() ? QString::fromLatin1(protocols::awg::defaultMtu).toInt() : mtuValue.toInt();
        constexpr int maxAwgWindowsSegmentSize = 2048 - 32;
        constexpr int awgTransportOverhead = 32;
        constexpr int maxAwgWindowsPayload = maxAwgWindowsSegmentSize - awgTransportOverhead;
        if (mtu < (usesTunnelIpv6 ? 1280 : 576) || mtu > maxAwgWindowsPayload) {
            return std::nullopt;
        }
        QJsonObject boxEndpoint {
            { "type"_L1, "awg"_L1 },
            { "tag"_L1, "vpn"_L1 },
            { "useIntegratedTun"_L1, false },
            { "private_key"_L1, privateKey },
            { "address"_L1, local->addresses },
            { "mtu"_L1, mtu },
        };
        const bool flattened = typed.contains(configKey::clientPrivKey) && typed.contains(configKey::serverPubKey);
        for (const auto &option : interfaceOptions) {
            if (flattened && option.key != listenPort && !typed.contains(option.key)
                && !optionValue(raw->value(option.key), option.kind).isUndefined()) {
                return std::nullopt;
            }
            const auto value = profileOption(typed, *raw, option.key, option.kind, true);
            if (value.isNull()) {
                return std::nullopt;
            }
            if (!value.isUndefined()) {
                boxEndpoint.insert(option.boxKey, value);
            }
        }

        const QHostAddress serverAddress = resolvePeer(endpoint->host);
        if (serverAddress.isNull()) {
            return std::nullopt;
        }

        QJsonObject peer {
            { "address"_L1, serverAddress.toString() },
            { "port"_L1, static_cast<int>(endpoint->port) },
            { "public_key"_L1, publicKey },
            { "allowed_ips"_L1, allowed->addresses },
        };
        if (!psk.isUndefined()) {
            peer.insert("preshared_key"_L1, psk);
        }
        if (!keepalive.isUndefined()) {
            peer.insert("persistent_keepalive_interval"_L1, keepalive);
        }
        boxEndpoint.insert("peers"_L1, QJsonArray { peer });
        return AwgProfile { boxEndpoint, serverAddress, usesTunnelIpv6 };
    }
}
