#include "windows_app_include_ipc.h"

#include "core/utils/constants/configKeys.h"

#include <QJsonArray>
#include <QJsonDocument>

#include <algorithm>

namespace
{
    using namespace amnezia;
    using namespace Qt::Literals::StringLiterals;

    bool reserveScalar(const QJsonValue &value, qsizetype &remaining)
    {
        const auto size = value.toStringView().size() + 1;
        if (size > remaining) {
            return false;
        }
        remaining -= size;
        return true;
    }

    bool isBoundedProfile(const QJsonObject &profile)
    {
        static const auto keys = QStringList { configKey::config,
                                               configKey::clientPubKey,
                                               configKey::clientId,
                                               configKey::hostName,
                                               configKey::port,
                                               configKey::cascadeEndpoint,
                                               configKey::cascadePort,
                                               configKey::clientPrivKey,
                                               configKey::clientIp,
                                               configKey::mtu,
                                               configKey::serverPubKey,
                                               configKey::pskKey,
                                               configKey::allowedIps,
                                               configKey::persistentKeepAlive,
                                               windowsinclude::awgListenPort }
                + configKey::awgProtocolKeys();
        if (profile.isEmpty() || profile.size() > keys.size()) {
            return false;
        }
        qsizetype remaining = windowsinclude::maxAwgProfileBytes;
        for (auto it = profile.constBegin(); it != profile.constEnd(); ++it) {
            const auto key = it.keyView();
            if (std::none_of(keys.cbegin(), keys.cend(), [key](const QString &allowed) { return key == allowed; })) {
                return false;
            }
            const QJsonValue value = it.value();
            if (value.isArray() && (key == configKey::clientIp || key == configKey::allowedIps)) {
                const auto entries = value.toArray();
                if (entries.size() > remaining
                    || !std::all_of(entries.cbegin(), entries.cend(), [&remaining](const QJsonValue &entry) {
                           return entry.isString() && reserveScalar(entry, remaining);
                       })) {
                    return false;
                }
            } else if ((!value.isString() && !value.isBool() && !value.isDouble()) || !reserveScalar(value, remaining)) {
                return false;
            }
        }
        return true;
    }
}

namespace windowsinclude
{
    std::optional<QByteArray> encodeAwgProfile(const QJsonObject &connectionConfig)
    {
        if (connectionConfig.value(configKey::vpnProto).toStringView() != configKey::awg) {
            return std::nullopt;
        }
        const auto profile = connectionConfig.value(configKey::awg + "_config_data"_L1).toObject();
        if (!isBoundedProfile(profile)) {
            return std::nullopt;
        }
        auto encoded = QJsonDocument(profile).toJson(QJsonDocument::Compact);
        if (encoded.size() > maxAwgProfileBytes) {
            return std::nullopt;
        }
        return encoded;
    }

    std::optional<QJsonObject> decodeAwgProfile(const QByteArray &encoded)
    {
        if (encoded.isEmpty() || encoded.size() > maxAwgProfileBytes) {
            return std::nullopt;
        }
        auto profile = QJsonDocument::fromJson(encoded).object();
        if (!isBoundedProfile(profile)) {
            return std::nullopt;
        }
        return profile;
    }
}
