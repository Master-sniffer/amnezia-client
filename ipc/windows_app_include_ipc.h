#ifndef WINDOWS_APP_INCLUDE_IPC_H
#define WINDOWS_APP_INCLUDE_IPC_H

#include <QByteArray>
#include <QJsonObject>

#include <optional>

namespace windowsinclude
{
    inline constexpr QLatin1String pipeName("amnezia-windows-app-include-v4");
    inline constexpr QLatin1String awgListenPort("ListenPort");
    inline constexpr qsizetype maxApplicationCount = 256;
    inline constexpr qsizetype maxApplicationPathSize = 32768;
    inline constexpr qsizetype maxAwgProfileBytes = 1024 * 1024;

    std::optional<QByteArray> encodeAwgProfile(const QJsonObject &connectionConfig);
    std::optional<QJsonObject> decodeAwgProfile(const QByteArray &encoded);
}

#endif
