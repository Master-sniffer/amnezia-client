#ifndef WINDOWSAPPINCLUDEPROFILE_H
#define WINDOWSAPPINCLUDEPROFILE_H

#include <QHostAddress>
#include <QJsonObject>

#include <optional>

namespace windowsinclude
{
    struct AwgProfile
    {
        QJsonObject endpoint;
        QHostAddress serverAddress;
        bool usesTunnelIpv6;
    };

    std::optional<AwgProfile> buildAwgProfile(const QJsonObject &connectionConfig);
}

#endif
