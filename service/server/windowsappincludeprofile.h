#ifndef WINDOWSAPPINCLUDEPROFILE_H
#define WINDOWSAPPINCLUDEPROFILE_H

#include <QHostAddress>
#include <QJsonObject>
#include <QList>

#include <optional>

namespace windowsinclude
{
    struct AwgProfile
    {
        QJsonObject endpoint;
        QJsonObject peer;
        QString serverHost;
        bool usesTunnelIpv6;
    };

    std::optional<AwgProfile> buildAwgProfile(const QJsonObject &connectionConfig);
    QHostAddress selectAwgPeerAddress(const QList<QHostAddress> &addresses);
}

#endif
