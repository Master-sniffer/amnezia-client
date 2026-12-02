#ifndef WINDOWSAPPINCLUDEPROFILE_H
#define WINDOWSAPPINCLUDEPROFILE_H

#include <QByteArray>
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

    std::optional<AwgProfile> buildAwgProfile(const QByteArray &encoded);
    QHostAddress selectAwgPeerAddress(const QList<QHostAddress> &addresses);
}

#endif
