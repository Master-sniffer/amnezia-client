#ifndef XRAY_H
#define XRAY_H

#include <QString>
#include <QStringList>
#ifdef Q_OS_WIN
    #include "xrayipv6routepolicy.h"
    #include <QByteArray>
    #include <QHostAddress>
    #include <QPair>
    #include <atomic>
#endif

class Xray
{
public:
    static Xray& getInstance()
    {
        static Xray instance;
        return instance;
    }

    // The engine is shared between consumers (VPN protocol, local proxy).
    // start() returns an owner token; stop(token) is a no-op unless the token
    // still owns the running engine, so a late teardown can't kill a newer owner.
    qint64 start(const QString& cfg);
    bool stop(qint64 token);
    bool stopAny();
    qint64 currentToken() const;

#ifdef Q_OS_WIN
    bool prepareFullTunnelIpv6(qint64 token, int tunIndex, int uplinkIndex, const QHostAddress &peer);
    bool enableFullTunnelIpv6(qint64 token);
    bool prepareLegacyTunnelIpv6(qint64 token);
    bool configureTunnelDns(qint64 token, const QList<QHostAddress> &resolvers);
    bool ownTunnelKillSwitch(qint64 token);
    bool reserveForAppInclude(quint16 port, const QString &username, const QString &password, bool renew = false);
    bool ownsAppInclude(qint64 token, quint16 port, const QString &username, const QString &password,
                        const QHostAddress &peer, const QString &uplink) const;
    bool appIncludeSocketFailed() const;
    QString appIncludeDomain(const QHostAddress &address) const;
    bool releaseAppInclude();
#endif

private:
    bool startXray(const QString &cfg);
    bool stopXray();

    qint64 m_currentToken = 0;
    qint64 m_lastToken = 0;
#ifdef Q_OS_WIN
    bool prepareAppIncludeSockets(bool ipv6);
    QByteArray m_appIncludeReservation;
    QStringList m_fullTunnelPeerHosts;
    bool m_tunnelKillSwitch = false;
    bool m_tunnelDns = false;
    XrayIpv6RoutePolicy::TunnelMode m_windowsTunnelMode = XrayIpv6RoutePolicy::TunnelMode::Unset;
    QPair<QString, QHostAddress> m_appIncludePin;
    bool m_appIncludeStartAttempted = false;
    std::atomic<int> m_appIncludeFamily { 0 };
    std::atomic_bool m_appIncludeSocketBound { false };
    std::atomic_bool m_appIncludeSocketFailed { false };
#endif

    static void ctxSockCallback(uintptr_t fd, void* ctx) {
        reinterpret_cast<Xray*>(ctx)->sockCallback(fd);
    }
    static void ctxLogHandler(char* str, void* ctx) {
        reinterpret_cast<Xray*>(ctx)->logHandler(str);
    }

    void sockCallback(uintptr_t fd);
    void logHandler(char* str);

#ifdef Q_OS_LINUX
    QByteArray m_defaultIfaceName;
#else
    int m_defaultIfaceIdx = 0;
#endif

#ifdef Q_OS_MAC
    QString m_uplinkIfaceName;
    QString m_uplinkGateway;
#endif
};

#endif // XRAY_H
