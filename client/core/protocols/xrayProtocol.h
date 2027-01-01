#ifndef XRAYPROTOCOL_H
#define XRAYPROTOCOL_H

#include "QProcess"
#include <QtCore/qsharedpointer.h>
#include <QHostAddress>
#include <QList>

#include "core/utils/errorCodes.h"
#include "core/utils/routeModes.h"
#include "core/utils/commonStructs.h"
#include "core/utils/ipcClient.h"
#include "vpnProtocol.h"
#ifdef Q_OS_WIN
    #include "windowsXrayStartup.h"
#endif

class XrayProtocol : public VpnProtocol
{
public:
    XrayProtocol(const QJsonObject &configuration, QObject *parent = nullptr);
    virtual ~XrayProtocol() override;

    ErrorCode start() override;
    void stop() override;
#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    bool canStartAppInclude() const override
    {
        return m_xrayToken == 0 && !m_tun2socksProcess && m_handoffGeneration == 0
                && (isDisconnected() || (m_stopped && connectionState() == Vpn::Error));
    }
#endif
#ifdef Q_OS_WIN
    ErrorCode reconnect() override;
    bool managesTunnelRoutes() const override
    {
        return m_routeMode == amnezia::RouteMode::VpnAllSites;
    }
#endif

private:
    ErrorCode startSession(qint64 previousOwner, bool retry = false);
    ErrorCode setupRouting();
    ErrorCode startTun2Socks();
#ifdef Q_OS_WIN
    bool retryWindowsStartup(quint64 generation);
    bool stopWindowsOwner();
    void stopWindowsTun2Socks();
#endif

    QJsonObject m_xrayConfig;
    amnezia::RouteMode m_routeMode;
    QList<QHostAddress> m_dnsServers;
    QString m_remoteAddress;

    QString m_socksUser;
    QString m_socksPassword;
    int m_socksPort = 10808;

    QSharedPointer<IpcProcessInterfaceReplica> m_tun2socksProcess;
    int m_tun2socksRetryCount = 0;
#ifdef Q_OS_WIN
    quint64 m_tun2socksGeneration = 0;
    quint64 m_handoffGeneration = 0;
    WindowsXrayStartup m_startup;
    bool m_startupRetryAvailable = false;
#elif defined(Q_OS_LINUX)
    QMetaObject::Connection m_serviceState;
#endif
    static constexpr int maxTun2SocksRetries = 5;
    static constexpr int tun2socksRetryDelayMs = 400;

    // Owner token of the shared xray engine; a late stop with a stale token
    // won't kill an engine restarted by another consumer (e.g. the local proxy).
    qint64 m_xrayToken = 0;
};

#endif // XRAYPROTOCOL_H
