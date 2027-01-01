#ifndef VPNCONNECTION_H
#define VPNCONNECTION_H

#include <atomic>

#include <QObject>
#include <QMetaObject>
#include <QString>
#include <QScopedPointer>
#include <QRemoteObjectNode>
#include <QTimer>

#include "core/protocols/vpnProtocol.h"
#include "core/utils/errorCodes.h"
#include "core/utils/routeModes.h"
#include "core/utils/commonStructs.h"
#include "core/repositories/secureServersRepository.h"
#include "core/repositories/secureAppSettingsRepository.h"

#ifdef AMNEZIA_DESKTOP
#include "core/utils/ipcClient.h"
#endif

#ifdef Q_OS_ANDROID
#include "core/protocols/androidVpnProtocol.h"
#endif

using namespace amnezia;

#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
class WindowsAppIncludeProtocol;
#endif

class VpnConnection : public QObject
{
    Q_OBJECT

public:
    explicit VpnConnection(SecureServersRepository* serversRepository, SecureAppSettingsRepository* appSettingsRepository, QObject* parent = nullptr);
    ~VpnConnection() override;

    static QString bytesPerSecToText(quint64 bytes);

    ErrorCode lastError() const;
    ErrorCode appSplitTunnelingError(DockerContainer container = DockerContainer::None) const;
    Vpn::ConnectionState connectionState() const;
#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    bool hasAppIncludeSession() const { return m_windowsAppInclude.load(); }
    void resumeAppInclude(const QByteArray &owner, DockerContainer container, const QJsonObject &configuration,
                          const QStringList &paths);
#endif

    QSharedPointer<VpnProtocol> vpnProtocol() const;

    const QString &remoteAddress() const;
    void addSitesRoutes(const QString &gw, amnezia::RouteMode mode);

#ifdef Q_OS_ANDROID
    void restoreConnection();
#endif

public slots:
    void setRepositories(SecureServersRepository* serversRepository, SecureAppSettingsRepository* appSettingsRepository);
    void connectToVpn(const QString &serverId, DockerContainer container, const QJsonObject &vpnConfiguration,
                      const QByteArray &appIncludeOwner = {});
    void reconnectToVpn();
    void disconnectFromVpn();

    void onKillSwitchModeChanged(bool enabled);
    void shutdown();

    void setConnectionState(Vpn::ConnectionState state);

signals:
#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    void appPreparationFinished(const QByteArray &owner);
    void appIncludeRetryFinished();
#endif
    void bytesChanged(quint64 receivedBytes, quint64 sentBytes);
    void connectionStateChanged(Vpn::ConnectionState state);
    void connectionRejected(amnezia::ErrorCode error);
    void vpnProtocolError(amnezia::ErrorCode error);

    void serviceIsNotReady();

protected slots:
    void onBytesChanged(quint64 receivedBytes, quint64 sentBytes);
    void onConnectionStateChanged(Vpn::ConnectionState state);

protected:
    bool startProtocol();
    QSharedPointer<VpnProtocol> m_vpnProtocol;

private:
    struct AppRoutingPolicy
    {
        bool enabled = false;
        AppsRouteMode mode = AppsRouteMode::VpnAllApps;
        QVector<InstalledAppInfo> apps;
    };

    AppRoutingPolicy appRoutingPolicy() const;
    ErrorCode appRoutingError(const AppRoutingPolicy &policy, DockerContainer container) const;

    SecureServersRepository* m_serversRepository;
    SecureAppSettingsRepository* m_appSettingsRepository;

    QJsonObject m_vpnConfiguration;
    QJsonObject m_routeMode;
    QString m_remoteAddress;

#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    WindowsAppIncludeProtocol *createAppInclude(const QByteArray &owner, DockerContainer container,
                                                const QJsonObject &configuration, const QStringList &paths);
    std::atomic_bool m_windowsAppInclude = false;
#endif

    // Only for iOS for now, check counters
    QTimer m_checkTimer;

#ifdef Q_OS_ANDROID
   AndroidVpnProtocol* androidVpnProtocol = nullptr;

   AndroidVpnProtocol* createDefaultAndroidVpnProtocol();
   void createAndroidConnections();
#endif

   std::atomic<Vpn::ConnectionState> m_connectionState;

#ifdef AMNEZIA_DESKTOP
   bool m_disconnecting = false;
   void flushDnsAsync();
#endif

   void createProtocolConnections();

   void appendSplitTunnelingConfig(const AppRoutingPolicy &appPolicy);
   void appendKillSwitchConfig();
};

#endif // VPNCONNECTION_H
