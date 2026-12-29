#ifndef IPCSERVER_H
#define IPCSERVER_H

#include <QLocalServer>
#include <QObject>
#include <QRemoteObjectNode>
#include <QJsonObject>
#include "../client/daemon/interfaceconfig.h"
#include "../client/mozilla/pinghelper.h"

#include "ipc.h"
#include "ipcserverprocess.h"

#include "rep_ipc_interface_source.h"

class IpcServer : public IpcInterfaceSource
{
public:
    enum class Client {
        Standard,
        Installed
    };
    explicit IpcServer(QObject *parent = nullptr, Client client = Client::Standard);
    virtual int createPrivilegedProcess() override;
#ifdef Q_OS_LINUX
    void watchLinuxClient(QLocalSocket *socket);
#endif

    virtual int routeAddList(const QString &gw, const QStringList &ips) override;
    virtual bool clearSavedRoutes() override;
    virtual bool routeDeleteList(const QString &gw, const QStringList &ips) override;
    virtual bool flushDns() override;
    virtual void resetIpStack() override;
    virtual bool checkAndInstallDriver() override;
    virtual QStringList getTapList() override;
    virtual void cleanUp() override;
    virtual void clearLogs() override;
    virtual void setLogsEnabled(bool enabled) override;
    virtual bool createTun(const QString &dev, const QString &subnet) override;
    virtual bool deleteTun(const QString &dev) override;
    virtual bool StartRoutingIpv6() override;
    virtual bool StopRoutingIpv6() override;
    virtual bool disableAllTraffic() override;
    virtual bool addKillSwitchAllowedRange(QStringList ranges) override;
    virtual bool resetKillSwitchAllowedRange(QStringList ranges) override;
    virtual bool enablePeerTraffic(const QJsonObject &configStr) override;
    virtual bool enableKillSwitch(const QJsonObject &excludeAddr, int vpnAdapterIndex) override;
    virtual bool disableKillSwitch() override;
    virtual bool refreshKillSwitch( bool enabled ) override;
    virtual bool updateResolvers(const QString& ifname, const QList<QHostAddress>& resolvers) override;
    virtual bool restoreResolvers() override;
    virtual bool xrayStart(const QString& cfg) override;
    virtual bool xrayStop() override;
    virtual qint64 xrayStartOwned(const QString& cfg) override;
    qint64 xrayStartTunnel(const QString &cfg, const QString &peer, qint64 previousToken) override;
    virtual bool xrayStopOwned(qint64 token) override;
    virtual qint64 xrayCurrentToken() override;
    virtual bool isTcpPortAvailable(int port) override;
    virtual bool startNetworkCheck(const QString& serverIpv4Gateway, const QString& deviceIpv4Address) override;
    virtual bool stopNetworkCheck() override;

private:
    bool permitsDirect(const QJsonObject &config) const;
    const Client m_client;
    inline static int m_localpid = 0;

    struct ProcessDescriptor {
        ProcessDescriptor (QObject *parent = nullptr) {
            serverNode = QSharedPointer<QRemoteObjectHost>(new QRemoteObjectHost(parent));
            ipcProcess = QSharedPointer<IpcServerProcess>(new IpcServerProcess(parent));
            localServer = QSharedPointer<QLocalServer>(new QLocalServer(parent));
        }

        QSharedPointer<IpcServerProcess> ipcProcess;
        QSharedPointer<QRemoteObjectHost> serverNode;
        QSharedPointer<QLocalServer> localServer;
#ifdef Q_OS_WIN
        qint64 xrayOwner = 0;
#endif
    };

    QMap<int, ProcessDescriptor> m_processes;
#ifdef Q_OS_WIN
    qint64 m_windowsTunnelOwner = 0;
#endif
#ifdef Q_OS_LINUX
    void stopLinuxTunnel();
    qint64 m_linuxTunnelOwner = 0;
    int m_linuxClients = 0;
#endif
    PingHelper m_pingHelper;
};

#endif // IPCSERVER_H
