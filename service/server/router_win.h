#ifndef ROUTERWIN_H
#define ROUTERWIN_H

#include <QDebug>
#include <QHash>
#include <QNetworkInterface>
#include <QObject>
#include <QPair>
#include <QSettings>
#include <QString>
#include <QTimer>

#include "../client/platforms/windows/daemon/dnsutilswindows.h"

#include <WinSock2.h>  //includes Windows.h
#include <WS2tcpip.h>

#include <iphlpapi.h>
#include <IcmpAPI.h>
#include <stdio.h>
#include <stdlib.h>


#include <stdint.h>
//typedef uint8_t u8_t ;

//#ifndef WIN32_LEAN_AND_MEAN
//#define WIN32_LEAN_AND_MEAN
//#endif

/**
 * @brief The Router class - General class for handling ip routing
 */
class RouterWin : public QObject
{
    Q_OBJECT
public:
    static RouterWin& Instance();

    int routeAddList(const QString &gw, const QStringList &ips);
    bool clearSavedRoutes();
    int routeDeleteList(const QString &gw, const QStringList &ips);
    bool flushDns();
    void resetIpStack();

    bool StartRoutingIpv6();
    bool StopRoutingIpv6();
    static bool initializeXrayGuard();
    bool blockXrayIpv6(qint64 token);
    int prepareXrayTun(qint64 token, int uplink, bool fullTunnel);
    bool enableXrayRoutes(qint64 token, const QList<QHostAddress> &resolvers);
    bool disableXrayRoutes(qint64 token);
    bool releaseXrayGuard(qint64 token, qint64 nextTunnelToken = 0);

    bool createTun(const QString &dev, const QString &subnet);
    void suspendWcmSvc(bool suspend);
    bool updateResolvers(const QString& ifname, const QList<QHostAddress>& resolvers);
    bool restoreResolvers();

private:
    RouterWin(RouterWin const &) = delete;
    RouterWin& operator= (RouterWin const&) = delete;

    DWORD GetServicePid(LPCWSTR serviceName);
    BOOL ListProcessThreads(DWORD dwOwnerPID);
    BOOL EnableDebugPrivilege();
    BOOL InitNtFunctions();
    BOOL SuspendProcess(BOOL fSuspend, DWORD dwProcessId);

    static QNetworkInterface findLoopbackIface();
    bool acquireXrayGuard();
    bool clearXrayGuard();
    bool clampXrayTunMtus(NET_LUID tun);
    bool restoreXrayTunMtus();

private:
    RouterWin() {m_dnsUtil = new DnsUtilsWindows(this);}
    QMultiMap<QString, MIB_IPFORWARDROW> m_ipForwardRows;
    qint64 m_xrayToken = 0;
    QList<MIB_IPFORWARD_ROW2> m_xrayRoutes;
    QList<MIB_IPFORWARD_ROW2> m_xrayIpv6Blockers;
    QList<MIB_UNICASTIPADDRESS_ROW> m_xrayAddresses;
    NET_LUID m_xrayMtuInterface {};
    QList<QPair<ADDRESS_FAMILY, ULONG>> m_previousXrayMtus;
    bool m_suspended = false;
    DnsUtilsWindows *m_dnsUtil; 
};

#endif // ROUTERWIN_H
