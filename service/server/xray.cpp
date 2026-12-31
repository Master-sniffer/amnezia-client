#include "xray.h"
#include "core/utils/networkUtilities.h"
#ifdef Q_OS_MAC
#include "router_mac.h"
#endif

#include <QDebug>
#include <QNetworkInterface>
#include <QCoreApplication>
#include <amnezia_xray.h>
#include <qdebug.h>

#ifdef Q_OS_DARWIN
    #include <arpa/inet.h>
    #include <cerrno>
    #include <cstddef>
    #include <cstdint>
    #include <cstring>
    #include <ifaddrs.h>
    #include <net/if.h>
    #include <netinet/in.h>
    #include <netinet/ip.h>
    #include <sys/socket.h>
#endif
#ifdef Q_OS_WIN
    #include <QCryptographicHash>
    #include <QDir>
    #include <QHostInfo>
    #include <QJsonArray>
    #include <QJsonDocument>
    #include <QJsonObject>
    #include <QUrl>
    #include <cstring>
    #include <limits>
    #include <winsock2.h>
    #include <ws2tcpip.h>

    #include "killswitch.h"
    #include "platforms/windows/daemon/windowsdaemon.h"
    #include "platforms/windows/daemon/windowsfirewall.h"
    #include "platforms/windows/windowsXrayRoute.h"
    #include "router_win.h"
    #include "xrayipv6routepolicy.h"
#endif
#ifdef Q_OS_LINUX
    #include "router.h"
    #include "xray_defs.h"
    #include <sys/socket.h>
#endif

namespace
{
    struct XrayBindings
    {
        decltype(&amnezia_xray_setsockcallback) setSockCallback;
        decltype(&amnezia_xray_setloghandler) setLogHandler;
        decltype(&amnezia_xray_configure) configure;
        decltype(&amnezia_xray_start) start;
        decltype(&amnezia_xray_stop) stop;
        decltype(&amnezia_xray_free) freeError;
    };

    const XrayBindings *xrayBindings()
    {
#ifdef Q_OS_WIN
        static const auto library = [] {
            const auto path = QDir::toNativeSeparators(QCoreApplication::applicationDirPath()
                                                       + QStringLiteral("/amnezia_xray.dll"));
            return LoadLibraryExW(reinterpret_cast<LPCWSTR>(path.utf16()), nullptr,
                                  LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        }();
        if (!library) {
            qWarning() << "Failed to load amnezia_xray.dll";
            return nullptr;
        }
        static const XrayBindings api {
            reinterpret_cast<decltype(XrayBindings::setSockCallback)>(
                    GetProcAddress(library, "amnezia_xray_setsockcallback")),
            reinterpret_cast<decltype(XrayBindings::setLogHandler)>(GetProcAddress(library, "amnezia_xray_setloghandler")),
            reinterpret_cast<decltype(XrayBindings::configure)>(GetProcAddress(library, "amnezia_xray_configure")),
            reinterpret_cast<decltype(XrayBindings::start)>(GetProcAddress(library, "amnezia_xray_start")),
            reinterpret_cast<decltype(XrayBindings::stop)>(GetProcAddress(library, "amnezia_xray_stop")),
            reinterpret_cast<decltype(XrayBindings::freeError)>(GetProcAddress(library, "amnezia_xray_free"))
        };
        if (!api.setSockCallback || !api.setLogHandler || !api.configure || !api.start || !api.stop || !api.freeError) {
            qWarning() << "Incomplete amnezia_xray.dll API";
            return nullptr;
        }
#else
        static const XrayBindings api {
            amnezia_xray_setsockcallback, amnezia_xray_setloghandler, amnezia_xray_configure,
            amnezia_xray_start,           amnezia_xray_stop,          amnezia_xray_free
        };
#endif
        return &api;
    }
}

#ifdef Q_OS_WIN
namespace
{
    QStringList configuredPeerHosts(const QJsonObject &config)
    {
        QStringList hosts;
        for (const auto &outbound : config.value(QStringLiteral("outbounds")).toArray()) {
            const auto settings = outbound.toObject().value(QStringLiteral("settings")).toObject();
            for (const auto &key : { QStringLiteral("vnext"), QStringLiteral("servers") }) {
                for (const auto &server : settings.value(key).toArray()) {
                    const auto address = server.toObject().value(QStringLiteral("address")).toString();
                    if (!address.isEmpty()) {
                        hosts.append(address);
                    }
                }
            }
        }
        hosts.removeDuplicates();
        return hosts;
    }

    bool bindUplink(SOCKET fd, int family, DWORD index)
    {
        const bool ipv6 = family == AF_INET6;
        const auto level = ipv6 ? IPPROTO_IPV6 : IPPROTO_IP;
        const auto option = ipv6 ? IPV6_UNICAST_IF : IP_UNICAST_IF;
        const DWORD value = ipv6 ? index : htonl(index);
        return setsockopt(fd, level, option, reinterpret_cast<const char *>(&value), sizeof(value)) == 0;
    }

    QByteArray appIncludeCredentials(quint16 port, const QString &username, const QString &password)
    {
        const auto user = username.toUtf8();
        const auto secret = password.toUtf8();
        if (port == 0 || user.size() != 16 || secret.size() != 32) {
            return {};
        }
        return QCryptographicHash::hash(QByteArray::number(port) + ':' + user + secret, QCryptographicHash::Sha256);
    }

    QPair<QString, QHostAddress> appIncludePin(const QJsonObject &config, const QJsonObject &outbound)
    {
        if (outbound.value(QStringLiteral("protocol")) != QStringLiteral("vless")) {
            return {};
        }
        const auto peers = outbound.value(QStringLiteral("settings")).toObject().value(QStringLiteral("vnext")).toArray();
        if (peers.size() != 1) {
            return {};
        }
        const auto name = peers.first().toObject().value(QStringLiteral("address")).toString();
        const QHostAddress literal(name);
        if (!literal.isNull()) {
            return { {}, literal };
        }
        const auto domain = QString::fromLatin1(QUrl::toAce(name));
        const auto address = WindowsXrayPeer::pinnedAddress(config, domain);
        if (domain.isEmpty() || address.isNull()) {
            return {};
        }
        return { domain, address };
    }

    QByteArray appIncludeCredentials(const QString &configuration, int &interfaceIndex, QPair<QString, QHostAddress> &pin)
    {
        constexpr int maximumSize = 1024 * 1024 + 4096;
        if (configuration.size() > maximumSize) {
            return {};
        }
        const auto encoded = configuration.toUtf8();
        if (encoded.size() > maximumSize) {
            return {};
        }
        const auto config = QJsonDocument::fromJson(encoded).object();
        const auto inbounds = config.value(QStringLiteral("inbounds")).toArray();
        const auto outbounds = config.value(QStringLiteral("outbounds")).toArray();
        if (inbounds.size() != 1 || outbounds.size() != 1) {
            return {};
        }
        pin = appIncludePin(config, outbounds.first().toObject());
        const auto stream = outbounds.first().toObject().value(QStringLiteral("streamSettings")).toObject();
        const auto uplink =
                stream.value(QStringLiteral("sockopt")).toObject().value(QStringLiteral("interface")).toString();
        const auto interfaces = QNetworkInterface::allInterfaces();
        for (const auto &adapter : interfaces) {
            if (!uplink.isEmpty() && adapter.humanReadableName() == uplink
                && adapter.flags().testFlag(QNetworkInterface::IsUp)) {
                interfaceIndex = adapter.index();
                break;
            }
        }
        if (interfaceIndex <= 0) {
            return {};
        }
        const auto inbound = inbounds.first().toObject();
        const auto settings = inbound.value(QStringLiteral("settings")).toObject();
        const auto accounts = settings.value(QStringLiteral("accounts")).toArray();
        const auto port = inbound.value(QStringLiteral("port")).toInt();
        if (inbound.value(QStringLiteral("protocol")).toString() != QStringLiteral("socks")
            || inbound.value(QStringLiteral("listen")).toString() != QStringLiteral("127.0.0.1")
            || settings.value(QStringLiteral("auth")).toString() != QStringLiteral("password") || accounts.size() != 1
            || port < 1 || port > (std::numeric_limits<quint16>::max)()) {
            return {};
        }
        const auto account = accounts.first().toObject();
        return appIncludeCredentials(static_cast<quint16>(port), account.value(QStringLiteral("user")).toString(),
                                     account.value(QStringLiteral("pass")).toString());
    }
}
#endif

qint64 Xray::start(const QString &cfg)
{
#ifdef Q_OS_WIN
    if (!m_appIncludeReservation.isEmpty()) {
        int interfaceIndex = 0;
        QPair<QString, QHostAddress> pin;
        if (m_appIncludeStartAttempted || appIncludeCredentials(cfg, interfaceIndex, pin) != m_appIncludeReservation) {
            return 0;
        }
        m_defaultIfaceIdx = interfaceIndex;
        if (pin.second.isNull() || !prepareAppIncludeSockets(pin.second.protocol() == QAbstractSocket::IPv6Protocol)) {
            return 0;
        }
        m_appIncludePin = pin;
        m_appIncludeStartAttempted = true;
    }
#endif
    if (m_currentToken != 0) {
        qDebug() << "Xray::start() engine is busy (token" << m_currentToken << "), stopping it for the new owner";
#if defined(Q_OS_WIN) || defined(Q_OS_LINUX)
        if (!stopAny()) {
            return 0;
        }
#else
        stopAny();
#endif
    }

    if (!startXray(cfg)) {
#ifdef Q_OS_WIN
        if (m_appIncludeReservation.isEmpty()) {
            stopXray();
        }
#endif
        return 0;
    }

    m_currentToken = ++m_lastToken;
    qDebug() << "Xray::start() engine started, owner token" << m_currentToken;
    return m_currentToken;
}

bool Xray::stop(qint64 token)
{
#ifdef Q_OS_WIN
    if (token == m_expiredStartup) {
        m_expiredStartup = 0;
    }
#endif
    if (m_currentToken == 0) {
        return true;
    }

    if (token == 0 || token != m_currentToken) {
        qDebug() << "Xray::stop() stale owner token" << token << "(current" << m_currentToken << "), ignoring";
        return true;
    }

    return stopAny();
}

bool Xray::stopAny()
{
#ifdef Q_OS_WIN
    return stopWindowsEngine(0);
#elif defined(Q_OS_LINUX)
    if (m_currentToken != 0 && !stopXray()) {
        return false;
    }
    m_currentToken = 0;
    return Router::StartRoutingIpv6();
#else
    if (m_currentToken == 0) {
        return true;
    }
    m_currentToken = 0;
    return stopXray();
#endif
}

qint64 Xray::currentToken() const
{
    return m_currentToken;
}

#ifdef Q_OS_WIN
Xray::Xray()
{
    QObject::connect(&m_tunnelWatchdog, &QTimer::timeout, [this] {
        if (m_tunnelPeer.isNull()) {
            return;
        }
        const auto retryOwner =
                m_windowsTunnelMode == XrayIpv6RoutePolicy::TunnelMode::Unset ? m_tunnelWatchdog.retryOwner() : 0;
        if (m_tunnelWatchdog.extendOrExpireStartup()) {
            qInfo() << "Windows Xray tunnel still starting with a connected tun2socks client, allowing 30 more seconds";
            return;
        }
        qWarning() << "Windows Xray tunnel watchdog expired after" << m_tunnelWatchdog.interval() << "ms";
        if (!stopWindowsEngine(0)) {
            qWarning() << "Failed to clean up an incomplete Windows Xray transition";
        } else {
            m_expiredStartup = retryOwner;
        }
    });
}

bool Xray::guardTransition(bool enabled)
{
    if (m_transitionGuarded == enabled) {
        return true;
    }
    auto *firewall = WindowsFirewall::create(KillSwitch::instance());
    if (!firewall || !firewall->guardXrayTransition(enabled)) {
        return false;
    }
    m_transitionGuarded = enabled;
    return true;
}

bool Xray::stopWindowsEngine(qint64 nextTunnelToken)
{
    m_expiredStartup = 0;
    if (!m_appIncludeReservation.isEmpty()) {
        return false;
    }
    if (m_currentToken == 0) {
        return true;
    }

    if (nextTunnelToken > 0 && !m_tunnelPeer.isNull()
        && (m_tunnelKillSwitch || KillSwitch::instance()->isStrictKillSwitchEnabled()) && !guardTransition(true)) {
        return false;
    }
    if (!m_tunnelPeer.isNull()) {
        m_tunnelReady = false;
        m_tunnelWatchdog.retryCleanup();
    }
    const auto ownerToken = m_currentToken;
    if (!WindowsDaemon::instance()->releaseXraySplitTunnel(ownerToken)) {
        return false;
    }
    if (m_tunnelDns && !RouterWin::Instance().restoreResolvers()) {
        return false;
    }
    m_tunnelDns = false;
    if (!RouterWin::Instance().disableXrayRoutes(ownerToken) || !stopXray()) {
        return false;
    }
    if (m_tunnelKillSwitch && !KillSwitch::instance()->disableKillSwitch()) {
        return false;
    }
    m_tunnelKillSwitch = false;
    if (!RouterWin::Instance().releaseXrayGuard(ownerToken, nextTunnelToken)) {
        return false;
    }
    if (!nextTunnelToken && !guardTransition(false)) {
        return false;
    }
    m_tunnelWatchdog.disarm();
    m_tunnelPeer.clear();
    m_tunnelUplinkLuid = 0;
    m_windowsTunnelMode = XrayIpv6RoutePolicy::TunnelMode::Unset;
    m_currentToken = 0;
    return true;
}

qint64 Xray::startTunnel(const QString &config, const QHostAddress &peer, qint64 previousToken)
{
    if (peer.isNull() || !m_appIncludeReservation.isEmpty() || !RouterWin::initializeXrayGuard()) {
        return 0;
    }

    using WindowsXrayPeer::Route;
    int uplinkIndex = NetworkUtilities::AdapterIndexTo(peer);
    quint64 expectedLuid = 0;
    auto adapter = QNetworkInterface::interfaceFromIndex(uplinkIndex);
    if (!m_tunnelPeer.isNull() && WindowsXrayPeer::route(adapter) == Route::Tunnel) {
        if (previousToken && m_windowsTunnelMode == XrayIpv6RoutePolicy::TunnelMode::Full) {
            const auto candidate = WindowsXrayPeer::coveredUplink(peer, m_tunnelUplinkLuid);
            uplinkIndex = candidate.index;
            expectedLuid = candidate.luid;
        } else {
            uplinkIndex = tunnelUplink(m_currentToken, m_tunnelPeer);
            expectedLuid = m_tunnelUplinkLuid;
        }
        adapter = QNetworkInterface::interfaceFromIndex(uplinkIndex);
    }
    NET_LUID uplink {};
    if (uplinkIndex <= 0 || WindowsXrayPeer::route(adapter) != Route::Uplink
        || ConvertInterfaceIndexToLuid(uplinkIndex, &uplink) != NO_ERROR
        || (expectedLuid && expectedLuid != uplink.Value)) {
        return 0;
    }

    if (peer.protocol() == QAbstractSocket::IPv6Protocol) {
        const auto profile = QJsonDocument::fromJson(config.toUtf8()).object();
        const auto resolve = [&profile](const QString &host) {
            const auto pin = WindowsXrayPeer::tunnelPin(profile, host);
            return pin.isNull() ? QHostInfo::fromName(host).addresses() : QList<QHostAddress> { pin };
        };
        if (!XrayIpv6RoutePolicy::isConfiguredPeer(peer, configuredPeerHosts(profile), resolve)) {
            return 0;
        }
        SOCKADDR_INET destination {};
        destination.si_family = AF_INET6;
        const auto address = peer.toIPv6Address();
        std::memcpy(&destination.Ipv6.sin6_addr, address.c, sizeof(address.c));
        MIB_IPFORWARD_ROW2 uplinkRoute {};
        SOCKADDR_INET source {};
        if (const auto status = GetBestRoute2(nullptr, uplinkIndex, nullptr, &destination, 0, &uplinkRoute, &source);
            status != NO_ERROR || uplinkRoute.InterfaceLuid.Value != uplink.Value || uplinkRoute.Loopback
            || source.si_family != AF_INET6) {
            qWarning() << "Failed to resolve IPv6 uplink for Xray peer" << status;
            return 0;
        }

        const SOCKET probe = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
        if (probe == INVALID_SOCKET) {
            return 0;
        }
        const bool bound = bindUplink(probe, AF_INET6, uplinkIndex);
        closesocket(probe);
        if (!bound) {
            return 0;
        }
    }

    const bool retry =
            XrayIpv6RoutePolicy::canRetryStartup(previousToken, m_currentToken, m_lastToken, m_expiredStartup,
                                                 m_windowsTunnelMode, m_tunnelWatchdog.retryOwner() == previousToken);
    if (!retry && !XrayIpv6RoutePolicy::canStartTunnel(previousToken, m_currentToken, m_tunnelReady)) {
        return 0;
    }
    if (retry) {
        qInfo() << "Retrying Windows Xray startup after" << (m_currentToken ? "helper exit" : "startup cleanup");
    }
    const auto token = ++m_lastToken;
    if (!stopWindowsEngine(token)) {
        return 0;
    }
    m_currentToken = token;
    m_tunnelPeer = peer;
    m_tunnelWatchdog.waitForRoutes(token, previousToken == 0);
    m_defaultIfaceIdx = uplinkIndex;
    m_tunnelUplinkLuid = uplink.Value;
    if (!RouterWin::Instance().blockXrayIpv6(token) || !startXray(config)) {
        if (!stopWindowsEngine(0)) {
            qWarning() << "Failed to roll back Xray tunnel startup";
        }
        return 0;
    }
    return token;
}

void Xray::watchTunnelHelper(qint64 owner, const QLocalSocket *control, QProcess *helper)
{
    m_tunnelWatchdog.watchTun2Socks(owner, control, helper);
}

int Xray::tunnelUplink(qint64 token, const QHostAddress &peer) const
{
    NET_LUID current {};
    if (!XrayIpv6RoutePolicy::canConfigure(token, m_currentToken, !m_appIncludeReservation.isEmpty()) || peer.isNull()
        || peer != m_tunnelPeer || m_defaultIfaceIdx <= 0
        || ConvertInterfaceIndexToLuid(m_defaultIfaceIdx, &current) != NO_ERROR || current.Value != m_tunnelUplinkLuid) {
        return -1;
    }
    return m_defaultIfaceIdx;
}

int Xray::prepareTunnel(qint64 token, bool fullTunnel)
{
    using namespace XrayIpv6RoutePolicy;
    const auto mode = fullTunnel ? TunnelMode::Full : TunnelMode::Legacy;
    const auto uplink = tunnelUplink(token, m_tunnelPeer);
    if (m_tunnelReady || uplink <= 0 || !canPrepareMode(m_windowsTunnelMode, mode)) {
        return -1;
    }
    m_windowsTunnelMode = mode;
    return RouterWin::Instance().prepareXrayTun(token, uplink, fullTunnel);
}

bool Xray::finishTunnel(qint64 token, const QList<QHostAddress> &resolvers)
{
    using namespace XrayIpv6RoutePolicy;
    if (m_tunnelReady || tunnelUplink(token, m_tunnelPeer) <= 0 || m_windowsTunnelMode == TunnelMode::Unset) {
        return false;
    }
    if (m_windowsTunnelMode == TunnelMode::Full
        && (!RouterWin::Instance().enableXrayRoutes(token, resolvers) || !configureTunnelDns(token, resolvers))) {
        return false;
    }
    if (!guardTransition(false)) {
        return false;
    }
    m_tunnelWatchdog.disarm();
    m_tunnelReady = true;
    return true;
}

bool Xray::configureTunnelDns(qint64 token, const QList<QHostAddress> &resolvers)
{
    if (!XrayIpv6RoutePolicy::canConfigure(token, m_currentToken, !m_appIncludeReservation.isEmpty())
        || m_windowsTunnelMode == XrayIpv6RoutePolicy::TunnelMode::Unset) {
        return false;
    }
    m_tunnelDns = true;
    return RouterWin::Instance().updateResolvers(QStringLiteral("tun2"), resolvers);
}

bool Xray::ownTunnelKillSwitch(qint64 token)
{
    if (tunnelUplink(token, m_tunnelPeer) <= 0) {
        return false;
    }
    m_tunnelKillSwitch = true;
    return true;
}

bool Xray::reserveForAppInclude(quint16 port, const QString &username, const QString &password, bool renew)
{
    const auto credentials = appIncludeCredentials(port, username, password);
    if (credentials.isEmpty() || (renew && !releaseAppInclude())) {
        return false;
    }
    if (m_currentToken != 0 || !m_appIncludeReservation.isEmpty()) {
        return false;
    }
    m_appIncludeReservation = credentials;
    return true;
}

bool Xray::ownsAppInclude(qint64 token, quint16 port, const QString &username, const QString &password,
                          const QHostAddress &peer, const QString &uplink) const
{
    return token != 0 && token == m_currentToken && !m_appIncludeReservation.isEmpty() && m_appIncludePin.second == peer
            && m_appIncludeSocketBound && !m_appIncludeSocketFailed
            && QNetworkInterface::interfaceFromIndex(m_defaultIfaceIdx).humanReadableName() == uplink
            && appIncludeCredentials(port, username, password) == m_appIncludeReservation;
}

bool Xray::prepareAppIncludeSockets(bool ipv6)
{
    const int family = ipv6 ? AF_INET6 : AF_INET;
    const auto probe = socket(family, SOCK_STREAM, IPPROTO_TCP);
    if (probe == INVALID_SOCKET) {
        return false;
    }
    const bool bound = bindUplink(probe, family, m_defaultIfaceIdx);
    closesocket(probe);
    if (bound) {
        m_appIncludeFamily = family;
    }
    return bound;
}

bool Xray::appIncludeSocketFailed() const
{
    return m_appIncludeSocketFailed;
}

QString Xray::appIncludeDomain(const QHostAddress &address) const
{
    return address == m_appIncludePin.second ? m_appIncludePin.first : QString();
}

bool Xray::releaseAppInclude()
{
    if (m_appIncludeReservation.isEmpty() || (m_appIncludeStartAttempted && !stopXray())) {
        return false;
    }
    m_currentToken = 0;
    m_appIncludeReservation.clear();
    m_appIncludePin = {};
    m_appIncludeFamily = AF_UNSPEC;
    m_appIncludeSocketBound = false;
    m_appIncludeSocketFailed = false;
    m_appIncludeStartAttempted = false;
    return true;
}
#endif

bool Xray::startXray(const QString &cfg)
{
    qDebug() << "Xray::startXray()";
    const auto api = xrayBindings();
    if (!api) {
        return false;
    }
#ifdef Q_OS_WIN
    const bool pinned = !m_appIncludeReservation.isEmpty() || !m_tunnelPeer.isNull();
    const auto defaultIface = pinned ? QNetworkInterface::interfaceFromIndex(m_defaultIfaceIdx)
                                     : NetworkUtilities::getGatewayAndIface().second;
    if (pinned && !defaultIface.isValid()) {
        return false;
    }
#else
    const auto gatewayAndIface = NetworkUtilities::getGatewayAndIface();
    const QNetworkInterface defaultIface = gatewayAndIface.second;
#endif
#ifdef Q_OS_LINUX
    m_defaultIfaceName = defaultIface.name().toUtf8();
#else
    m_defaultIfaceIdx = defaultIface.index();
#endif
    if (defaultIface.index() > 0) {
        qDebug() << "[xray] using uplink interface:" << defaultIface.name() << "(" << defaultIface.index() << ")";
    }

#ifdef Q_OS_MAC
    m_uplinkIfaceName = defaultIface.name();
    m_uplinkGateway = gatewayAndIface.first;
    if (!m_uplinkIfaceName.isEmpty()) {
        const bool installed = RouterMac::Instance().routeAddXray(m_uplinkIfaceName, m_uplinkGateway);
        if (!installed) {
            qWarning() << "[xray] failed to install xray routes on" << m_uplinkIfaceName;
        }
    }
#endif

    if (!m_sockCallbackRegistered) {
        if (auto err = api->setSockCallback(ctxSockCallback, this); err != nullptr) {
            qDebug() << "[xray] sockopt failed: " << err;
            api->freeError(err);
            return false;
        }
        m_sockCallbackRegistered = true;
    }

    api->setLogHandler(ctxLogHandler, this);

    QByteArray bytes = cfg.toUtf8();
    if (auto err = api->configure(bytes.data()); err != nullptr) {
        qDebug() << "[xray] configuration failed: " << err;
        api->freeError(err);
        return false;
    }

    if (auto err = api->start(); err != nullptr) {
        qDebug() << "[xray] failed to start: " << err;
        api->freeError(err);
        return false;
    }

    return true;
}

bool Xray::stopXray()
{
    qDebug() << "Xray::stopXray()";
    const auto api = xrayBindings();
    if (!api) {
        return true;
    }
    bool success = true;
    if (auto err = api->stop(); err != nullptr) {
        qDebug() << "[xray] failed to stop: " << err;
        api->freeError(err);
        success = false;
    }

#ifdef Q_OS_MAC
    if (!m_uplinkIfaceName.isEmpty()) {
        RouterMac::Instance().routeDeleteXray(m_uplinkIfaceName, m_uplinkGateway);
    }
    m_uplinkIfaceName.clear();
    m_uplinkGateway.clear();
#endif

    return success;
}

void Xray::logHandler(char* str)
{
    QMetaObject::invokeMethod(qApp, [str = QString::fromUtf8(str)] {
        qDebug() << "[xray]" << str;
    }, Qt::QueuedConnection);
}

void Xray::sockCallback(uintptr_t fd)
{
#ifdef Q_OS_MAC
    if (m_defaultIfaceIdx > 0) {
        setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &m_defaultIfaceIdx, sizeof(m_defaultIfaceIdx));
        setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &m_defaultIfaceIdx, sizeof(m_defaultIfaceIdx));
    }
#endif
#ifdef Q_OS_WIN
    if (const int index = m_defaultIfaceIdx.load(); index > 0) {
        const bool ipv6 = bindUplink(fd, AF_INET6, index);
        const bool ipv4 = bindUplink(fd, AF_INET, index);
        const auto family = m_appIncludeFamily.load();
        if ((family == AF_INET && !ipv4) || (family == AF_INET6 && !ipv6)) {
            m_appIncludeSocketFailed = true;
        } else if (family == AF_INET || family == AF_INET6) {
            m_appIncludeSocketBound = true;
        }
    }
#endif
#ifdef Q_OS_LINUX
    if (!m_defaultIfaceName.isEmpty()) {
        setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, m_defaultIfaceName.data(), m_defaultIfaceName.size());
        setsockopt(fd, SOL_SOCKET, SO_MARK, &amnezia::xray::xrayTrafficMark, sizeof(amnezia::xray::xrayTrafficMark));
    }
#endif
}
