#include "vpnConnection.h"

#include <QDebug>
#include <QEventLoop>
#include <QFile>
#include <QHostInfo>
#include <QJsonObject>
#include <QObject>
#include <QScopeGuard>
#include <QScopedValueRollback>
#include <QSharedPointer>
#include <QString>
#include <QStringList>
#include <QTimer>

#include <core/configurators/openVpnConfigurator.h>
#include <core/configurators/wireguardConfigurator.h>

#ifdef AMNEZIA_DESKTOP
    #include "core/utils/ipcClient.h"
    #include <core/protocols/wireGuardProtocol.h>
    #include <QRemoteObjectPendingCallWatcher>
#endif

#ifdef Q_OS_ANDROID
    #include "platforms/android/android_controller.h"
    #include <QThread>

#endif

#if defined(Q_OS_IOS) || defined(MACOS_NE)
    #include "platforms/ios/ios_controller.h"
#endif

#include "core/utils/networkUtilities.h"
#include "core/utils/serverConfigUtils.h"
#include "vpnConnection.h"

#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    #include "core/protocols/windowsAppIncludeProtocol.h"
    #include <chrono>
#endif

using namespace ProtocolUtils;

VpnConnection::VpnConnection(SecureServersRepository* serversRepository, SecureAppSettingsRepository* appSettingsRepository, QObject *parent)
    : QObject(parent),
      m_serversRepository(serversRepository),
      m_appSettingsRepository(appSettingsRepository),
      m_checkTimer(this),
      m_connectionState(Vpn::ConnectionState::Disconnected)
{
#if defined(Q_OS_IOS) || defined(MACOS_NE)
    m_checkTimer.setInterval(1000);
    connect(IosController::Instance(), &IosController::connectionStateChanged, this, &VpnConnection::setConnectionState);
    connect(IosController::Instance(), &IosController::bytesChanged, this, &VpnConnection::onBytesChanged);
#endif
}

VpnConnection::~VpnConnection()
{
}

void VpnConnection::onBytesChanged(quint64 receivedBytes, quint64 sentBytes)
{
    emit bytesChanged(receivedBytes, sentBytes);
}

void VpnConnection::onKillSwitchModeChanged(bool enabled)
{
#ifdef AMNEZIA_DESKTOP
    IpcClient::withInterface([enabled](QSharedPointer<IpcInterfaceReplica> iface){
        QRemoteObjectPendingReply<bool> reply = iface->refreshKillSwitch(enabled);
        if (reply.waitForFinished() && reply.returnValue())
            qDebug() << "VpnConnection::onKillSwitchModeChanged: Killswitch refreshed";
        else
            qWarning() << "VpnConnection::onKillSwitchModeChanged: Failed to execute remote refreshKillSwitch call";
    });
#endif
}

void VpnConnection::onConnectionStateChanged(Vpn::ConnectionState state)
{
#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    if (m_windowsAppInclude) {
        return;
    }
#endif
#ifdef AMNEZIA_DESKTOP
    if (state != Vpn::Connected && state != Vpn::Disconnected && state != Vpn::Error) {
        return;
    }
    #ifdef Q_OS_WIN
    if (state == Vpn::Disconnected && m_vpnProtocol && m_vpnProtocol->managesTunnelRoutes()) {
        flushDnsAsync();
        return;
    }
    #endif
    if (!m_serversRepository || !m_appSettingsRepository) {
        qCritical() << "VpnConnection::onConnectionStateChanged: repositories not initialized";
        return;
    }

    const QString defaultServerId = m_serversRepository->defaultServerId();
    DockerContainer container = DockerContainer::None;
    switch (m_serversRepository->serverKind(defaultServerId)) {
    case serverConfigUtils::ConfigType::SelfHostedAdmin: {
        const auto cfg = m_serversRepository->selfHostedAdminConfig(defaultServerId);
        if (cfg.has_value()) {
            container = cfg->defaultContainer;
        }
        break;
    }
    case serverConfigUtils::ConfigType::SelfHostedUser: {
        const auto cfg = m_serversRepository->selfHostedUserConfig(defaultServerId);
        if (cfg.has_value()) {
            container = cfg->defaultContainer;
        }
        break;
    }
    case serverConfigUtils::ConfigType::Native: {
        const auto cfg = m_serversRepository->nativeConfig(defaultServerId);
        if (cfg.has_value()) {
            container = cfg->defaultContainer;
        }
        break;
    }
    case serverConfigUtils::ConfigType::AmneziaPremiumV2:
    case serverConfigUtils::ConfigType::AmneziaFreeV3:
    case serverConfigUtils::ConfigType::ExternalPremium: {
        const auto cfg = m_serversRepository->apiV2Config(defaultServerId);
        if (cfg.has_value()) {
            container = cfg->defaultContainer;
        }
        break;
    }
    case serverConfigUtils::ConfigType::AmneziaPremiumV1:
    case serverConfigUtils::ConfigType::AmneziaFreeV2:
        break;
    case serverConfigUtils::ConfigType::Invalid:
    default:
        break;
    }

    IpcClient::withInterface([&](QSharedPointer<IpcInterfaceReplica> iface) {
        switch (state) {
            case Vpn::ConnectionState::Connected: {
    #ifdef Q_OS_WIN
                const bool managed = m_vpnProtocol && m_vpnProtocol->managesTunnelRoutes();
    #else
                constexpr bool managed = false;
    #endif
                if (!managed) {
                    iface->resetIpStack();
                }

                auto flushDns = iface->flushDns();
                if (flushDns.waitForFinished() && flushDns.returnValue())
                    qDebug() << "VpnConnection::onConnectionStateChanged: Successfully flushed DNS";
                else
                    qWarning() << "VpnConnection::onConnectionStateChanged: Failed to flush DNS";

                if (managed) {
                    break;
                }
                if (!ContainerUtils::isAwgContainer(container) && container != DockerContainer::WireGuard) {
                    QString dns1 = m_vpnConfiguration.value(configKey::dns1).toString();
                    QString dns2 = m_vpnConfiguration.value(configKey::dns2).toString();

    #ifdef Q_OS_MACOS
                    if (!m_appSettingsRepository->isSitesSplitTunnelingEnabled() || m_appSettingsRepository->routeMode() != amnezia::RouteMode::VpnAllExceptSites) {
                        iface->routeAddList(m_vpnProtocol->vpnGateway(), QStringList() << dns1 << dns2);
                    }
    #else
                    iface->routeAddList(m_vpnProtocol->vpnGateway(), QStringList() << dns1 << dns2);
    #endif

                    if (m_appSettingsRepository->isSitesSplitTunnelingEnabled()) {
                        iface->routeDeleteList(m_vpnProtocol->vpnGateway(), QStringList() << "0.0.0.0");
                        RouteMode routeMode = m_appSettingsRepository->routeMode();
                        if (routeMode == amnezia::RouteMode::VpnOnlyForwardSites) {
                            QTimer::singleShot(1000, m_vpnProtocol.data(),
                                               [this, routeMode]() { addSitesRoutes(m_vpnProtocol->vpnGateway(), routeMode); });
                        } else if (routeMode == amnezia::RouteMode::VpnAllExceptSites) {
                            iface->routeAddList(m_vpnProtocol->vpnGateway(), QStringList() << "0.0.0.0/1");
                            iface->routeAddList(m_vpnProtocol->vpnGateway(), QStringList() << "128.0.0.0/1");

                            iface->routeAddList(m_vpnProtocol->routeGateway(), QStringList() << remoteAddress());
    #ifdef Q_OS_MACOS
                            iface->routeAddList(m_vpnProtocol->routeGateway(), QStringList() << dns1 << dns2);
    #endif
                            addSitesRoutes(m_vpnProtocol->routeGateway(), routeMode);
                        }
                    }
                }
            } break;
            case Vpn::ConnectionState::Disconnected:
            case Vpn::ConnectionState::Error: {
                auto flushDns = iface->flushDns();
                if (flushDns.waitForFinished() && flushDns.returnValue())
                    qDebug() << "VpnConnection::onConnectionStateChanged: Successfully flushed DNS";
                else
                    qWarning() << "VpnConnection::onConnectionStateChanged: Failed to flush DNS";

    #ifdef Q_OS_WIN
                if (m_vpnProtocol && m_vpnProtocol->managesTunnelRoutes()) {
                    break;
                }
    #endif
                auto clearSavedRoutes = iface->clearSavedRoutes();
                if (clearSavedRoutes.waitForFinished() && clearSavedRoutes.returnValue())
                    qDebug() << "VpnConnection::onConnectionStateChanged: Successfully cleared saved routes";
                else
                    qWarning() << "VpnConnection::onConnectionStateChanged: Failed to clear saved routes";
            } break;
            default:
                break;
        }
    });
#endif

#if defined(Q_OS_IOS) || defined(MACOS_NE)
    if (state == Vpn::ConnectionState::Connected ||
        state == Vpn::ConnectionState::Connecting ||
        state == Vpn::ConnectionState::Reconnecting) {
        m_checkTimer.start();
    } else {
        m_checkTimer.stop();
    }
#endif
}

const QString &VpnConnection::remoteAddress() const
{
    return m_remoteAddress;
}

void VpnConnection::setRepositories(SecureServersRepository* serversRepository, SecureAppSettingsRepository* appSettingsRepository)
{
    m_serversRepository = serversRepository;
    m_appSettingsRepository = appSettingsRepository;
}

void VpnConnection::addSitesRoutes(const QString &gw, amnezia::RouteMode mode)
{
#ifdef AMNEZIA_DESKTOP
    if (!m_appSettingsRepository) {
        qCritical() << "VpnConnection::addSitesRoutes: repositories not initialized";
        return;
    }

    QStringList ips;
    QStringList sites;
    const QVariantMap &m = m_appSettingsRepository->vpnSites(mode);
    for (auto i = m.constBegin(); i != m.constEnd(); ++i) {
        if (NetworkUtilities::checkIpSubnetFormat(i.key())) {
            ips.append(i.key());
        } else {
            const QStringList siteIps = SecureAppSettingsRepository::siteIpList(i.value());
            for (const QString &ip : siteIps) {
                if (NetworkUtilities::checkIpSubnetFormat(ip)) {
                    ips.append(ip);
                }
            }
            sites.append(i.key());
        }
    }
    ips.removeDuplicates();

    IpcClient::withInterface([&](QSharedPointer<IpcInterfaceReplica> iface) {
        iface->routeAddList(gw, ips);
    });

    auto remainingLookups = QSharedPointer<int>::create(sites.size());
    auto needFlush = QSharedPointer<bool>::create(false);

    // re-resolve domains
    for (const QString &site : sites) {
        const auto &cbResolv = [this, site, gw, mode, ips, remainingLookups, needFlush](const QHostInfo &hostInfo) {
            QStringList resolvedIps;
            for (const QHostAddress &addr : hostInfo.addresses()) {
                if (addr.protocol() == QAbstractSocket::NetworkLayerProtocol::IPv4Protocol) {
                    resolvedIps.append(addr.toString());
                }
            }
            resolvedIps.removeDuplicates();
            qDebug() << "[SplitTunneling] addSitesRoutes resolved" << site << "->" << resolvedIps;

            QStringList newIps;
            for (const QString &ip : resolvedIps) {
                if (!ips.contains(ip)) {
                    IpcClient::withInterface([gw, ip](QSharedPointer<IpcInterfaceReplica> iface) {
                        iface->routeAddList(gw, QStringList() << ip);
                    });
                    newIps.append(ip);
                }
            }

            if (!newIps.isEmpty()) {
                m_appSettingsRepository->addVpnSite(mode, site, newIps);
                *needFlush = true;
            }

            if (--(*remainingLookups) > 0)
                return;

            if (!*needFlush)
                return;

            // Async flush: never waitForFinished() here — that re-enters the event loop and
            // can re-enter this QHostInfo callback until the stack overflows (0xc00000fd).
            flushDnsAsync();
        };
        QHostInfo::lookupHost(site, this, cbResolv);
    }
#endif
}

#ifdef AMNEZIA_DESKTOP
void VpnConnection::flushDnsAsync()
{
    IpcClient::withInterface([this](QSharedPointer<IpcInterfaceReplica> iface) {
        auto *watcher = new QRemoteObjectPendingCallWatcher(iface->flushDns(), this);
        connect(watcher, &QRemoteObjectPendingCallWatcher::finished, this, [](QRemoteObjectPendingCallWatcher *call) {
            if (call->error() != QRemoteObjectPendingCall::NoError || !call->returnValue().toBool()) {
                qWarning() << "VpnConnection: Failed to flush DNS";
            }
            call->deleteLater();
        });
    });
}
#endif

QSharedPointer<VpnProtocol> VpnConnection::vpnProtocol() const
{
    return m_vpnProtocol;
}

void VpnConnection::shutdown()
{
    if (m_vpnProtocol) {
        m_vpnProtocol->disconnect();
    }
#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    if (m_windowsAppInclude && m_vpnProtocol) {
        const auto protocol = m_vpnProtocol;
        QEventLoop stopping;
        connect(protocol.get(), &VpnProtocol::connectionStateChanged, &stopping, [&stopping](Vpn::ConnectionState state) {
            if (state == Vpn::Disconnected) {
                stopping.quit();
            }
        });
        disconnectFromVpn();
        if (!protocol->isDisconnected()) {
            QTimer::singleShot(std::chrono::seconds(20), &stopping, &QEventLoop::quit);
            stopping.exec(QEventLoop::ExcludeUserInputEvents);
            if (!protocol->isDisconnected()) {
                qWarning() << "Application include shutdown was not confirmed by the service";
            }
        }
        m_vpnProtocol.reset();
        m_windowsAppInclude = false;
        return;
    }
#endif
    disconnectFromVpn();
}

ErrorCode VpnConnection::lastError() const
{
#ifdef Q_OS_ANDROID
    return ErrorCode::AndroidError;
#endif

    if (m_vpnProtocol.isNull()) {
        return ErrorCode::InternalError;
    }

    return m_vpnProtocol.data()->lastError();
}

Vpn::ConnectionState VpnConnection::connectionState() const
{
    return m_connectionState.load();
}

ErrorCode VpnConnection::appRoutingError(const AppRoutingPolicy &policy, DockerContainer container) const
{
#ifdef Q_OS_WINDOWS
    if (policy.mode == AppsRouteMode::VpnOnlyForwardApps) {
        if (policy.apps.isEmpty()) {
            return ErrorCode::AppSplitIncludeEmpty;
        }
    #ifdef AMNEZIA_WINDOWS_APP_INCLUDE
        if (!WindowsAppIncludeProtocol::isAvailable()) {
            return ErrorCode::AppSplitIncludeUnavailable;
        }
        if (m_appSettingsRepository->isSitesSplitTunnelingEnabled()
            || m_appSettingsRepository->isStrictKillSwitchEnabled()) {
            return ErrorCode::AppSplitIncludeConflictingSettings;
        }
        if (container != DockerContainer::None && !WindowsAppIncludeProtocol::supports(container)) {
            return ErrorCode::AppSplitIncludeUnsupportedProfile;
        }
    #else
        return ErrorCode::AppSplitIncludeUnavailable;
    #endif
    }
#endif
    Q_UNUSED(policy)
    Q_UNUSED(container)
    return ErrorCode::NoError;
}

VpnConnection::AppRoutingPolicy VpnConnection::appRoutingPolicy() const
{
    AppRoutingPolicy policy;
    policy.enabled = m_appSettingsRepository->isAppsSplitTunnelingEnabled();
    if (!policy.enabled) {
        return policy;
    }

    policy.mode = m_appSettingsRepository->appsRouteMode();
    policy.apps = m_appSettingsRepository->vpnApps(policy.mode);
#ifdef Q_OS_WINDOWS
    if (policy.mode == AppsRouteMode::VpnOnlyForwardApps) {
        return policy;
    }
#endif
    if (policy.apps.isEmpty()) {
        policy.mode = AppsRouteMode::VpnAllApps;
    }
    return policy;
}

ErrorCode VpnConnection::appSplitTunnelingError(DockerContainer container) const
{
#ifdef Q_OS_WINDOWS
    return m_appSettingsRepository ? appRoutingError(appRoutingPolicy(), container) : ErrorCode::InternalError;
#else
    Q_UNUSED(container)
    return ErrorCode::NoError;
#endif
}

#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
WindowsAppIncludeProtocol *VpnConnection::createAppInclude(const QByteArray &owner, DockerContainer container,
                                                           const QJsonObject &configuration, const QStringList &paths)
{
    m_vpnConfiguration = configuration;
    m_windowsAppInclude = true;
    auto *protocol = new WindowsAppIncludeProtocol(configuration, container, paths, owner);
    m_vpnProtocol.reset(protocol);
    connect(protocol, &VpnProtocol::connectionStateChanged, this, [this, owner](Vpn::ConnectionState state) {
        if (state == Vpn::Connected || state == Vpn::Disconnected) {
            emit appIncludeRetryFinished();
        }
        if (state == Vpn::Disconnected) {
            emit appPreparationFinished(owner);
        }
    });
    createProtocolConnections();
    connect(protocol, &VpnProtocol::protocolError, this, &VpnConnection::connectionRejected);
    return protocol;
}

void VpnConnection::resumeAppInclude(const QByteArray &owner, DockerContainer container,
                                     const QJsonObject &configuration, const QStringList &paths)
{
    if (!m_vpnProtocol && !owner.isEmpty()) {
        createAppInclude(owner, container, configuration, paths)->resume();
    }
}
#endif

void VpnConnection::connectToVpn(const QString &serverId, DockerContainer container,
                                 const QJsonObject &vpnConfiguration, const QByteArray &appIncludeOwner)
{
#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    auto preparation = qScopeGuard([&] {
        if (!appIncludeOwner.isEmpty()) {
            emit appPreparationFinished(appIncludeOwner);
        }
    });
#else
    Q_UNUSED(appIncludeOwner)
#endif
    if (!m_appSettingsRepository || !m_serversRepository) {
        qCritical() << "VpnConnection::connectToVpn: repositories not initialized";
        setConnectionState(Vpn::ConnectionState::Error);
        return;
    }

    const auto appPolicy = appRoutingPolicy();
    if (const ErrorCode error = appRoutingError(appPolicy, container); error != ErrorCode::NoError) {
        emit connectionRejected(error);
        return;
    }

#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    if (!appIncludeOwner.isEmpty() && appPolicy.mode != AppsRouteMode::VpnOnlyForwardApps) {
        emit connectionRejected(ErrorCode::AppSplitIncludeUnavailable);
        return;
    }
    if (m_windowsAppInclude) {
        if (m_vpnProtocol && !m_vpnProtocol->isDisconnected()) {
            emit connectionRejected(ErrorCode::AppSplitIncludeUnavailable);
            return;
        }
        m_vpnProtocol.reset();
        m_windowsAppInclude = false;
    }
    if (appPolicy.mode == AppsRouteMode::VpnOnlyForwardApps) {
        if (m_vpnProtocol && !m_vpnProtocol->canStartAppInclude()) {
            emit connectionRejected(ErrorCode::AppSplitIncludeUnavailable);
            return;
        }
        if (appIncludeOwner.isEmpty()) {
            emit connectionRejected(ErrorCode::AppSplitIncludeUnavailable);
            return;
        }
        const auto paths = WindowsAppIncludeProtocol::applicationPaths(appPolicy.apps);
        createAppInclude(appIncludeOwner, container, vpnConfiguration, paths);
        setConnectionState(Vpn::ConnectionState::Connecting);
        if (startProtocol()) {
            preparation.dismiss();
        }
        return;
    }
#endif

    qDebug() << QString("Trying to connect to VPN, server id is %1, container is %2, route mode is")
                        .arg(serverId)
                        .arg(ContainerUtils::containerToString(container))
             << m_appSettingsRepository->routeMode();

    m_remoteAddress = NetworkUtilities::getIPAddress(vpnConfiguration.value(configKey::hostName).toString());
    setConnectionState(Vpn::ConnectionState::Connecting);

    m_vpnConfiguration = vpnConfiguration;

#ifdef AMNEZIA_DESKTOP
    if (m_vpnProtocol) {
        disconnect(m_vpnProtocol.data(), &VpnProtocol::protocolError, this, &VpnConnection::vpnProtocolError);
        m_vpnProtocol->stop();
        m_vpnProtocol.reset();
    }
    appendKillSwitchConfig();
#endif

    appendSplitTunnelingConfig(appPolicy);

#if !defined(Q_OS_ANDROID) && !defined(Q_OS_IOS) && !defined(MACOS_NE)
    m_vpnProtocol.reset(VpnProtocol::factory(container, m_vpnConfiguration));
    if (!m_vpnProtocol) {
        setConnectionState(Vpn::ConnectionState::Error);
        return;
    }
    m_vpnProtocol->prepare();
#elif defined Q_OS_ANDROID
    androidVpnProtocol = createDefaultAndroidVpnProtocol();
    createAndroidConnections();

    m_vpnProtocol.reset(androidVpnProtocol);
#elif defined Q_OS_IOS || defined(MACOS_NE)
    Proto proto = ContainerUtils::defaultProtocol(container);
    IosController::Instance()->connectVpn(proto, m_vpnConfiguration);
    connect(&m_checkTimer, &QTimer::timeout, IosController::Instance(), &IosController::checkStatus);
    return;
#endif

    createProtocolConnections();
    startProtocol();
}

bool VpnConnection::startProtocol()
{
    const auto protocol = m_vpnProtocol;
    if (!protocol) {
        return false;
    }
    const auto error = protocol->start();
    if (protocol != m_vpnProtocol) {
        return false;
    }
    if (error == ErrorCode::NoError) {
        return true;
    }

#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    if (m_windowsAppInclude) {
        setConnectionState(Vpn::Disconnected);
        if (protocol == m_vpnProtocol) {
            m_vpnProtocol.reset();
            m_windowsAppInclude = false;
        }
        emit vpnProtocolError(error);
        emit connectionRejected(error);
        return false;
    }
#endif
#ifdef AMNEZIA_DESKTOP
    if (protocol->connectionState() != Vpn::Error || protocol->lastError() != error) {
        protocol->setLastError(error);
    }
#else
    setConnectionState(Vpn::Error);
#endif
    emit vpnProtocolError(error);
    return false;
}

void VpnConnection::createProtocolConnections()
{
    connect(m_vpnProtocol.data(), &VpnProtocol::protocolError, this, &VpnConnection::vpnProtocolError);
    connect(m_vpnProtocol.data(), &VpnProtocol::connectionStateChanged, this, &VpnConnection::setConnectionState);
    connect(m_vpnProtocol.data(), SIGNAL(bytesChanged(quint64, quint64)), this, SLOT(onBytesChanged(quint64, quint64)));

#ifdef AMNEZIA_DESKTOP
    #ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    if (m_windowsAppInclude) {
        return;
    }
    #endif
    IpcClient::withInterface([this](QSharedPointer<IpcInterfaceReplica> rep) {
        connect(rep.data(), &IpcInterfaceReplica::networkChanged, this, &VpnConnection::reconnectToVpn, Qt::QueuedConnection);
        connect(rep.data(), &IpcInterfaceReplica::wakeup, this, &VpnConnection::reconnectToVpn, Qt::QueuedConnection);
    });
#endif
}

void VpnConnection::appendKillSwitchConfig()
{
    if (!m_appSettingsRepository) {
        qCritical() << "VpnConnection::appendKillSwitchConfig: repositories not initialized";
        return;
    }

    m_vpnConfiguration.insert(configKey::killSwitchOption, QVariant(m_appSettingsRepository->isKillSwitchEnabled()).toString());
    m_vpnConfiguration.insert(configKey::allowedDnsServers, QVariant(m_appSettingsRepository->getAllowedDnsServers()).toJsonValue());
}

void VpnConnection::appendSplitTunnelingConfig(const AppRoutingPolicy &appPolicy)
{
    if (!m_appSettingsRepository) {
        qCritical() << "VpnConnection::appendSplitTunnelingConfig: repositories not initialized";
        return;
    }

    bool allowSiteBasedSplitTunneling = true;

    // this block is for old native configs and for old self-hosted configs
    auto protocolName = m_vpnConfiguration.value(configKey::vpnProto).toString();
    if (protocolName == ProtocolUtils::protoToString(Proto::Awg) || protocolName == ProtocolUtils::protoToString(Proto::WireGuard)) {
        allowSiteBasedSplitTunneling = false;
        auto configData = m_vpnConfiguration.value(protocolName + "_config_data").toObject();
        if (configData.value(configKey::allowedIps).isString()) {
            QJsonArray allowedIpsJsonArray = QJsonArray::fromStringList(configData.value(configKey::allowedIps).toString().split(", "));
            configData.insert(configKey::allowedIps, allowedIpsJsonArray);
            m_vpnConfiguration.insert(protocolName + "_config_data", configData);
        } else if (configData.value(configKey::allowedIps).isUndefined()) {
            auto nativeConfig = configData.value(configKey::config).toString();
            auto nativeConfigLines = nativeConfig.split("\n");
            for (auto &line : nativeConfigLines) {
                auto allowedIpsString = line.split("=", Qt::KeepEmptyParts);
                if (allowedIpsString.size() >= 2 && allowedIpsString.first().trimmed() == QStringLiteral("AllowedIPs")) {
                    QJsonArray allowedIpsJsonArray;
                    const QString allowedIps = allowedIpsString.mid(1).join(QStringLiteral("=")).trimmed();
                    for (const QString &allowedIp : allowedIps.split(",", Qt::SkipEmptyParts)) {
                        allowedIpsJsonArray.append(allowedIp.trimmed());
                    }
                    configData.insert(configKey::allowedIps, allowedIpsJsonArray);
                    m_vpnConfiguration.insert(protocolName + "_config_data", configData);
                    break;
                }
            }
        }

        if (configData.value(configKey::persistentKeepAlive).isUndefined()) {
            auto nativeConfig = configData.value(configKey::config).toString();
            auto nativeConfigLines = nativeConfig.split("\n");
            for (auto &line : nativeConfigLines) {
                auto persistentKeepaliveString = line.split("=", Qt::KeepEmptyParts);
                if (persistentKeepaliveString.size() >= 2
                        && persistentKeepaliveString.first().trimmed() == QStringLiteral("PersistentKeepalive")) {
                    configData.insert(configKey::persistentKeepAlive,
                                      persistentKeepaliveString.mid(1).join(QStringLiteral("=")).trimmed());
                    m_vpnConfiguration.insert(protocolName + "_config_data", configData);
                    break;
                }
            }
        }

        QJsonArray allowedIpsJsonArray = configData.value(configKey::allowedIps).toArray();
        if (allowedIpsJsonArray.contains("0.0.0.0/0") && allowedIpsJsonArray.contains("::/0")) {
            allowSiteBasedSplitTunneling = true;
        }
    }

    amnezia::RouteMode routeMode = amnezia::RouteMode::VpnAllSites;
    QJsonArray sitesJsonArray;
    if (m_appSettingsRepository->isSitesSplitTunnelingEnabled()) {
        routeMode = m_appSettingsRepository->routeMode();

        if (allowSiteBasedSplitTunneling) {
            QStringList sites;
            const QVariantMap &m = m_appSettingsRepository->vpnSites(routeMode);
            for (auto i = m.constBegin(); i != m.constEnd(); ++i) {
                if (NetworkUtilities::checkIpSubnetFormat(i.key())) {
                    sites.append(i.key());
                } else {
                    const QStringList siteIps = SecureAppSettingsRepository::siteIpList(i.value());
                    for (const QString &ip : siteIps) {
                        if (NetworkUtilities::checkIpSubnetFormat(ip)) {
                            sites.append(ip);
                        }
                    }
                }
            }
            sites.removeDuplicates();
            for (const auto &site : sites) {
                sitesJsonArray.append(site);
            }

            if (sitesJsonArray.isEmpty()) {
                routeMode = amnezia::RouteMode::VpnAllSites;
            } else if (routeMode == amnezia::RouteMode::VpnOnlyForwardSites) {
                // Allow traffic to Amnezia DNS
                sitesJsonArray.append(m_vpnConfiguration.value(configKey::dns1).toString());
                sitesJsonArray.append(m_vpnConfiguration.value(configKey::dns2).toString());
            }
        }
    }

    m_vpnConfiguration.insert(configKey::splitTunnelType, routeMode);
    m_vpnConfiguration.insert(configKey::splitTunnelSites, sitesJsonArray);

    QJsonArray appsJsonArray;
    for (const auto &app : appPolicy.apps) {
        appsJsonArray.append(app.appPath.isEmpty() ? app.packageName : app.appPath);
    }

    m_vpnConfiguration.insert(configKey::appSplitTunnelType, appPolicy.mode);
    m_vpnConfiguration.insert(configKey::splitTunnelApps, appsJsonArray);

    qDebug() << QString("Site split tunneling is %1, route mode is %2")
                        .arg(m_appSettingsRepository->isSitesSplitTunnelingEnabled() ? "enabled" : "disabled")
                        .arg(routeMode);
    qDebug() << QString("App split tunneling is %1, route mode is %2")
                        .arg(appPolicy.enabled ? "enabled" : "disabled")
                        .arg(appPolicy.mode);
}

#ifdef Q_OS_ANDROID
void VpnConnection::restoreConnection()
{
    createAndroidConnections();

    m_vpnProtocol.reset(androidVpnProtocol);

    createProtocolConnections();
}

void VpnConnection::createAndroidConnections()
{
    androidVpnProtocol = createDefaultAndroidVpnProtocol();

    connect(AndroidController::instance(), &AndroidController::connectionStateChanged, androidVpnProtocol,
            &AndroidVpnProtocol::setConnectionState);
    connect(AndroidController::instance(), &AndroidController::statisticsUpdated, androidVpnProtocol, &AndroidVpnProtocol::setBytesChanged);
}

AndroidVpnProtocol *VpnConnection::createDefaultAndroidVpnProtocol()
{
    return new AndroidVpnProtocol(m_vpnConfiguration);
}
#endif

QString VpnConnection::bytesPerSecToText(quint64 bytes)
{
    double mbps = bytes * 8 / 1e6;
    return QString("%1 %2").arg(QString::number(mbps, 'f', 2)).arg(tr("Mbps")); // Mbit/s
}

void VpnConnection::reconnectToVpn() {
#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    if (m_windowsAppInclude) {
        return;
    }
#endif
    if (m_vpnProtocol.isNull())
        return;

    const auto state = connectionState();
    if (state != Vpn::ConnectionState::Connected) {
        qWarning() << QString("Reconnect triggered on %1 during inappropriate state: %2; ignoring slot")
                              .arg(QMetaEnum::fromType<Vpn::ConnectionState>().valueToKey(state));
        return;
    }

    qDebug() << "Reconnect triggered. Reconnecting to the server";

    const auto protocol = m_vpnProtocol;
    setConnectionState(Vpn::ConnectionState::Reconnecting);

    if (protocol != m_vpnProtocol) {
        return;
    }
    if (ErrorCode err = protocol->reconnect(); err != ErrorCode::NoError && protocol == m_vpnProtocol) {
#ifdef Q_OS_WIN
        if (protocol->managesTunnelRoutes()) {
            if (protocol->isConnected()) {
                setConnectionState(Vpn::Connected);
            } else {
                protocol->setLastError(err);
            }
            emit vpnProtocolError(err);
            return;
        }
#endif
        setConnectionState(Vpn::Error);
        emit vpnProtocolError(err);
    }
}

void VpnConnection::disconnectFromVpn()
{
#if defined(Q_OS_IOS) || defined(MACOS_NE)
    // iOS/macOS NE use IosController directly; m_vpnProtocol is not set there.
    IosController::Instance()->disconnectVpn();
    disconnect(&m_checkTimer, &QTimer::timeout, IosController::Instance(), &IosController::checkStatus);
#endif

    if (m_vpnProtocol.isNull()) {
        setConnectionState(Vpn::ConnectionState::Disconnected);
        return;
    }

#ifdef AMNEZIA_DESKTOP
    if (m_disconnecting) {
        return;
    }
    const QScopedValueRollback stopping(m_disconnecting, true);
    const auto protocol = m_vpnProtocol;
    const auto state = connectionState();
    if (state != Vpn::Disconnecting && state != Vpn::Error
        && !(state == Vpn::Disconnected && protocol->isDisconnected())) {
        setConnectionState(Vpn::Disconnecting);
    }
    if (protocol != m_vpnProtocol) {
        return;
    }
    protocol->stop();
    if (protocol != m_vpnProtocol || !protocol->isDisconnected()) {
        return;
    }
    if (connectionState() == Vpn::Disconnecting) {
        setConnectionState(Vpn::Disconnected);
    }
    if (protocol == m_vpnProtocol) {
        m_vpnProtocol.reset();
    #ifdef AMNEZIA_WINDOWS_APP_INCLUDE
        m_windowsAppInclude = false;
    #endif
    }
#else
    setConnectionState(Vpn::ConnectionState::Disconnecting);

    #ifdef Q_OS_ANDROID
    auto *const connection = new QMetaObject::Connection;
    *connection = connect(AndroidController::instance(), &AndroidController::vpnStateChanged, this,
                          [this, connection](AndroidController::ConnectionState state) {
                              if (state == AndroidController::ConnectionState::DISCONNECTED) {
                                  setConnectionState(Vpn::ConnectionState::Disconnected);
                                  disconnect(*connection);
                                  delete connection;
                              }
                          });
    #endif

    m_vpnProtocol->stop();

    #ifndef Q_OS_ANDROID
    m_vpnProtocol->deleteLater();
    #endif

    m_vpnProtocol = nullptr;
#endif
}

void VpnConnection::setConnectionState(Vpn::ConnectionState state) {
    onConnectionStateChanged(state);

    if (state == Vpn::Disconnected && connectionState() == Vpn::Reconnecting)
        return;

    m_connectionState.store(state);
    emit connectionStateChanged(state);

#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    if (m_windowsAppInclude && state == Vpn::Disconnected) {
        const auto expected = m_vpnProtocol.toWeakRef();
        QTimer::singleShot(0, this, [this, expected] {
            if (m_windowsAppInclude && m_vpnProtocol == expected.toStrongRef() && connectionState() == Vpn::Disconnected) {
                m_vpnProtocol.reset();
                m_windowsAppInclude = false;
            }
        });
    }
#endif
}
