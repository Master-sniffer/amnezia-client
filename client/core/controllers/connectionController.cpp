#include "connectionController.h"

#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    #include "core/protocols/windowsAppIncludeProtocol.h"
#endif

#include <QJsonDocument>

#include "core/configurators/configuratorBase.h"
#include "core/utils/protocolEnum.h"
#include "core/protocols/protocolUtils.h"
#include "core/utils/constants/configKeys.h"
#include "core/utils/payloadSender.h"
#include "core/utils/utilities.h"
#include "core/utils/serverConfigUtils.h"
#include "version.h"
#include "core/utils/containerEnum.h"
#include "core/utils/containers/containerUtils.h"
#include "core/utils/protocolEnum.h"
#include "core/models/containerConfig.h"
#include "core/models/protocolConfig.h"

using namespace amnezia;
using namespace ProtocolUtils;

ConnectionController::ConnectionController(SecureServersRepository* serversRepository,
                                         SecureAppSettingsRepository* appSettingsRepository,
                                         VpnConnection* vpnConnection,
                                         QObject* parent)
    : QObject(parent),
      m_serversRepository(serversRepository),
      m_appSettingsRepository(appSettingsRepository),
      m_vpnConnection(vpnConnection)
{
#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    m_appPreparation = new WindowsAppIncludePreparation(this);
    if (m_appSettingsRepository && m_serversRepository) {
        const auto warmUp = [this] {
            if (connectionState() != Vpn::ConnectionState::Disconnected) {
                return;
            }
            const bool enabled = m_appSettingsRepository->isAppsSplitTunnelingEnabled()
                    && m_appSettingsRepository->appsRouteMode() == AppsRouteMode::VpnOnlyForwardApps;
            const auto paths = enabled ? WindowsAppIncludeProtocol::applicationPaths(
                                                 m_appSettingsRepository->vpnApps(AppsRouteMode::VpnOnlyForwardApps))
                                       : QStringList {};
            m_appPreparation->warmUp(m_serversRepository->defaultServerId(), paths);
        };
        connect(m_appSettingsRepository, &SecureAppSettingsRepository::appsSplitTunnelingEnabledChanged, this, warmUp,
                Qt::QueuedConnection);
        connect(m_appSettingsRepository, &SecureAppSettingsRepository::appsRouteModeChanged, this, warmUp,
                Qt::QueuedConnection);
        connect(m_appSettingsRepository, &SecureAppSettingsRepository::appsChanged, this, warmUp, Qt::QueuedConnection);
        connect(m_appSettingsRepository, &SecureAppSettingsRepository::settingsCleared, this, warmUp,
                Qt::QueuedConnection);
        connect(m_serversRepository, &SecureServersRepository::defaultServerChanged, this, warmUp, Qt::QueuedConnection);
        connect(m_vpnConnection, &VpnConnection::connectionStateChanged, this, warmUp, Qt::QueuedConnection);
        QTimer::singleShot(0, this, warmUp);
    }
    connect(m_vpnConnection, &VpnConnection::appPreparationFinished, m_appPreparation,
            &WindowsAppIncludePreparation::finishSession);
    connect(m_appPreparation, &WindowsAppIncludePreparation::sessionFound, this, [this] {
        if (!m_vpnConnection || !m_appSettingsRepository || !m_serversRepository) {
            return;
        }
        const auto server = m_serversRepository->defaultServerId();
        const auto paths = WindowsAppIncludeProtocol::applicationPaths(
                m_appSettingsRepository->vpnApps(AppsRouteMode::VpnOnlyForwardApps));
        DockerContainer container = DockerContainer::None;
        QJsonObject configuration;
        if (server.isEmpty() || paths.isEmpty() || !m_appSettingsRepository->isAppsSplitTunnelingEnabled()
            || m_appSettingsRepository->appsRouteMode() != AppsRouteMode::VpnOnlyForwardApps
            || m_appSettingsRepository->isSitesSplitTunnelingEnabled()
            || m_appSettingsRepository->isStrictKillSwitchEnabled()
            || defaultContainerForServer(server, container) != ErrorCode::NoError
            || !WindowsAppIncludeProtocol::supports(container)
            || prepareConnection(server, configuration, container) != ErrorCode::NoError
            || !m_appPreparation->matchesSession(server, paths, configuration)) {
            container = DockerContainer::None;
            configuration = {};
        }
        QMetaObject::invokeMethod(
                m_vpnConnection,
                [connection = m_vpnConnection, owner = m_appPreparation->owner(), container, configuration, paths] {
                    connection->resumeAppInclude(owner, container, configuration, paths);
                },
                Qt::QueuedConnection);
    });
#endif
    connect(m_vpnConnection, &VpnConnection::connectionStateChanged, this, &ConnectionController::connectionStateChanged);
    connect(m_vpnConnection, &VpnConnection::connectionRejected, this, &ConnectionController::connectionRejected);
    connect(this, &ConnectionController::openConnectionRequested, m_vpnConnection, &VpnConnection::connectToVpn, Qt::QueuedConnection);
    connect(this, &ConnectionController::closeConnectionRequested, m_vpnConnection, &VpnConnection::disconnectFromVpn, Qt::QueuedConnection);
    connect(this, &ConnectionController::killSwitchModeChangedRequested, m_vpnConnection, &VpnConnection::onKillSwitchModeChanged, Qt::QueuedConnection);
#ifdef Q_OS_ANDROID
    connect(this, &ConnectionController::restoreConnectionRequested, m_vpnConnection, &VpnConnection::restoreConnection, Qt::QueuedConnection);
#endif
}

bool ConnectionController::isConnected() const
{
    return connectionState() == Vpn::ConnectionState::Connected;
}

Vpn::ConnectionState ConnectionController::connectionState() const
{
    return m_vpnConnection ? m_vpnConnection->connectionState() : Vpn::ConnectionState::Disconnected;
}

void ConnectionController::setConnectionState(Vpn::ConnectionState state)
{
    emit connectionStateChanged(state);
}

ErrorCode ConnectionController::defaultContainerForServer(const QString &serverId, DockerContainer &container) const
{
    const auto kind = m_serversRepository->serverKind(serverId);
    switch (kind) {
    case serverConfigUtils::ConfigType::SelfHostedAdmin: {
        const auto cfg = m_serversRepository->selfHostedAdminConfig(serverId);
        if (!cfg.has_value()) {
            return ErrorCode::InternalError;
        }
        container = cfg->defaultContainer;
        return ErrorCode::NoError;
    }
    case serverConfigUtils::ConfigType::SelfHostedUser: {
        const auto cfg = m_serversRepository->selfHostedUserConfig(serverId);
        if (!cfg.has_value()) {
            return ErrorCode::InternalError;
        }
        container = cfg->defaultContainer;
        return ErrorCode::NoError;
    }
    case serverConfigUtils::ConfigType::Native: {
        const auto cfg = m_serversRepository->nativeConfig(serverId);
        if (!cfg.has_value()) {
            return ErrorCode::InternalError;
        }
        container = cfg->defaultContainer;
        return ErrorCode::NoError;
    }
    case serverConfigUtils::ConfigType::AmneziaPremiumV2:
    case serverConfigUtils::ConfigType::AmneziaFreeV3:
    case serverConfigUtils::ConfigType::ExternalPremium: {
        const auto cfg = m_serversRepository->apiV2Config(serverId);
        if (!cfg.has_value()) {
            return ErrorCode::InternalError;
        }
        container = cfg->defaultContainer;
        return ErrorCode::NoError;
    }
    case serverConfigUtils::ConfigType::AmneziaPremiumV1:
    case serverConfigUtils::ConfigType::AmneziaFreeV2:
        return ErrorCode::LegacyApiV1NotSupportedError;
    case serverConfigUtils::ConfigType::Invalid:
    default:
        return ErrorCode::InternalError;
    }
}

ErrorCode ConnectionController::guardSelectedApps(const QString &serverId)
{
#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    if (!m_appSettingsRepository) {
        return ErrorCode::InternalError;
    }
    if (!m_appSettingsRepository->isAppsSplitTunnelingEnabled()
        || m_appSettingsRepository->appsRouteMode() != AppsRouteMode::VpnOnlyForwardApps) {
        return hasPreparedApps() ? ErrorCode::AppSplitIncludeUnavailable : ErrorCode::NoError;
    }
    const auto paths = WindowsAppIncludeProtocol::applicationPaths(
            m_appSettingsRepository->vpnApps(AppsRouteMode::VpnOnlyForwardApps));
    if (paths.isEmpty()) {
        return ErrorCode::AppSplitIncludeEmpty;
    }
    if (m_appSettingsRepository->isSitesSplitTunnelingEnabled() || m_appSettingsRepository->isStrictKillSwitchEnabled()) {
        return ErrorCode::AppSplitIncludeConflictingSettings;
    }
    if (hasPreparedApps()) {
        return m_appPreparation->matches(serverId, paths) ? ErrorCode::NoError : ErrorCode::AppSplitIncludeUnavailable;
    }
    if (serverId.isEmpty() || !m_serversRepository) {
        return ErrorCode::InternalError;
    }
    DockerContainer container = DockerContainer::None;
    const auto kind = m_serversRepository->serverKind(serverId);
    if (serverConfigUtils::isLegacyApiSubscription(kind)) {
        return ErrorCode::LegacyApiV1NotSupportedError;
    }
    if (const auto error = defaultContainerForServer(serverId, container); error != ErrorCode::NoError) {
        const auto capability =
                m_vpnConnection ? m_vpnConnection->appSplitTunnelingError() : ErrorCode::AppSplitIncludeUnavailable;
        return capability == ErrorCode::NoError ? error : capability;
    }
    if (container == DockerContainer::None) {
        if (!serverConfigUtils::isApiV2Subscription(kind)) {
            return ErrorCode::NoInstalledContainersError;
        }
    } else if (!WindowsAppIncludeProtocol::supports(container)) {
        return ErrorCode::AppSplitIncludeUnsupportedProfile;
    }
    return m_appPreparation->reserve(serverId, paths);
#else
    Q_UNUSED(serverId)
    return ErrorCode::NoError;
#endif
}

bool ConnectionController::hasPreparedApps() const
{
#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    return m_appPreparation->busy();
#else
    return false;
#endif
}

void ConnectionController::cancelAppPreparation()
{
#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    m_appPreparation->cancel();
#endif
}

ErrorCode ConnectionController::isConnectionSupported(const QString &serverId) const
{
    if (serverId.isEmpty()) {
        return ErrorCode::InternalError;
    }

    if (!isServiceReady()) {
        return ErrorCode::AmneziaServiceNotRunning;
    }

    if (m_vpnConnection) {
        if (const auto error = m_vpnConnection->appSplitTunnelingError(); error != ErrorCode::NoError) {
            return error;
        }
    }

    const serverConfigUtils::ConfigType kind = m_serversRepository->serverKind(serverId);
    if (serverConfigUtils::isLegacyApiSubscription(kind)) {
        return ErrorCode::LegacyApiV1NotSupportedError;
    }

    DockerContainer container = DockerContainer::None;
    const ErrorCode errorCode = defaultContainerForServer(serverId, container);
    if (errorCode != ErrorCode::NoError) {
        return errorCode;
    }

    if (container == DockerContainer::None) {
        if (serverConfigUtils::isApiV2Subscription(kind)) {
            return ErrorCode::NoError;
        }
        return ErrorCode::NoInstalledContainersError;
    }

    if (ContainerUtils::isUnsupportedContainer(container)) {
        return ErrorCode::LegacyContainerNotSupportedError;
    }

    if (!isContainerSupported(container)) {
        return ErrorCode::NotSupportedOnThisPlatform;
    }

    if (m_vpnConnection) {
        return m_vpnConnection->appSplitTunnelingError(container);
    }
    return ErrorCode::NoError;
}

ErrorCode ConnectionController::prepareConnection(const QString &serverId,
                                                 QJsonObject& vpnConfiguration,
                                                 DockerContainer& container)
{
    ContainerConfig containerConfigModel;
    QPair<QString, QString> dns;
    QString hostName;
    QString description;
    int configVersion = 0;
    bool isApiConfig = false;

    const auto kind = m_serversRepository->serverKind(serverId);
    const QString primaryDns = m_appSettingsRepository->primaryDns();
    const QString secondaryDns = m_appSettingsRepository->secondaryDns();
    switch (kind) {
    case serverConfigUtils::ConfigType::SelfHostedAdmin: {
        const auto cfg = m_serversRepository->selfHostedAdminConfig(serverId);
        if (!cfg.has_value()) return ErrorCode::InternalError;
        container = cfg->defaultContainer;
        containerConfigModel = cfg->containerConfig(container);
        dns = cfg->getDnsPair(m_appSettingsRepository->useAmneziaDns(), primaryDns, secondaryDns);
        hostName = cfg->hostName;
        description = cfg->description;
        break;
    }
    case serverConfigUtils::ConfigType::SelfHostedUser: {
        const auto cfg = m_serversRepository->selfHostedUserConfig(serverId);
        if (!cfg.has_value()) return ErrorCode::InternalError;
        container = cfg->defaultContainer;
        containerConfigModel = cfg->containerConfig(container);
        dns = cfg->getDnsPair(primaryDns, secondaryDns);
        hostName = cfg->hostName;
        description = cfg->description;
        break;
    }
    case serverConfigUtils::ConfigType::Native: {
        const auto cfg = m_serversRepository->nativeConfig(serverId);
        if (!cfg.has_value()) return ErrorCode::InternalError;
        container = cfg->defaultContainer;
        containerConfigModel = cfg->containerConfig(container);
        dns = cfg->getDnsPair(primaryDns, secondaryDns);
        hostName = cfg->hostName;
        description = cfg->description;
        break;
    }
    case serverConfigUtils::ConfigType::AmneziaPremiumV2:
    case serverConfigUtils::ConfigType::AmneziaFreeV3:
    case serverConfigUtils::ConfigType::ExternalPremium: {
        const auto cfg = m_serversRepository->apiV2Config(serverId);
        if (!cfg.has_value()) return ErrorCode::InternalError;
        container = cfg->defaultContainer;
        containerConfigModel = cfg->containerConfig(container);
        dns = cfg->getDnsPair(primaryDns, secondaryDns);
        hostName = cfg->hostName;
        description = cfg->description;
        configVersion = serverConfigUtils::ConfigSource::AmneziaGateway;
        isApiConfig = true;
        break;
    }
    case serverConfigUtils::ConfigType::AmneziaPremiumV1:
    case serverConfigUtils::ConfigType::AmneziaFreeV2:
        return ErrorCode::InternalError;
    case serverConfigUtils::ConfigType::Invalid:
    default:
        return ErrorCode::InternalError;
    }

    vpnConfiguration = createConnectionConfiguration(dns, isApiConfig, hostName, description, configVersion,
                                                     containerConfigModel, container);

    return ErrorCode::NoError;
}

ErrorCode ConnectionController::openConnection(const QString &serverId)
{
    if (const auto error = guardSelectedApps(serverId); error != ErrorCode::NoError) {
        cancelAppPreparation();
        return error;
    }
    if (m_vpnConnection) {
        if (const auto error = m_vpnConnection->appSplitTunnelingError(); error != ErrorCode::NoError) {
            cancelAppPreparation();
            return error;
        }
    }

    QJsonObject vpnConfiguration;
    DockerContainer container;

    ErrorCode errorCode = prepareConnection(serverId, vpnConfiguration, container);
    if (errorCode != ErrorCode::NoError) {
        cancelAppPreparation();
        return errorCode;
    }

    if (m_vpnConnection) {
        errorCode = m_vpnConnection->appSplitTunnelingError(container);
        if (errorCode != ErrorCode::NoError) {
            cancelAppPreparation();
            return errorCode;
        }
    }
    const auto apiV2 = m_serversRepository->apiV2Config(serverId);
    if (apiV2.has_value() && !apiV2->sendPayload.isEmpty()) {
        PayloadSender::sendAll(apiV2->sendPayload);
    }

#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    const auto owner = m_appPreparation->owner();
    if (!owner.isEmpty() && !m_appPreparation->beginSession(vpnConfiguration)) {
        cancelAppPreparation();
        return ErrorCode::AppSplitIncludeUnavailable;
    }
    emit openConnectionRequested(serverId, container, vpnConfiguration, owner);
#else
    emit openConnectionRequested(serverId, container, vpnConfiguration);
#endif
    return ErrorCode::NoError;
}

void ConnectionController::closeConnection()
{
    if (m_vpnConnection) {
        emit closeConnectionRequested();
    }
}

#ifdef Q_OS_ANDROID
void ConnectionController::restoreConnection()
{
    if (m_vpnConnection) {
        emit restoreConnectionRequested();
    }
}
#endif

void ConnectionController::onKillSwitchModeChanged(bool enabled)
{
    if (m_vpnConnection) {
        emit killSwitchModeChangedRequested(enabled);
    }
}

ErrorCode ConnectionController::lastConnectionError() const
{
    return m_vpnConnection->lastError();
}

QJsonObject ConnectionController::createConnectionConfiguration(const QPair<QString, QString> &dns,
                                                              bool isApiConfig,
                                                              const QString &hostName,
                                                              const QString &description,
                                                              int configVersion,
                                                              const ContainerConfig &containerConfig,
                                                              DockerContainer container)
{
    QJsonObject vpnConfiguration {};

    if (ContainerUtils::containerService(container) == ServiceType::Other) {
        return vpnConfiguration;
    }

    Proto proto = ContainerUtils::defaultProtocol(container);

    ConnectionSettings connectionSettings = {
        { dns.first, dns.second },
        isApiConfig,
        {
            m_appSettingsRepository->isSitesSplitTunnelingEnabled(),
            m_appSettingsRepository->routeMode()
        }
    };

    auto configurator = ConfiguratorBase::create(proto, nullptr);
    ProtocolConfig processedConfig = configurator->processConfigWithLocalSettings(connectionSettings,
                                                                                  containerConfig.protocolConfig);

    QJsonObject vpnConfigData = processedConfig.getClientConfigJson();
    if (ContainerUtils::isAwgContainer(container) || container == DockerContainer::WireGuard) {
        if (vpnConfigData[configKey::mtu].toString().isEmpty()) {
            vpnConfigData[configKey::mtu] =
                    ContainerUtils::isAwgContainer(container) ? protocols::awg::defaultMtu :
                    protocols::wireguard::defaultMtu;
        }

        const QString cascadeEndpoint = vpnConfigData.value(configKey::cascadeEndpoint).toString();
        if (!cascadeEndpoint.isEmpty()) {
            vpnConfigData[configKey::hostName] = cascadeEndpoint;
        }
        const QString cascadePort = vpnConfigData.value(configKey::cascadePort).toString();
        if (!cascadePort.isEmpty()) {
            vpnConfigData[configKey::port] = cascadePort.toInt();
        }
    }

    vpnConfiguration.insert(ProtocolUtils::key_proto_config_data(proto), vpnConfigData);
    vpnConfiguration[configKey::vpnProto] = ProtocolUtils::protoToString(proto);

    vpnConfiguration[configKey::dns1] = dns.first;
    vpnConfiguration[configKey::dns2] = dns.second;

    vpnConfiguration[configKey::hostName] = hostName;
    vpnConfiguration[configKey::description] = description;
    vpnConfiguration[configKey::configVersion] = configVersion;

    return vpnConfiguration;
}

bool ConnectionController::isServiceReady() const
{
#if !defined(Q_OS_ANDROID) && !defined(Q_OS_IOS) && !defined(MACOS_NE)
    return Utils::processIsRunning(Utils::executable(SERVICE_NAME, false), true);
#else
    return true;
#endif
}

bool ConnectionController::isContainerSupported(DockerContainer container) const
{
    return ContainerUtils::isSupportedByCurrentPlatform(container);
}
