#include "connectionUiController.h"

#if defined(Q_OS_ANDROID) || defined(Q_OS_IOS) || defined(MACOS_NE)
    #include <QGuiApplication>
#else
    #include <QApplication>
#endif

#include "amneziaApplication.h"
#include "core/controllers/serversController.h"
#include "core/models/containerConfig.h"
#include "core/utils/containerEnum.h"

ConnectionUiController::ConnectionUiController(ConnectionController* connectionController,
                                                ServersController* serversController,
                                                QObject *parent)
    : QObject(parent),
      m_connectionController(connectionController),
      m_serversController(serversController)
{
    connect(m_connectionController, &ConnectionController::connectionStateChanged, this, &ConnectionUiController::onConnectionStateChanged);
    connect(m_connectionController, &ConnectionController::connectionRejected, this,
            &ConnectionUiController::notifyConnectionBlocked);

#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    connect(this, &ConnectionUiController::connectButtonClicked, this, &ConnectionUiController::toggleConnection);
#else
    connect(this, &ConnectionUiController::connectButtonClicked, this, &ConnectionUiController::toggleConnection, Qt::QueuedConnection);
#endif

    m_state = Vpn::ConnectionState::Disconnected;
}

void ConnectionUiController::openConnection()
{
    if (m_pendingAttempt != 0 && m_state == Vpn::ConnectionState::Preparing) {
        return;
    }
    const QString serverId = m_serversController->getDefaultServerId();
    if (serverId.isEmpty()) {
        m_connectionController->cancelAppPreparation();
        m_connectionController->setConnectionState(Vpn::ConnectionState::Disconnected);
        return;
    }

    ErrorCode errorCode = m_connectionController->openConnection(serverId);

    if (errorCode != ErrorCode::NoError) {
        notifyConnectionBlocked(errorCode);
    }
}

void ConnectionUiController::closeConnection()
{
    if (m_pendingAttempt != 0) {
        m_pendingAttempt = 0;
        m_validationServer.clear();
        m_connectionController->cancelAppPreparation();
        m_connectionController->setConnectionState(Vpn::ConnectionState::Disconnected);
        return;
    }
    m_connectionController->closeConnection();
}

ErrorCode ConnectionUiController::getLastConnectionError()
{
    return m_connectionController->lastConnectionError();
}

void ConnectionUiController::onConnectionStateChanged(Vpn::ConnectionState state)
{
    m_state = state;

    m_isConnected = false;
    m_connectionStateText = tr("Connecting...");
    switch (state) {
    case Vpn::ConnectionState::Connected: {
        amnApp->networkManager()->clearConnectionCache();

        m_isConnectionInProgress = false;
        m_isConnected = true;
        m_connectionStateText = tr("Connected");
        break;
    }
    case Vpn::ConnectionState::Connecting: {
        m_isConnectionInProgress = true;
        break;
    }
    case Vpn::ConnectionState::Reconnecting: {
        m_isConnectionInProgress = true;
        m_connectionStateText = tr("Reconnecting...");
        break;
    }
    case Vpn::ConnectionState::Disconnected: {
        m_isConnectionInProgress = false;
        m_connectionStateText = tr("Connect");
        break;
    }
    case Vpn::ConnectionState::Disconnecting: {
        m_isConnectionInProgress = true;
        m_connectionStateText = tr("Disconnecting...");
        break;
    }
    case Vpn::ConnectionState::Preparing: {
        m_isConnectionInProgress = true;
        m_connectionStateText = tr("Preparing...");
        break;
    }
    case Vpn::ConnectionState::Error: {
        m_isConnectionInProgress = false;
        m_connectionStateText = tr("Connect");
        emit connectionErrorOccurred(getLastConnectionError());
        break;
    }
    case Vpn::ConnectionState::Unknown: {
        m_isConnectionInProgress = false;
        m_connectionStateText = tr("Connect");
        emit connectionErrorOccurred(getLastConnectionError());
        break;
    }
    }
    emit connectionStateChanged();
}

void ConnectionUiController::onTranslationsUpdated()
{
    onConnectionStateChanged(getCurrentConnectionState());
}

Vpn::ConnectionState ConnectionUiController::getCurrentConnectionState() const
{
    return m_state;
}

QString ConnectionUiController::connectionStateText() const
{
    return m_connectionStateText;
}

void ConnectionUiController::prepareConnectPress()
{
    m_connectPressError = ErrorCode::NoError;
    if (!isConnected() && !isConnectionInProgress()) {
        m_connectPressError = m_connectionController->guardSelectedApps(m_serversController->getDefaultServerId());
    }
}

void ConnectionUiController::cancelConnectPress()
{
    m_connectPressError = ErrorCode::NoError;
    if (!isConnected() && !isConnectionInProgress()) {
        m_connectionController->cancelAppPreparation();
    }
}

void ConnectionUiController::finishConnectPress()
{
    const auto error = m_connectPressError;
    m_connectPressError = ErrorCode::NoError;
    if (error != ErrorCode::NoError) {
        m_connectionController->cancelAppPreparation();
        notifyConnectionBlocked(error);
        return;
    }
    emit connectButtonClicked();
}

void ConnectionUiController::toggleConnection()
{
    if (m_state == Vpn::ConnectionState::Preparing) {
        if (m_pendingAttempt != 0 || m_connectionController->hasPreparedApps()) {
            closeConnection();
        } else {
            emit preparingConfig();
        }
        return;
    }
    if (isConnectionInProgress() || isConnected()) {
        closeConnection();
        return;
    }

    m_pendingAttempt = 0;
    m_validationServer.clear();
    const QString serverId = m_serversController->getDefaultServerId();
    if (serverId.isEmpty()) {
        m_connectionController->cancelAppPreparation();
        return;
    }

    auto error = m_connectionController->guardSelectedApps(serverId);
    if (error == ErrorCode::NoError) {
        error = m_connectionController->isConnectionSupported(serverId);
    }
    if (error != ErrorCode::NoError) {
        m_connectionController->cancelAppPreparation();
        notifyConnectionBlocked(error);
        return;
    }
    if (m_connectionController->hasPreparedApps()) {
        m_pendingAttempt = ++m_nextAttempt;
        m_validationServer = serverId;
    }
    emit prepareConfig(m_pendingAttempt);
}

void ConnectionUiController::completeConfigValidation(bool valid, quint64 attempt)
{
    if (attempt != m_pendingAttempt) {
        return;
    }
    if (attempt != 0 && m_validationServer != m_serversController->getDefaultServerId()) {
        closeConnection();
        return;
    }
    if (!valid) {
        m_pendingAttempt = 0;
        m_validationServer.clear();
        m_connectionController->cancelAppPreparation();
        m_connectionController->setConnectionState(Vpn::ConnectionState::Disconnected);
        return;
    }
    if (attempt != 0) {
        const auto error = m_connectionController->guardSelectedApps(m_validationServer);
        if (error != ErrorCode::NoError || !m_connectionController->hasPreparedApps()) {
            closeConnection();
            notifyConnectionBlocked(error == ErrorCode::NoError ? ErrorCode::AppSplitIncludeUnavailable : error);
            return;
        }
    }
    m_pendingAttempt = 0;
    m_validationServer.clear();
    openConnection();
}

void ConnectionUiController::notifyConnectionBlocked(ErrorCode errorCode)
{
    if (m_state == Vpn::ConnectionState::Preparing && m_pendingAttempt == 0) {
        m_connectionController->setConnectionState(Vpn::ConnectionState::Disconnected);
    }
    if (errorCode == ErrorCode::LegacyApiV1NotSupportedError) {
        emit unsupportedConnectDrawerRequested();
        return;
    }

    if (errorCode == ErrorCode::NoInstalledContainersError) {
        emit noInstalledContainers();
        return;
    }

    emit connectionErrorOccurred(errorCode);
}

bool ConnectionUiController::isConnectionInProgress() const
{
    return m_isConnectionInProgress;
}

bool ConnectionUiController::isConnected() const
{
    return m_isConnected;
}

bool ConnectionUiController::isRevokeBlockedDuringActiveConnection(const QString &serverId, int containerIndex,
                                                                   const QString &clientId) const
{
    if (clientId.isEmpty() || (!isConnected() && !isConnectionInProgress())) {
        return false;
    }

    if (m_serversController->getDefaultServerId() != serverId) {
        return false;
    }

    if (static_cast<int>(m_serversController->getDefaultContainer(serverId)) != containerIndex) {
        return false;
    }

    const auto adminConfig = m_serversController->selfHostedAdminConfig(serverId);
    if (!adminConfig.has_value()) {
        return false;
    }

    const QString connectionClientId =
            adminConfig->containerConfig(static_cast<DockerContainer>(containerIndex)).protocolConfig.clientId();
    if (connectionClientId.isEmpty()) {
        return false;
    }

    return connectionClientId == clientId || connectionClientId.contains(clientId);
}
