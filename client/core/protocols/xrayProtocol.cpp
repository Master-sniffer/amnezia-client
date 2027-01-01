#include "xrayProtocol.h"
#include "xrayRoutes.h"

#include "core/models/protocols/xrayProtocolConfig.h"
#include "core/protocols/protocolUtils.h"
#include "core/utils/constants/configKeys.h"
#include "core/utils/constants/protocolConstants.h"
#include "core/utils/ipcClient.h"
#include "core/utils/networkUtilities.h"
#include "core/utils/serialization/serialization.h"
#include "ipc.h"

#include <QCryptographicHash>
#include <QJsonDocument>
#include <QTimer>
#include <QJsonObject>
#include <QtCore/qlogging.h>
#include <QtCore/qobjectdefs.h>
#include <QtCore/qprocess.h>

#include <exception>

#ifdef Q_OS_WIN
    #include "platforms/windows/windowsXrayRoute.h"
    #include <QHostInfo>
    #include <QScopedValueRollback>

    #include <utility>
#endif

#ifdef Q_OS_MACOS
static const QString tunName = "utun22";
#else
static const QString tunName = "tun2";
#endif

XrayProtocol::XrayProtocol(const QJsonObject &configuration, QObject *parent) : VpnProtocol(configuration, parent)
{
    m_vpnGateway = amnezia::protocols::xray::defaultLocalAddr;
    m_vpnLocalAddress = amnezia::protocols::xray::defaultLocalAddr;
    m_routeGateway = NetworkUtilities::getGatewayAndIface().first;

    m_routeMode = static_cast<amnezia::RouteMode>(configuration.value(amnezia::configKey::splitTunnelType).toInt());
#ifndef Q_OS_WIN
    m_remoteAddress = NetworkUtilities::getIPAddress(m_rawConfig.value(amnezia::configKey::hostName).toString());
#endif

    const QString primaryDns = configuration.value(amnezia::configKey::dns1).toString();
    m_dnsServers.push_back(QHostAddress(primaryDns));
    if (primaryDns != amnezia::protocols::dns::amneziaDnsIp) {
        const QString secondaryDns = configuration.value(amnezia::configKey::dns2).toString();
        m_dnsServers.push_back(QHostAddress(secondaryDns));
    }

    QJsonObject xrayConfiguration = configuration.value(ProtocolUtils::key_proto_config_data(Proto::Xray)).toObject();
    if (xrayConfiguration.isEmpty()) {
        xrayConfiguration = configuration.value(ProtocolUtils::key_proto_config_data(Proto::SSXray)).toObject();
    }

    if (xrayConfiguration.isEmpty()) {
        qWarning() << "Xray config wrapper is empty";
        m_xrayConfig = {};
    }

    m_xrayConfig = QJsonDocument::fromJson(xrayConfiguration.value(amnezia::configKey::config).toString().toUtf8()).object();
    if (m_xrayConfig.isEmpty()) {
        qWarning() << "Xray config string is not a valid JSON object";
        m_xrayConfig = {};
    }
}

XrayProtocol::~XrayProtocol()
{
    qDebug() << "XrayProtocol::~XrayProtocol()";
    XrayProtocol::stop();
}

ErrorCode XrayProtocol::start()
{
#ifdef Q_OS_WIN
    if (m_xrayToken != 0 && (m_tun2socksProcess || !stopWindowsOwner())) {
        return ErrorCode::AmneziaServiceConnectionFailed;
    }
    m_tun2socksRetryCount = 0;
#endif
    resetStopGuard();
    return startSession(0);
}

#ifdef Q_OS_WIN
ErrorCode XrayProtocol::reconnect()
{
    if (!managesTunnelRoutes()) {
        return VpnProtocol::reconnect();
    }
    if (m_xrayToken <= 0 || !m_tun2socksProcess || !isConnected()) {
        return ErrorCode::AmneziaServiceConnectionFailed;
    }
    return startSession(m_xrayToken);
}
#endif

ErrorCode XrayProtocol::startSession(qint64 previousOwner, [[maybe_unused]] bool retry)
{
    qDebug() << "XrayProtocol::start()";

    // Inject SOCKS5 auth into the inbound before starting xray.
    // Re-uses existing credentials if the config already has them (e.g. imported config).
    auto xrayConfig = m_xrayConfig;
    amnezia::serialization::inbounds::InboundCredentials creds;
    try {
        creds = amnezia::serialization::inbounds::EnsureInboundAuth(xrayConfig);
    } catch (const std::exception &e) {
        qCritical() << "EnsureInboundAuth failed:" << e.what();
        return ErrorCode::InternalError;
    }
    QString remoteAddress = m_remoteAddress;
    QString xrayConfigStr = QJsonDocument(xrayConfig).toJson(QJsonDocument::Compact);
    if (xrayConfigStr.isEmpty()) {
        qCritical() << "Xray config is empty";
        return ErrorCode::XrayExecutableCrashed;
    }

    xrayConfigStr = amnezia::sanitizeNativeConfig(xrayConfigStr);
#ifdef Q_OS_WIN
    const auto previousGeneration = m_tun2socksGeneration;
    const auto stillCurrent = [this, previousOwner, previousGeneration] {
        return !m_stopped && m_xrayToken == previousOwner && m_tun2socksGeneration == previousGeneration;
    };
    const auto configuration = QJsonDocument::fromJson(xrayConfigStr.toUtf8()).object();
    const auto peer = managesTunnelRoutes() ? WindowsXrayPeer::directPeer(configuration) : std::nullopt;
    if (peer) {
        const auto address = WindowsXrayPeer::selectAddress(
                *peer, [](const QString &host) { return QHostInfo::fromName(host).addresses(); },
                [](const QHostAddress &candidate) {
                    const auto index = NetworkUtilities::AdapterIndexTo(candidate);
                    return WindowsXrayPeer::route(QNetworkInterface::interfaceFromIndex(index));
                },
                [previousOwner](const QHostAddress &candidate) {
                    return !previousOwner || WindowsXrayPeer::coveredUplink(candidate).index > 0;
                });
        if (address.isNull()) {
            return ErrorCode::ServerCheckFailed;
        }
        remoteAddress = address.toString();
        if (QHostAddress(peer->host).isNull()) {
            xrayConfigStr = QString::fromUtf8(WindowsXrayPeer::bindXrayPeer(configuration, peer->host, address));
        }
    } else {
        remoteAddress = NetworkUtilities::getIPAddress(m_rawConfig.value(amnezia::configKey::hostName).toString());
        if (QHostAddress(remoteAddress).isNull()) {
            return ErrorCode::ServerCheckFailed;
        }
    }
#elif defined(Q_OS_LINUX)
    const auto stillCurrent = [this] { return !m_stopped; };
#endif

    return IpcClient::withInterface(
            [&](QSharedPointer<IpcInterfaceReplica> iface) {
#ifdef Q_OS_WIN
                const QScopedValueRollback handoff(m_handoffGeneration, previousOwner ? previousGeneration : quint64(0));
                if (previousOwner != 0 && !retry) {
                    setConnectionState(Vpn::Reconnecting);
                }
                if (!stillCurrent()) {
                    return ErrorCode::AmneziaServiceConnectionFailed;
                }
#endif
                auto xrayStart = iface->xrayStartTunnel(xrayConfigStr, remoteAddress, previousOwner);
                const bool startReplied =
                        xrayStart.waitForFinished() && xrayStart.error() == QRemoteObjectPendingCall::NoError;
                if (!startReplied || xrayStart.returnValue() <= 0) {
#ifdef Q_OS_WIN
                    if (previousOwner != 0 && !retry && stillCurrent()) {
                        auto owner = iface->xrayCurrentToken();
                        if (owner.waitForFinished() && stillCurrent() && owner.returnValue() != previousOwner) {
                            m_xrayToken = 0;
                            ++m_tun2socksGeneration;
                            stopWindowsTun2Socks();
                        } else if (stillCurrent() && m_tun2socksProcess) {
                            auto running = m_tun2socksProcess->waitForStarted(0);
                            if (running.waitForFinished() && !running.returnValue() && stillCurrent()) {
                                stop();
                            }
                        }
                    }
#endif
                    qCritical() << "Failed to start xray"
                                << (startReplied ? "service rejected start" : "no service reply");
                    return ErrorCode::XrayExecutableCrashed;
                }
                const auto owner = xrayStart.returnValue();
#if defined(Q_OS_WIN) || defined(Q_OS_LINUX)
                if (!stillCurrent()) {
                    auto stopAccepted = iface->xrayStopOwned(owner);
                    stopAccepted.waitForFinished();
                    return ErrorCode::AmneziaServiceConnectionFailed;
                }
#endif
                m_xrayToken = owner;
#ifdef Q_OS_LINUX
                disconnect(m_serviceState);
                m_serviceState = connect(iface.data(), &QRemoteObjectReplica::stateChanged, this,
                                         [this, owner](QRemoteObjectReplica::State state) {
                                             if (state == QRemoteObjectReplica::Valid || m_xrayToken != owner) {
                                                 return;
                                             }
                                             m_xrayToken = 0;
                                             if (guardStop()) {
                                                 return;
                                             }
                                             m_tun2socksProcess.reset();
                                             setLastError(ErrorCode::AmneziaServiceConnectionFailed);
                                         });
#endif
                m_xrayConfig = xrayConfig;
                m_remoteAddress = remoteAddress;
                m_socksUser = creds.username;
                m_socksPassword = creds.password;
                m_socksPort = creds.port;
#ifdef Q_OS_WIN
                m_startupRetryAvailable = previousOwner == 0 && managesTunnelRoutes();
                if (previousOwner != 0) {
                    const auto generation = ++m_tun2socksGeneration;
                    m_tun2socksRetryCount = 0;
                    stopWindowsTun2Socks();
                    if (m_stopped || m_xrayToken != owner || m_tun2socksGeneration != generation) {
                        return ErrorCode::AmneziaServiceConnectionFailed;
                    }
                }
#endif
                const auto result = startTun2Socks();
#if defined(Q_OS_WIN) || defined(Q_OS_LINUX)
                if (result != ErrorCode::NoError && m_xrayToken == owner && !m_stopped) {
                    stop();
    #ifdef Q_OS_WIN
                    if (retry && m_stopped) {
                        setLastError(result);
                    }
    #endif
                }
#endif
                return result;
            },
            []() { return ErrorCode::AmneziaServiceConnectionFailed; });
}

#ifdef Q_OS_WIN
bool XrayProtocol::retryWindowsStartup(quint64 generation)
{
    if (!m_startupRetryAvailable || m_stopped || isConnected() || m_xrayToken <= 0
        || generation != m_tun2socksGeneration || generation == m_handoffGeneration) {
        return false;
    }
    m_startupRetryAvailable = false;
    return startSession(m_xrayToken, true) == ErrorCode::NoError;
}

bool XrayProtocol::stopWindowsOwner()
{
    const auto token = m_xrayToken;
    if (token == 0) {
        return true;
    }
    const bool stopped = IpcClient::withInterface(
            [token](QSharedPointer<IpcInterfaceReplica> iface) {
                auto reply = iface->xrayStopOwned(token);
                return reply.waitForFinished() && reply.returnValue();
            },
            [] { return false; });
    if (stopped && m_xrayToken == token) {
        m_xrayToken = 0;
    }
    return stopped;
}

void XrayProtocol::stopWindowsTun2Socks()
{
    const auto process = std::exchange(m_tun2socksProcess, {});
    if (!process) {
        return;
    }
    process->blockSignals(true);
    process->kill();
    auto finished = process->waitForFinished(1500);
    finished.waitForFinished();
    process->close();
}
#endif

void XrayProtocol::stop()
{
    if (guardStop()) {
        return;
    }

    qDebug() << "XrayProtocol::stop()";

#ifdef Q_OS_WIN
    ++m_tun2socksGeneration;
    bool stopped = stopWindowsOwner();
    stopWindowsTun2Socks();
    if (!stopped) {
        stopped = stopWindowsOwner();
    }
    if (!stopped) {
        qWarning() << "Failed to complete Windows Xray teardown";
        resetStopGuard();
        setLastError(ErrorCode::AmneziaServiceConnectionFailed);
        return;
    }
#else
    const auto stopTunnel = [this](QSharedPointer<IpcInterfaceReplica> iface) {
    #ifdef Q_OS_LINUX
        if (!m_xrayToken) {
            return;
        }
        auto owner = iface->xrayCurrentToken();
        if (!owner.waitForFinished(1500) || owner.error() != QRemoteObjectPendingCall::NoError) {
            qWarning() << "Failed to check Xray tunnel ownership";
            return;
        }
        if (!m_xrayToken || owner.returnValue() != m_xrayToken) {
            m_xrayToken = 0;
            return;
        }
    #endif
        auto disableKillSwitch = iface->disableKillSwitch();
        if (!disableKillSwitch.waitForFinished() || !disableKillSwitch.returnValue()) {
            qWarning() << "Failed to disable killswitch";
        }
        auto startRoutingIpv6 = iface->StartRoutingIpv6();
        if (!startRoutingIpv6.waitForFinished() || !startRoutingIpv6.returnValue()) {
            qWarning() << "Failed to start routing ipv6";
        }

        auto restoreResolvers = iface->restoreResolvers();
        if (!restoreResolvers.waitForFinished() || !restoreResolvers.returnValue())
            qWarning() << "Failed to restore resolvers";

        auto deleteTun = iface->deleteTun(tunName);
        if (!deleteTun.waitForFinished() || !deleteTun.returnValue())
            qWarning() << "Failed to delete tun";

        auto xrayStop = iface->xrayStopOwned(m_xrayToken);
        if (!xrayStop.waitForFinished() || !xrayStop.returnValue()) {
            qWarning() << "Failed to stop xray";
            return;
        }
        m_xrayToken = 0;
    };
    IpcClient::withInterface(stopTunnel);
    #ifdef Q_OS_LINUX
    if (m_xrayToken) {
        IpcClient::withInterface(stopTunnel);
        if (m_xrayToken) {
            m_tun2socksProcess.reset();
            resetStopGuard();
            setLastError(ErrorCode::AmneziaServiceConnectionFailed);
            return;
        }
    }
    disconnect(m_serviceState);
    #endif

    if (m_tun2socksProcess) {
        m_tun2socksProcess->blockSignals(true);

        m_tun2socksProcess->terminate();
        auto waitForFinished = m_tun2socksProcess->waitForFinished(1000);
        if (!waitForFinished.waitForFinished() || !waitForFinished.returnValue()) {
            qWarning() << "Failed to terminate tun2socks. Killing the process...";
            m_tun2socksProcess->kill();
        }
        m_tun2socksProcess->close();
        m_tun2socksProcess.reset();
    }
#endif

    setConnectionState(Vpn::ConnectionState::Disconnected);
}

ErrorCode XrayProtocol::startTun2Socks()
{
#ifdef Q_OS_WIN
    m_startup.beginHelper();
    const auto generation = ++m_tun2socksGeneration;
    const auto isCurrent = [this, generation] {
        return generation == m_tun2socksGeneration && generation != m_handoffGeneration;
    };
#elif defined(Q_OS_LINUX)
    const auto isCurrent = [this, owner = m_xrayToken] { return !m_stopped && owner && owner == m_xrayToken; };
#else
    const auto isCurrent = [] { return true; };
#endif
    const auto process = IpcClient::CreatePrivilegedProcess();
    if (!process || !process->waitForSource() || !isCurrent()) {
        return ErrorCode::AmneziaServiceConnectionFailed;
    }
    m_tun2socksProcess = process;

    const QString proxyUrl = QString("socks5://%1:%2@127.0.0.1:%3").arg(m_socksUser, m_socksPassword, QString::number(m_socksPort));

    m_tun2socksProcess->setProgram(PermittedProcess::Tun2Socks);
    m_tun2socksProcess->setArguments({ "-device", QString("tun://%1").arg(tunName), "-proxy", proxyUrl });

    connect(
            m_tun2socksProcess.data(), &IpcProcessInterfaceReplica::readyReadStandardError, this,
            [this, isCurrent]() {
                if (!isCurrent() || !m_tun2socksProcess) {
                    return;
                }

                auto readAllStandardError = m_tun2socksProcess->readAllStandardError();
                if (!readAllStandardError.waitForFinished()) {
                    qWarning() << "Failed to read output from tun2socks";
                    return;
                }

                if (!isCurrent()) {
                    return;
                }
                const QString line = readAllStandardError.returnValue();

                if (!line.contains("[TCP]") && !line.contains("[UDP]") && !line.contains("socks5://"))
                    qDebug() << "[tun2socks]:" << line;

#ifdef Q_OS_WIN
                if (m_startup.observe(readAllStandardError.returnValue())) {
#else
                if (line.contains("[STACK] tun://") && line.contains("<-> socks5://")) {
                    disconnect(m_tun2socksProcess.data(), &IpcProcessInterfaceReplica::readyReadStandardOutput, this, nullptr);
#endif

                    const auto res = setupRouting();
                    if (!isCurrent()) {
                        return;
                    }
                    if (res != ErrorCode::NoError) {
                        stop();
                        setLastError(res);
                    } else {
                        setConnectionState(Vpn::ConnectionState::Connected);
                    }
                }
            },
            Qt::QueuedConnection);

    connect(
            m_tun2socksProcess.data(), &IpcProcessInterfaceReplica::finished, this,
            [this, isCurrent](int exitCode, QProcess::ExitStatus exitStatus) {
                if (!isCurrent()) {
                    return;
                }
                // Check stdout for "resource busy" — the TUN device was not yet released
                // by the previous tun2socks instance. Retry after a short delay.
                bool resourceBusy = false;
                if (m_tun2socksProcess) {
                    auto readOut = m_tun2socksProcess->readAllStandardOutput();
                    if (readOut.waitForFinished()) {
                        resourceBusy = readOut.returnValue().contains("resource busy");
                    }
                }

#ifdef Q_OS_WIN
                if (!isCurrent()) {
                    return;
                }
                if (m_tun2socksProcess && m_startupRetryAvailable && !m_startup.routingStarted()) {
                    auto remaining = m_tun2socksProcess->readAllStandardError();
                    if (remaining.waitForFinished() && isCurrent()) {
                        m_startup.observe(remaining.returnValue());
                    }
                    if (isCurrent() && m_startup.deviceNotReady(exitCode, exitStatus)
                        && retryWindowsStartup(m_tun2socksGeneration)) {
                        return;
                    }
                    if (!isCurrent()) {
                        return;
                    }
                }
                resourceBusy = resourceBusy && !m_startup.routingStarted();
#endif
                if (resourceBusy && m_tun2socksRetryCount < maxTun2SocksRetries) {
                    m_tun2socksRetryCount++;
                    qWarning() << QString("Tun2socks: TUN resource busy, retrying (%1/%2) in %3ms...")
                                      .arg(m_tun2socksRetryCount)
                                      .arg(maxTun2SocksRetries)
                                      .arg(tun2socksRetryDelayMs);
                    QTimer::singleShot(tun2socksRetryDelayMs, this, [this, isCurrent]() {
                        if (!isCurrent()) {
                            return;
                        }
#ifdef Q_OS_WIN
                        const auto owner = m_xrayToken;
#endif
                        if (ErrorCode err = startTun2Socks(); err != ErrorCode::NoError) {
#ifdef Q_OS_WIN
                            if (m_stopped || m_xrayToken != owner) {
                                return;
                            }
#endif
                            stop();
                            setLastError(err);
                        }
                    });
                    return;
                }

                m_tun2socksRetryCount = 0;

                if (exitStatus == QProcess::ExitStatus::CrashExit) {
                    qCritical() << "Tun2socks process crashed!";
                } else {
                    qCritical() << QString("Tun2socks process was closed with %1 exit code").arg(exitCode);
                }
                stop();
                setLastError(ErrorCode::Tun2SockExecutableCrashed);
            },
            Qt::QueuedConnection);

#if defined(Q_OS_WIN) || defined(Q_OS_LINUX)
    connect(
            m_tun2socksProcess.data(), &IpcProcessInterfaceReplica::errorOccurred, this,
            [this, isCurrent](QProcess::ProcessError error) {
                if (isCurrent() && error == QProcess::FailedToStart) {
                    stop();
                    setLastError(ErrorCode::Tun2SockExecutableCrashed);
                }
            },
            Qt::QueuedConnection);
#endif
    m_tun2socksProcess->start();
    return ErrorCode::NoError;
}

ErrorCode XrayProtocol::setupRouting()
{
    return IpcClient::withInterface(
            [this](QSharedPointer<IpcInterfaceReplica> iface) -> ErrorCode {
                QJsonObject config = m_rawConfig;
                config.insert("vpnServer", m_remoteAddress);
#ifdef Q_OS_WIN
                const auto generation = m_tun2socksGeneration;
                config.insert(amnezia::configKey::xrayOwnerToken, m_xrayToken);
                auto enablePeerTraffic = iface->enablePeerTraffic(config);
                const bool replied = enablePeerTraffic.waitForFinished()
                        && enablePeerTraffic.error() == QRemoteObjectPendingCall::NoError;
                if (!replied || !enablePeerTraffic.returnValue()) {
                    if (replied && generation == m_tun2socksGeneration && m_startupRetryAvailable) {
                        auto current = iface->xrayCurrentToken();
                        if (current.waitForFinished() && current.error() == QRemoteObjectPendingCall::NoError
                            && current.returnValue() == 0 && retryWindowsStartup(generation)) {
                            return ErrorCode::NoError;
                        }
                    }
                    qCritical() << "Failed to configure Windows Xray tunnel"
                                << (replied ? "service rejected routing" : "no service reply");
                    return ErrorCode::InternalError;
                }
#else
                auto createTun = iface->createTun(tunName, amnezia::protocols::xray::defaultLocalAddr);
                if (!createTun.waitForFinished() || !createTun.returnValue()) {
                    qCritical() << "Failed to assign IP address for TUN";
                    return ErrorCode::InternalError;
                }

                auto updateResolvers = iface->updateResolvers(tunName, m_dnsServers);
                if (!updateResolvers.waitForFinished() || !updateResolvers.returnValue()) {
                    qCritical() << "Failed to set DNS resolvers for TUN";
                    return ErrorCode::InternalError;
                }

                if (QVariant(m_rawConfig.value(configKey::killSwitchOption).toString()).toBool()) {
                    auto enableKillSwitch = iface->enableKillSwitch(config, 0);
                    if (!enableKillSwitch.waitForFinished() || !enableKillSwitch.returnValue()) {
                        qCritical() << "Failed to enable killswitch";
                        return ErrorCode::InternalError;
                    }
                }

                if (m_routeMode == amnezia::RouteMode::VpnAllSites) {
                    const auto &subnets = amnezia::protocols::xray::fullTunnelIpv4Prefixes;
                    auto routeAddList = iface->routeAddList(m_vpnGateway, subnets);
                    if (!routeAddList.waitForFinished() || routeAddList.returnValue() != subnets.count()) {
                        qCritical() << "Failed to set routes for TUN";
                        return ErrorCode::InternalError;
                    }
                }

                auto stopRoutingIpv6 = iface->StopRoutingIpv6();
                if (!stopRoutingIpv6.waitForFinished() || !stopRoutingIpv6.returnValue()) {
                    qCritical() << "Failed to disable IPv6 routing";
                    return ErrorCode::InternalError;
                }
#endif
                return ErrorCode::NoError;
            },
            []() { return ErrorCode::AmneziaServiceConnectionFailed; });
}
