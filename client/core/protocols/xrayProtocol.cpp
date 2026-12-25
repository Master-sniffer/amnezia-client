#include "xrayProtocol.h"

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
#include <QNetworkInterface>
#include <QtCore/qlogging.h>
#include <QtCore/qobjectdefs.h>
#include <QtCore/qprocess.h>

#include <exception>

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
    m_remoteAddress = NetworkUtilities::getIPAddress(m_rawConfig.value(amnezia::configKey::hostName).toString());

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

    qDebug() << "XrayProtocol::start()";

    // Inject SOCKS5 auth into the inbound before starting xray.
    // Re-uses existing credentials if the config already has them (e.g. imported config).
    amnezia::serialization::inbounds::InboundCredentials creds;
    try {
        creds = amnezia::serialization::inbounds::EnsureInboundAuth(m_xrayConfig);
    } catch (const std::exception &e) {
        qCritical() << "EnsureInboundAuth failed:" << e.what();
        return ErrorCode::InternalError;
    }
    m_socksUser = creds.username;
    m_socksPassword = creds.password;
    m_socksPort = creds.port;

    QString xrayConfigStr = QJsonDocument(m_xrayConfig).toJson(QJsonDocument::Compact);
    if (xrayConfigStr.isEmpty()) {
        qCritical() << "Xray config is empty";
        return ErrorCode::XrayExecutableCrashed;
    }

    xrayConfigStr = amnezia::sanitizeNativeConfig(xrayConfigStr);

    return IpcClient::withInterface(
            [&](QSharedPointer<IpcInterfaceReplica> iface) {
                auto xrayStart = iface->xrayStartOwned(xrayConfigStr);
                if (!xrayStart.waitForFinished() || xrayStart.returnValue() == 0) {
                    qCritical() << "Failed to start xray";
                    return ErrorCode::XrayExecutableCrashed;
                }
                m_xrayToken = xrayStart.returnValue();
                const auto result = startTun2Socks();
#ifdef Q_OS_WIN
                if (result != ErrorCode::NoError) {
                    stop();
                }
#endif
                return result;
            },
            []() { return ErrorCode::AmneziaServiceConnectionFailed; });
}

#ifdef Q_OS_WIN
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
    if (m_tun2socksProcess) {
        m_tun2socksProcess->blockSignals(true);
        m_tun2socksProcess->kill();
        auto finished = m_tun2socksProcess->waitForFinished(1500);
        finished.waitForFinished();
        m_tun2socksProcess->close();
        m_tun2socksProcess.reset();
    }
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
    IpcClient::withInterface([this](QSharedPointer<IpcInterfaceReplica> iface) {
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
    });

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
    m_routingStarted = false;
    const auto generation = ++m_tun2socksGeneration;
    const auto isCurrent = [this, generation] { return generation == m_tun2socksGeneration; };
#else
    const auto isCurrent = [] { return true; };
#endif
    m_tun2socksProcess = IpcClient::CreatePrivilegedProcess();
    if (!m_tun2socksProcess || !m_tun2socksProcess->waitForSource()) {
        return ErrorCode::AmneziaServiceConnectionFailed;
    }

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

                const QString line = readAllStandardError.returnValue();

                if (!line.contains("[TCP]") && !line.contains("[UDP]") && !line.contains("socks5://"))
                    qDebug() << "[tun2socks]:" << line;

                if (line.contains("[STACK] tun://") && line.contains("<-> socks5://")) {
#ifdef Q_OS_WIN
                    if (m_routingStarted) {
                        return;
                    }
                    m_routingStarted = true;
#else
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
                resourceBusy = resourceBusy && !m_routingStarted;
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
                        if (ErrorCode err = startTun2Socks(); err != ErrorCode::NoError) {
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

#ifdef Q_OS_WIN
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
#ifdef Q_OS_WIN
                const int inetAdapterIndex = NetworkUtilities::AdapterIndexTo(QHostAddress(m_remoteAddress));
#endif
                auto createTun = iface->createTun(tunName, amnezia::protocols::xray::defaultLocalAddr);
                if (!createTun.waitForFinished() || !createTun.returnValue()) {
                    qCritical() << "Failed to assign IP address for TUN";
                    return ErrorCode::InternalError;
                }

#ifndef Q_OS_WIN
                auto updateResolvers = iface->updateResolvers(tunName, m_dnsServers);
                if (!updateResolvers.waitForFinished() || !updateResolvers.returnValue()) {
                    qCritical() << "Failed to set DNS resolvers for TUN";
                    return ErrorCode::InternalError;
                }
#endif

#ifdef Q_OS_WIN
                int vpnAdapterIndex = -1;
                QList<QNetworkInterface> netInterfaces = QNetworkInterface::allInterfaces();
                for (auto &netInterface : netInterfaces) {
                    for (auto &address : netInterface.addressEntries()) {
                        if (m_vpnLocalAddress == address.ip().toString())
                            vpnAdapterIndex = netInterface.index();
                    }
                }
#else
                static const int vpnAdapterIndex = 0;
#endif
                QJsonObject config = m_rawConfig;
                config.insert("vpnServer", m_remoteAddress);
#ifdef Q_OS_WIN
                const bool fullTunnel = m_routeMode == amnezia::RouteMode::VpnAllSites;
                config.insert(amnezia::configKey::xrayOwnerToken, m_xrayToken);
                config.insert("xrayFullTunnelIpv6", fullTunnel);
                if (fullTunnel && (inetAdapterIndex <= 0 || vpnAdapterIndex <= 0)) {
                    qCritical() << "Failed to identify Windows adapters for the full Xray tunnel";
                    return ErrorCode::InternalError;
                }
#endif
                const bool killSwitchEnabled = QVariant(m_rawConfig.value(configKey::killSwitchOption).toString()).toBool();
                if (killSwitchEnabled) {
                    if (vpnAdapterIndex != -1) {
                        auto enableKillSwitch = iface->enableKillSwitch(config, vpnAdapterIndex);
                        if (!enableKillSwitch.waitForFinished() || !enableKillSwitch.returnValue()) {
                            qCritical() << "Failed to enable killswitch";
                            return ErrorCode::InternalError;
                        }
                    } else
                        qWarning() << "Failed to get vpnAdapterIndex. Killswitch disabled";
                }

                if (m_routeMode == amnezia::RouteMode::VpnAllSites) {
                    static const QStringList subnets = { "1.0.0.0/8",  "2.0.0.0/7",  "4.0.0.0/6",  "8.0.0.0/5",
                                                         "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/1" };

                    auto routeAddList = iface->routeAddList(m_vpnGateway, subnets);
                    if (!routeAddList.waitForFinished() || routeAddList.returnValue() != subnets.count()) {
                        qCritical() << "Failed to set routes for TUN";
                        return ErrorCode::InternalError;
                    }
                }

#ifdef Q_OS_WIN
                config.insert("inetAdapterIndex", inetAdapterIndex);
                config.insert("vpnAdapterIndex", vpnAdapterIndex);
                config.insert("vpnGateway", m_vpnGateway);

                auto enablePeerTraffic = iface->enablePeerTraffic(config);
                if (!enablePeerTraffic.waitForFinished() || !enablePeerTraffic.returnValue()) {
                    qCritical() << "Failed to enable peer traffic";
                    return ErrorCode::InternalError;
                }
#else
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
