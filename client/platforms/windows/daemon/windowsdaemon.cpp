/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "windowsdaemon.h"

#include <Windows.h>
#include <iphlpapi.h>
#include <qassert.h>

#include <QCoreApplication>
#include <QDir>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QLocalSocket>
#include <QNetworkInterface>
#include <QTextStream>
#include <QtGlobal>

#include "daemon/daemonerrors.h"
#include "dnsutilswindows.h"
#include "leakdetector.h"
#include "logger.h"
#include "platforms/windows/daemon/windowsfirewall.h"
#include "platforms/windows/daemon/windowssplittunnel.h"
#include "windowsfirewall.h"

#include "core/utils/networkUtilities.h"
#include "core/utils/utilities.h"
#include "killswitch.h"
#include "windowsdirect.h"

namespace {
Logger logger("WindowsDaemon");
}

WindowsDaemon::WindowsDaemon() : Daemon(nullptr) {
  MZ_COUNT_CTOR(WindowsDaemon);
  m_firewallManager = WindowsFirewall::create(this);
  Q_ASSERT(m_firewallManager != nullptr);

  m_wgutils = WireguardUtilsWindows::create(m_firewallManager, this);
  m_dnsutils = new DnsUtilsWindows(this);
  m_splitTunnelManager = WindowsSplitTunnel::create(m_firewallManager);

  connect(m_wgutils.get(), &WireguardUtilsWindows::backendFailure, this,
          &WindowsDaemon::monitorBackendFailure);
  connect(this, &WindowsDaemon::activationFailure,
          [this]() { m_firewallManager->disableKillSwitch(); });
}

WindowsDaemon::~WindowsDaemon() {
    if (m_firewallManager) {
        stopSplitTunnel();
    }
  MZ_COUNT_DTOR(WindowsDaemon);
  logger.debug() << "Daemon released";
}

WindowsDaemon *WindowsDaemon::instance()
{
    return static_cast<WindowsDaemon *>(Daemon::instance());
}

void WindowsDaemon::prepareActivation(const InterfaceConfig& config, int inetAdapterIndex) {
  // Before creating the interface we need to check which adapter
  // routes to the server endpoint
  if (inetAdapterIndex == 0) {
      auto serveraddr = QHostAddress(config.m_serverIpv4AddrIn);
      m_inetAdapterIndex = NetworkUtilities::AdapterIndexTo(serveraddr);
  } else {
      m_inetAdapterIndex = inetAdapterIndex;
  }
}

bool WindowsDaemon::startDirectRelay(const InterfaceConfig &config, int vpnAdapterIndex)
{
    NET_LUID tunnel {};
    NET_LUID uplink {};
    const auto name = config.m_xrayFullTunnel ? QStringLiteral("tun2") : m_wgutils->interfaceName();
    if (m_inetAdapterIndex <= 0 || ConvertInterfaceIndexToLuid(m_inetAdapterIndex, &uplink) != NO_ERROR
        || ConvertInterfaceAliasToLuid(reinterpret_cast<LPCWSTR>(name.utf16()), &tunnel) != NO_ERROR
        || tunnel.Value == uplink.Value) {
        return false;
    }
    if (config.m_xrayFullTunnel) {
        NET_LUID requested {};
        if (vpnAdapterIndex <= 0 || ConvertInterfaceIndexToLuid(vpnAdapterIndex, &requested) != NO_ERROR
            || requested.Value != tunnel.Value) {
            return false;
        }
    }
    const QString program = config.m_xrayFullTunnel ? Utils::tun2socksPath() : QCoreApplication::applicationFilePath();
    if (config.m_killSwitchEnabled
        && !m_firewallManager->allowDirectRelay(QDir::toNativeSeparators(program), uplink.Value)) {
        return false;
    }
    m_direct = WindowsDirect::Session::start(tunnel.Value, uplink.Value, program, config.m_vpnDisabledApps);
    if (!m_direct) {
        m_firewallManager->stopDirectRelay();
        return false;
    }
    connect(&m_direct->socket, &QLocalSocket::disconnected, this, [this] {
        m_firewallManager->stopDirectRelay();
        m_firewallManager->stopGatewayDiscovery();
        emit backendFailure(DaemonError::ERROR_SPLIT_TUNNEL_START_FAILURE);
    });
    if (!m_direct->isConnected()) {
        revokeDirect();
        return false;
    }
    return true;
}

bool WindowsDaemon::revokeDirect()
{
    if (!m_firewallManager) {
        return false;
    }
    if (!m_direct) {
        return m_firewallManager->stopDirectRelay();
    }
    disconnect(&m_direct->socket, nullptr, this, nullptr);
    const bool stopped = m_direct->stop();
    const bool rulesRemoved = m_firewallManager->stopDirectRelay();
    if (stopped) {
        m_direct.reset();
        m_firewallManager->stopGatewayDiscovery();
    }
    return stopped && rulesRemoved;
}

bool WindowsDaemon::stopSplitTunnel()
{
    if (!revokeDirect()) {
        return false;
    }
    m_firewallManager->stopGatewayDiscovery();
    if (m_splitTunnelManager && m_splitTunnelManager->isRunning()) {
        m_splitTunnelManager->stop();
        if (m_splitTunnelManager->isRunning()) {
            return false;
        }
    }
    m_splitTunnelXrayOwner = 0;
    return true;
}

bool WindowsDaemon::activateSplitTunnel(const InterfaceConfig &config, int vpnAdapterIndex)
{
    return applySplitTunnel(config, vpnAdapterIndex, config.m_xrayFullTunnel);
}

bool WindowsDaemon::applySplitTunnel(const InterfaceConfig &config, int vpnAdapterIndex, bool wintun)
{
    if (!stopSplitTunnel()) {
        emit backendFailure(DaemonError::ERROR_SPLIT_TUNNEL_START_FAILURE);
        return false;
    }
    if (config.m_vpnDisabledApps.isEmpty()) {
        return true;
    }
#if defined(Q_PROCESSOR_X86_64)
    const bool useRelay = wintun && WindowsDirect::installedUnderProgramFiles()
            && !KillSwitch::instance()->isStrictKillSwitchEnabled();
#else
    Q_UNUSED(wintun)
    constexpr bool useRelay = false;
#endif
    if (useRelay) {
        if (!startDirectRelay(config, vpnAdapterIndex)) {
            logger.error() << "Failed to activate Directly on Wintun";
            emit backendFailure(DaemonError::ERROR_SPLIT_TUNNEL_START_FAILURE);
            return false;
        }
    } else if (!m_splitTunnelManager) {
        logger.error() << "Split tunnel manager is not initialized";
        emit backendFailure(DaemonError::ERROR_SPLIT_TUNNEL_INIT_FAILURE);
        return false;
    } else if (!m_splitTunnelManager->start(m_inetAdapterIndex, vpnAdapterIndex)
               || !m_splitTunnelManager->excludeApps(config.m_vpnDisabledApps) || !m_splitTunnelManager->isRunning()) {
        logger.error() << "Failed to activate split tunnel driver";
        m_splitTunnelManager->stop();
        emit backendFailure(DaemonError::ERROR_SPLIT_TUNNEL_START_FAILURE);
        return false;
    }
    m_firewallManager->startGatewayDiscovery(m_inetAdapterIndex, config.m_serverPublicKey);
    m_splitTunnelXrayOwner = config.m_xrayOwnerToken;
    return true;
}

bool WindowsDaemon::releaseXraySplitTunnel(qint64 ownerToken)
{
    return ownerToken == 0 || ownerToken != m_splitTunnelXrayOwner || stopSplitTunnel();
}

bool WindowsDaemon::run(Op op, const InterfaceConfig &config)
{
    return op == Down ? stopSplitTunnel() : applySplitTunnel(config, 0, true);
}

void WindowsDaemon::monitorBackendFailure() {
  logger.warning() << "Tunnel service is down";

  emit backendFailure();
  deactivate();
}
