/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "windowsdaemontunnel.h"

#include <Windows.h>

#include <QCoreApplication>
#include <QDir>

//#include "commandlineparser.h"
#include "core/utils/constants.h"
#include "leakdetector.h"
#include "logger.h"
#include "platforms/windows/daemon/wireguardutilswindows.h"
#include "platforms/windows/windowsutils.h"

namespace {
Logger logger("WindowsDaemonTunnel");

using WireGuardTunnelService = bool(const ushort*, const ushort*);

WireGuardTunnelService* tunnelService() {
  const auto path = QDir::toNativeSeparators(
      QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral("tunnel.dll")));
  static const auto library = LoadLibraryExW(
      reinterpret_cast<LPCWSTR>(path.utf16()), nullptr,
      LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
  if (!library) {
    WindowsUtils::windowsLog("Failed to load tunnel.dll");
    return nullptr;
  }
  auto proc = reinterpret_cast<WireGuardTunnelService*>(
      GetProcAddress(library, "WireGuardTunnelService"));
  if (!proc) {
    WindowsUtils::windowsLog("Failed to get WireGuardTunnelService function");
  }
  return proc;
}
}  // namespace

WindowsDaemonTunnel::WindowsDaemonTunnel() {
  MZ_COUNT_CTOR(WindowsDaemonTunnel);
}

WindowsDaemonTunnel::~WindowsDaemonTunnel() {
  MZ_COUNT_DTOR(WindowsDaemonTunnel);
}

bool WindowsDaemonTunnel::isAvailable() {
  return tunnelService() != nullptr;
}

int WindowsDaemonTunnel::run(QStringList& tokens) {
  Q_ASSERT(!tokens.isEmpty());

  logger.debug() << "Tunnel daemon service is starting";

  QCoreApplication::setApplicationName("Amnezia VPN Tunnel");
  QCoreApplication::setApplicationVersion(Constants::versionString());

  if (tokens.length() != 2) {
    logger.error() << "Expected 1 parameter only: the config file.";
    return 1;
  }
  QString maybeConfig = tokens.at(1);

  if (!maybeConfig.startsWith("[Interface]")) {
    logger.error() << "parameter Does not seem to be a config";
    return 1;
  }
  auto tunnelProc = tunnelService();
  if (!tunnelProc) {
    return 1;
  }
  auto name = WireguardUtilsWindows::s_interfaceName();
  if (!tunnelProc(maybeConfig.utf16(), name.utf16())) {
    logger.error() << "Failed to activate the tunnel service";
    return 1;
  }

  return 0;
}

//static Command::RegistrationProxy<WindowsDaemonTunnel>
//    s_commandWindowsDaemonTunnel;
