/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "windowsfirewall.h"
#include "windowsxraytransition.h"

#include "winsock.h"
#include <Ws2tcpip.h>
#include <algorithm>
#include <comdef.h>
#include <fwpmu.h>
#include <guiddef.h>
#include <initguid.h>
#include <iphlpapi.h>
#include <iterator>
#include <netfw.h>
#include <optional>
#include <qaccessible.h>
#include <qassert.h>
#include <sddl.h>
#include <stdio.h>
#include <windows.h>

#include <QApplication>
#include <QDir>
#include <QFileInfo>
#include <QHostAddress>
#include <QNetworkInterface>
#include <QObject>
#include <QScopeGuard>
#include <QWinEventNotifier>
#include <QtEndian>

#include "ipaddress.h"
#include "leakdetector.h"
#include "logger.h"
#include "platforms/windows/windowsutils.h"

#include "killswitch.h"

#define IPV6_ADDRESS_SIZE 16

// ID for the Firewall Sublayer
DEFINE_GUID(ST_FW_WINFW_BASELINE_SUBLAYER_KEY, 0xc78056ff, 0x2bc1, 0x4211, 0xaa,
            0xdd, 0x7f, 0x35, 0x8d, 0xef, 0x20, 0x2d);
DEFINE_GUID(ST_FW_WINFW_DNS_SUBLAYER_KEY, 0x60090787, 0xcca1, 0x4937, 0xaa,
            0xce, 0x51, 0x25, 0x6e, 0xf4, 0x81, 0xf3);
// ID for the Mullvad Split-Tunnel Sublayer Provider
DEFINE_GUID(ST_FW_PROVIDER_KEY, 0xe2c114ee, 0xf32a, 0x4264, 0xa6, 0xcb, 0x3f,
            0xa7, 0x99, 0x63, 0x56, 0xd9);

namespace {
Logger logger("WindowsFirewall");
WindowsFirewall* s_instance = nullptr;

// Note Filter Weight may be between 0-15!
constexpr uint8_t LOW_WEIGHT = 0;
constexpr uint8_t MED_WEIGHT = 7;
constexpr uint8_t HIGH_WEIGHT = 13;
constexpr uint8_t MAX_WEIGHT = 15;

template<typename Install> bool withSystemUplink(const QString &program, quint64 uplink, Install install)
{
    FWP_BYTE_BLOB *app = nullptr;
    if (FwpmGetAppIdFromFileName0(reinterpret_cast<LPCWSTR>(program.utf16()), &app) != ERROR_SUCCESS) {
        return false;
    }
    const auto freeApp = qScopeGuard([&] { FwpmFreeMemory0(reinterpret_cast<void **>(&app)); });
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    ULONG size = 0;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;0x1;;;SY)", SDDL_REVISION_1, &descriptor, &size)) {
        return false;
    }
    const auto freeDescriptor = qScopeGuard([&] { LocalFree(descriptor); });
    FWP_BYTE_BLOB system { size, static_cast<UINT8 *>(descriptor) };
    FWPM_FILTER_CONDITION0 conditions[4] {};
    conditions[0].fieldKey = FWPM_CONDITION_ALE_APP_ID;
    conditions[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
    conditions[0].conditionValue.byteBlob = app;
    conditions[1].fieldKey = FWPM_CONDITION_ALE_USER_ID;
    conditions[1].conditionValue.type = FWP_SECURITY_DESCRIPTOR_TYPE;
    conditions[1].conditionValue.sd = &system;
    conditions[2].fieldKey = FWPM_CONDITION_IP_NEXTHOP_INTERFACE;
    conditions[2].conditionValue.type = FWP_UINT64;
    conditions[2].conditionValue.uint64 = &uplink;
    return install(conditions);
}

template<typename Install> bool startDynamicFilters(HANDLE &handle, Install install)
{
    if (handle) {
        return false;
    }
    FWPM_SESSION0 session {};
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    HANDLE engine = nullptr;
    if (FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine) != ERROR_SUCCESS) {
        return false;
    }
    auto close = qScopeGuard([&] { FwpmEngineClose0(engine); });
    if (FwpmTransactionBegin0(engine, 0) != ERROR_SUCCESS) {
        return false;
    }
    auto abort = qScopeGuard([&] { FwpmTransactionAbort0(engine); });
    if (!install(engine) || FwpmTransactionCommit0(engine) != ERROR_SUCCESS) {
        return false;
    }
    abort.dismiss();
    handle = engine;
    close.dismiss();
    return true;
}

bool closeDynamicFilters(HANDLE &handle)
{
    if (handle) {
        const auto result = FwpmEngineClose0(handle);
        if (result != ERROR_SUCCESS) {
            logger.error() << "Failed to close firewall session" << result;
            return false;
        }
        handle = nullptr;
    }
    return true;
}

bool ensureSublayer(HANDLE wfp, const GUID& key, const wchar_t* name,
                    const wchar_t* description) {
  FWPM_SUBLAYER0* maybeLayer = nullptr;
  DWORD result = FwpmSubLayerGetByKey0(wfp, &key, &maybeLayer);
  if (result == ERROR_SUCCESS) {
    logger.debug() << "The Sublayer Already Exists:"
                   << QString::fromWCharArray(name);
    FwpmFreeMemory0(reinterpret_cast<void**>(&maybeLayer));
    return true;
  }
  if (result != FWP_E_SUBLAYER_NOT_FOUND) {
    logger.error() << "FwpmSubLayerGetByKey0 failed. Return value:.\n"
                   << result;
    return false;
  }

  result = FwpmTransactionBegin(wfp, NULL);
  if (result != ERROR_SUCCESS) {
    logger.error() << "FwpmTransactionBegin0 failed. Return value:.\n"
                   << result;
    return false;
  }

  FWPM_SUBLAYER0 subLayer;
  memset(&subLayer, 0, sizeof(subLayer));
  subLayer.subLayerKey = key;
  subLayer.displayData.name = const_cast<PWSTR>(name);
  subLayer.displayData.description = const_cast<PWSTR>(description);
  subLayer.weight = 0xFFFF;

  result = FwpmSubLayerAdd0(wfp, &subLayer, NULL);
  if (result != ERROR_SUCCESS) {
    FwpmTransactionAbort0(wfp);
    logger.error() << "FwpmSubLayerAdd0 failed. Return value:.\n" << result;
    return false;
  }

  result = FwpmTransactionCommit0(wfp);
  if (result != ERROR_SUCCESS) {
    logger.error() << "FwpmTransactionCommit0 failed. Return value:.\n"
                   << result;
    return false;
  }
  logger.debug() << "Initialised Sublayer:" << QString::fromWCharArray(name);
  return true;
}
}  // namespace

WindowsFirewall* WindowsFirewall::create(QObject* parent) {
  if (s_instance != nullptr) {
    // Only one instance of the firewall is allowed
//    Q_ASSERT(false);
    return s_instance;
  }
  HANDLE engineHandle = nullptr;
  DWORD result = ERROR_SUCCESS;
  // Use dynamic sessions for efficiency and safety:
  //  -> Filtering policy objects are deleted even when the application crashes/
  //  deamon goes down
  FWPM_SESSION0 session;
  memset(&session, 0, sizeof(session));
  session.flags = FWPM_SESSION_FLAG_DYNAMIC;

  logger.debug() << "Opening the filter engine.";

  result = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session,
                           &engineHandle);

  if (result != ERROR_SUCCESS) {
    WindowsUtils::windowsLog("FwpmEngineOpen0 failed");
    return nullptr;
  }
  logger.debug() << "Filter engine opened successfully.";
  if (!initSublayer()) {
      FwpmEngineClose0(engineHandle);
      return nullptr;
  }
  s_instance = new WindowsFirewall(engineHandle, parent);
  return s_instance;
}

WindowsFirewall::WindowsFirewall(HANDLE session, QObject* parent)
    : QObject(parent), m_sessionHandle(session) {
  MZ_COUNT_CTOR(WindowsFirewall);
}

WindowsFirewall::~WindowsFirewall() {
    guardXrayTransition(false);
    stopDirectRelay();
    stopGatewayDiscovery();
  MZ_COUNT_DTOR(WindowsFirewall);
  if (m_sessionHandle != INVALID_HANDLE_VALUE) {
      FwpmEngineClose0(m_sessionHandle);
  }
}

// static
bool WindowsFirewall::initSublayer() {
  // If we were not able to aquire a handle, this will fail anyway.
  // We need to open up another handle because of wfp rules:
  // If a wfp resource was created with SESSION_DYNAMIC,
  // the session exlusively owns the resource, meaning the driver can't add
  // filters to the sublayer. So let's have non dynamic session only for the
  // sublayer creation. This means the Layer exists until the next Reboot.
  DWORD result = ERROR_SUCCESS;
  HANDLE wfp = INVALID_HANDLE_VALUE;
  FWPM_SESSION0 session;
  memset(&session, 0, sizeof(session));

  logger.debug() << "Opening the filter engine";
  result = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &wfp);
  if (result != ERROR_SUCCESS) {
    logger.error() << "FwpmEngineOpen0 failed. Return value:.\n" << result;
    return false;
  }
  auto cleanup = qScopeGuard([&] { FwpmEngineClose0(wfp); });

  return ensureSublayer(wfp, ST_FW_WINFW_BASELINE_SUBLAYER_KEY,
                        L"Amnezia-SplitTunnel-Sublayer",
                        L"Filters that enforce a good baseline") &&
         ensureSublayer(wfp, ST_FW_WINFW_DNS_SUBLAYER_KEY,
                        L"Amnezia-SplitTunnel-DNS-Sublayer",
                        L"DNS filters for split tunneling");
}

template<typename Install> bool WindowsFirewall::updateRules(bool replace, Install install)
{
    auto result = FwpmTransactionBegin0(m_sessionHandle, 0);
    if (result != ERROR_SUCCESS) {
        logger.error() << "Failed to begin firewall rule update" << result;
        return false;
    }

    const auto previousActive = m_activeRules;
    const auto previousPeers = m_peerRules;
    auto rollback = qScopeGuard([&] {
        FwpmTransactionAbort0(m_sessionHandle);
        m_activeRules = previousActive;
        m_peerRules = previousPeers;
    });

    if (replace) {
        auto previous = previousActive;
        previous.append(previousPeers.values());
        for (const auto id : std::as_const(previous)) {
            result = FwpmFilterDeleteById0(m_sessionHandle, id);
            if (result != ERROR_SUCCESS && result != FWP_E_FILTER_NOT_FOUND) {
                logger.error() << "Failed to delete firewall filter" << id << result;
                return false;
            }
        }
        m_activeRules.clear();
        m_peerRules.clear();
    }

    if (!install()) {
        return false;
    }
    result = FwpmTransactionCommit0(m_sessionHandle);
    if (result != ERROR_SUCCESS) {
        logger.error() << "Failed to commit firewall rule update" << result;
        return false;
    }
    rollback.dismiss();
    return true;
}

bool WindowsFirewall::addInterfaceRules(int vpnAdapterIndex, bool allowService)
{
    if (vpnAdapterIndex < 0) {
        const IPAddress allv4("0.0.0.0/0");
        const IPAddress allv6("::/0");
        if (!blockTrafficTo(allv4, MED_WEIGHT, "Block Internet", "killswitch")
            || !blockTrafficTo(allv6, MED_WEIGHT, "Block Internet", "killswitch")) {
            return false;
        }
    } else if (!allowTrafficOfAdapter(vpnAdapterIndex, MED_WEIGHT, "Allow usage of VPN Adapter")) {
        return false;
    }

    return allowDHCPTraffic(MED_WEIGHT, "Allow DHCP Traffic") && allowHyperVTraffic(MAX_WEIGHT, "Allow Hyper-V Traffic")
            && (!allowService || allowTrafficForAppOnAll(getCurrentPath(), MAX_WEIGHT, "Allow AmneziaVPN service"))
            && blockTrafficOnPort(53, MED_WEIGHT, "Block all DNS")
            && allowLoopbackTraffic(MED_WEIGHT, "Allow Loopback traffic on device %1");
}

bool WindowsFirewall::enableInterface(int vpnAdapterIndex, bool replaceExisting)
{
    if (!updateRules(replaceExisting, [&] { return addInterfaceRules(vpnAdapterIndex, true); })) {
        return false;
    }
    stopGatewayDiscovery();
    logger.debug() << "Killswitch on! Rules:" << m_activeRules.length();
    return true;
}

// Allow unprotected traffic sent to the following local address ranges.
bool WindowsFirewall::enableLanBypass(const QList<IPAddress> &ranges)
{
    // Start the firewall transaction
    auto result = FwpmTransactionBegin(m_sessionHandle, NULL);
    if (result != ERROR_SUCCESS) {
        disableKillSwitch();
        return false;
    }
    auto cleanup = qScopeGuard([&] {
        FwpmTransactionAbort0(m_sessionHandle);
        disableKillSwitch();
    });

    // Blocking unprotected traffic
    for (const IPAddress &prefix : ranges) {
        if (!allowTrafficTo(prefix, LOW_WEIGHT + 1, "Allow LAN bypass traffic")) {
            return false;
        }
    }

    result = FwpmTransactionCommit0(m_sessionHandle);
    if (result != ERROR_SUCCESS) {
        logger.error() << "FwpmTransactionCommit0 failed with error:" << result;
        return false;
    }

    cleanup.dismiss();
    return true;
}

// Allow unprotected traffic sent to the following address ranges.
bool WindowsFirewall::allowTrafficRange(const QStringList& ranges) {
  // Start the firewall transaction
  auto result = FwpmTransactionBegin(m_sessionHandle, NULL);
  if (result != ERROR_SUCCESS) {
    disableKillSwitch();
    return false;
  }
  auto cleanup = qScopeGuard([&] {
      FwpmTransactionAbort0(m_sessionHandle);
      disableKillSwitch();
  });

  for (const QString& addr : ranges) {
    logger.debug() << "Allow killswitch exclude: " << addr;
    if (!allowTrafficTo(QHostAddress(addr), HIGH_WEIGHT, "Allow killswitch bypass traffic")) {
      return false;
    }
  }

  result = FwpmTransactionCommit0(m_sessionHandle);
  if (result != ERROR_SUCCESS) {
    logger.error() << "FwpmTransactionCommit0 failed with error:" << result;
    return false;
  }

  cleanup.dismiss();
  return true;
}

bool WindowsFirewall::allowXrayPeer(const QHostAddress &address, int uplinkIndex, const QString &peer)
{
    NET_LUID uplink {};
    if (address.isNull() || uplinkIndex <= 0 || ConvertInterfaceIndexToLuid(uplinkIndex, &uplink) != NO_ERROR) {
        return false;
    }
    const auto program = QDir::toNativeSeparators(QCoreApplication::applicationFilePath());
    return withSystemUplink(program, uplink.Value, [&](auto &conditions) {
        QByteArray bytes;
        conditions[3].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
        importAddress(address, conditions[3].conditionValue, &bytes);
        FWPM_FILTER0 filter {};
        filter.layerKey = address.protocol() == QAbstractSocket::IPv6Protocol ? FWPM_LAYER_ALE_AUTH_CONNECT_V6
                                                                              : FWPM_LAYER_ALE_AUTH_CONNECT_V4;
        filter.action.type = FWP_ACTION_PERMIT;
        filter.weight.type = FWP_UINT8;
        filter.weight.uint8 = HIGH_WEIGHT;
        filter.subLayerKey = ST_FW_WINFW_BASELINE_SUBLAYER_KEY;
        filter.numFilterConditions = std::size(conditions);
        filter.filterCondition = conditions;
        return enableFilter(&filter, QStringLiteral("Allow Xray peer"), QStringLiteral("AmneziaVPN service"), peer);
    });
}

bool WindowsFirewall::enableXrayTunnel(const InterfaceConfig &config, int vpnAdapterIndex, int uplinkIndex)
{
    if (!config.m_xrayFullTunnel || vpnAdapterIndex <= 0 || uplinkIndex <= 0 || vpnAdapterIndex == uplinkIndex
        || !config.m_excludedAddresses.isEmpty()) {
        return false;
    }
    if (!updateRules(true, [&] {
            return addInterfaceRules(vpnAdapterIndex, false) && addPeerRules(config)
                    && allowXrayPeer(QHostAddress(config.m_serverIpv4AddrIn), uplinkIndex, config.m_serverPublicKey);
        })) {
        return false;
    }
    stopGatewayDiscovery();
    return true;
}

bool WindowsFirewall::enablePeerTraffic(const InterfaceConfig &config)
{
    if (config.m_xrayFullTunnel) {
        return false;
    }
    if (!updateRules(false, [&] { return addPeerRules(config); })) {
        disableKillSwitch();
        return false;
    }
    return true;
}

bool WindowsFirewall::addPeerRules(const InterfaceConfig &config)
{
  // Build the firewall rules for this peer.
  logger.info() << "Enabling traffic for peer"
                << config.m_serverPublicKey;
  if (!blockTrafficTo(config.m_allowedIPAddressRanges, LOW_WEIGHT,
                      "Block Internet", config.m_serverPublicKey)) {
    return false;
  }
  if (!config.m_primaryDnsServer.isEmpty()) {
    if (!allowTrafficTo(QHostAddress(config.m_primaryDnsServer), 53, HIGH_WEIGHT,
                        "Allow DNS-Server", config.m_serverPublicKey)) {
      return false;
    }
    // In some cases, we might configure a 2nd DNS server for IPv6, however
    // this should probably be cleaned up by converting m_dnsServer into
    // a QStringList instead.
    if (config.m_primaryDnsServer == config.m_serverIpv4Gateway) {
      if (!allowTrafficTo(QHostAddress(config.m_serverIpv6Gateway), 53,
                          HIGH_WEIGHT, "Allow extra IPv6 DNS-Server",
                          config.m_serverPublicKey)) {
        return false;
      }
    }
  }

  if (!config.m_secondaryDnsServer.isEmpty()) {
    if (!allowTrafficTo(QHostAddress(config.m_secondaryDnsServer), 53, HIGH_WEIGHT,
                        "Allow DNS-Server", config.m_serverPublicKey)) {
      return false;
    }
    // In some cases, we might configure a 2nd DNS server for IPv6, however
    // this should probably be cleaned up by converting m_dnsServer into
    // a QStringList instead.
    if (config.m_secondaryDnsServer == config.m_serverIpv4Gateway) {
      if (!allowTrafficTo(QHostAddress(config.m_serverIpv6Gateway), 53,
                          HIGH_WEIGHT, "Allow extra IPv6 DNS-Server",
                          config.m_serverPublicKey)) {
        return false;
      }
    }
  }

  for (const QString& dns : config.m_allowedDnsServers) {
    logger.debug() << "Allow DNS: " << dns;
    if (!allowTrafficTo(QHostAddress(dns), 53, HIGH_WEIGHT,
                        "Allow DNS-Server", config.m_serverPublicKey)) {
      return false;
    }
  }

  if (!config.m_excludedAddresses.empty()) {
    for (const QString& i : config.m_excludedAddresses) {
      logger.debug() << "excludedAddresses range: " << i;

      if (!allowTrafficTo(i, HIGH_WEIGHT,
                          "Allow Ecxlude route", config.m_serverPublicKey)) {
        return false;
      }
    }
  }

  return true;
}

bool WindowsFirewall::disablePeerTraffic(const QString& pubkey) {
    stopGatewayDiscovery();
  auto result = FwpmTransactionBegin(m_sessionHandle, NULL);
  auto cleanup = qScopeGuard([&] {
    if (result != ERROR_SUCCESS) {
      FwpmTransactionAbort0(m_sessionHandle);
    }
  });
  if (result != ERROR_SUCCESS) {
    logger.error() << "FwpmTransactionBegin0 failed. Return value:.\n"
                   << result;
    return false;
  }

  logger.info() << "Disabling traffic for peer" << pubkey;
  for (const auto& filterID : m_peerRules.values(pubkey)) {
    FwpmFilterDeleteById0(m_sessionHandle, filterID);
    m_peerRules.remove(pubkey, filterID);
  }

  // Commit!
  result = FwpmTransactionCommit0(m_sessionHandle);
  if (result != ERROR_SUCCESS) {
    logger.error() << "FwpmTransactionCommit0 failed. Return value:.\n"
                   << result;
    return false;
  }
  return true;
}

bool WindowsFirewall::disableKillSwitch() {
  return KillSwitch::instance()->disableKillSwitch();
}

bool WindowsFirewall::allowAllTraffic()
{
    if (!updateRules(true, [] { return true; })) {
        return false;
    }
    stopGatewayDiscovery();
    logger.debug() << "Firewall Disabled!";
    return true;
}

bool WindowsFirewall::allowTrafficForAppOnAll(const QString& exePath,
                                              int weight,
                                              const QString& title) {
  DWORD result = ERROR_SUCCESS;
  Q_ASSERT(weight <= 15);

  // Get the AppID for the Executable;
  QString appName = QFileInfo(exePath).baseName();
  std::wstring wstr = exePath.toStdWString();
  PCWSTR appPath = wstr.c_str();
  FWP_BYTE_BLOB* appID = NULL;
  result = FwpmGetAppIdFromFileName0(appPath, &appID);
  if (result != ERROR_SUCCESS) {
    WindowsUtils::windowsLog("FwpmGetAppIdFromFileName0 failure");
    return false;
  }
  // Condition: Request must come from the .exe
  FWPM_FILTER_CONDITION0 conds;
  conds.fieldKey = FWPM_CONDITION_ALE_APP_ID;
  conds.matchType = FWP_MATCH_EQUAL;
  conds.conditionValue.type = FWP_BYTE_BLOB_TYPE;
  conds.conditionValue.byteBlob = appID;

  // Assemble the Filter base
  FWPM_FILTER0 filter;
  memset(&filter, 0, sizeof(filter));
  filter.filterCondition = &conds;
  filter.numFilterConditions = 1;
  filter.action.type = FWP_ACTION_PERMIT;
  filter.weight.type = FWP_UINT8;
  filter.weight.uint8 = weight;
  filter.subLayerKey = ST_FW_WINFW_BASELINE_SUBLAYER_KEY;
  filter.flags = FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;  // Make this decision
                                                       // only blockable by veto
  // Build and add the Filters
  // #1 Permit outbound IPv4 traffic.
  {
    QString desc("Permit (out) IPv4 Traffic of: " + appName);
    filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    if (!enableFilter(&filter, title, desc)) {
      return false;
    }
  }
  // #2 Permit inbound IPv4 traffic.
  {
    QString desc("Permit (in) IPv4 Traffic of: " + appName);
    filter.layerKey = FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;
    if (!enableFilter(&filter, title, desc)) {
      return false;
    }
  }
  return true;
}

bool WindowsFirewall::allowTrafficOfAdapter(int networkAdapter, uint8_t weight,
                                            const QString& title) {
  FWPM_FILTER_CONDITION0 conds;
  // Condition: Request must be targeting the TUN interface
  conds.fieldKey = FWPM_CONDITION_INTERFACE_INDEX;
  conds.matchType = FWP_MATCH_EQUAL;
  conds.conditionValue.type = FWP_UINT32;
  conds.conditionValue.uint32 = networkAdapter;

  // Assemble the Filter base
  FWPM_FILTER0 filter;
  memset(&filter, 0, sizeof(filter));
  filter.filterCondition = &conds;
  filter.numFilterConditions = 1;
  filter.action.type = FWP_ACTION_PERMIT;
  filter.weight.type = FWP_UINT8;
  filter.weight.uint8 = weight;
  filter.subLayerKey = ST_FW_WINFW_BASELINE_SUBLAYER_KEY;

  QString description("Allow %0 traffic on Adapter %1");
  // #1 Permit outbound IPv4 traffic.
  filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
  if (!enableFilter(&filter, title,
                    description.arg("out").arg(networkAdapter))) {
    return false;
  }
  // #2 Permit inbound IPv4 traffic.
  filter.layerKey = FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;
  if (!enableFilter(&filter, title,
                    description.arg("in").arg(networkAdapter))) {
    return false;
  }
  // #3 Permit outbound IPv6 traffic.
  filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
  if (!enableFilter(&filter, title,
                    description.arg("out").arg(networkAdapter))) {
    return false;
  }
  // #4 Permit inbound IPv6 traffic.
  filter.layerKey = FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;
  if (!enableFilter(&filter, title,
                    description.arg("in").arg(networkAdapter))) {
    return false;
  }
  return true;
}

bool WindowsFirewall::allowTrafficTo(const IPAddress& addr, int weight,
                                     const QString& title,
                                     const QString& peer) {
  GUID layerKeyOut;
  GUID layerKeyIn;
  if (addr.type() == QAbstractSocket::IPv4Protocol) {
    layerKeyOut = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    layerKeyIn = FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;
  } else {
    layerKeyOut = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
    layerKeyIn = FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;
  }

  // Match the IP address range.
  FWPM_FILTER_CONDITION0 cond[1] = {};
  FWP_RANGE0 ipRange;
  QByteArray lowIpV6Buffer;
  QByteArray highIpV6Buffer;

  importAddress(addr.address(), ipRange.valueLow, &lowIpV6Buffer);
  importAddress(addr.broadcastAddress(), ipRange.valueHigh, &highIpV6Buffer);

  cond[0].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
  cond[0].matchType = FWP_MATCH_RANGE;
  cond[0].conditionValue.type = FWP_RANGE_TYPE;
  cond[0].conditionValue.rangeValue = &ipRange;

  // Assemble the Filter base
  FWPM_FILTER0 filter;
  memset(&filter, 0, sizeof(filter));
  filter.action.type = FWP_ACTION_PERMIT;
  filter.weight.type = FWP_UINT8;
  filter.weight.uint8 = weight;
  filter.subLayerKey = ST_FW_WINFW_BASELINE_SUBLAYER_KEY;
  filter.numFilterConditions = 1;
  filter.filterCondition = cond;

  // Send the filters down to the firewall.
  QString description = "Permit traffic %1 " + addr.toString();
  filter.layerKey = layerKeyOut;
  if (!enableFilter(&filter, title, description.arg("to"), peer)) {
    return false;
  }
  filter.layerKey = layerKeyIn;
  if (!enableFilter(&filter, title, description.arg("from"), peer)) {
    return false;
  }
  return true;
}

bool WindowsFirewall::allowTrafficTo(const QHostAddress& targetIP, uint port,
                                     int weight, const QString& title,
                                     const QString& peer) {
  bool isIPv4 = targetIP.protocol() == QAbstractSocket::IPv4Protocol;
  GUID layerOut =
      isIPv4 ? FWPM_LAYER_ALE_AUTH_CONNECT_V4 : FWPM_LAYER_ALE_AUTH_CONNECT_V6;
  GUID layerIn = isIPv4 ? FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4
                        : FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;

  quint32_be ipBigEndian;
  quint32 ip = targetIP.toIPv4Address();
  qToBigEndian(ip, &ipBigEndian);

  // Allow Traffic to IP with PORT using any protocol
  FWPM_FILTER_CONDITION0 conds[4];
  conds[0].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
  conds[0].matchType = FWP_MATCH_EQUAL;
  conds[0].conditionValue.type = FWP_UINT8;
  conds[0].conditionValue.uint8 = (IPPROTO_UDP);

  conds[1].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
  conds[1].matchType = FWP_MATCH_EQUAL;
  conds[1].conditionValue.type = FWP_UINT8;
  conds[1].conditionValue.uint16 = (IPPROTO_TCP);

  conds[2].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
  conds[2].matchType = FWP_MATCH_EQUAL;
  conds[2].conditionValue.type = FWP_UINT16;
  conds[2].conditionValue.uint16 = port;

  conds[3].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
  conds[3].matchType = FWP_MATCH_EQUAL;
  QByteArray buffer;
  // will hold v6 Addess bytes if present
  importAddress(targetIP, conds[3].conditionValue, &buffer);

  // Assemble the Filter base
  FWPM_FILTER0 filter;
  memset(&filter, 0, sizeof(filter));
  filter.filterCondition = conds;
  filter.numFilterConditions = 4;
  filter.action.type = FWP_ACTION_PERMIT;
  filter.weight.type = FWP_UINT8;
  filter.weight.uint8 = weight;
  filter.subLayerKey = ST_FW_WINFW_BASELINE_SUBLAYER_KEY;
  filter.flags = FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;  // Hard Permit!

  QString description("Permit traffic %1 %2 on port %3");
  filter.layerKey = layerOut;
  if (!enableFilter(&filter, title,
                    description.arg("to").arg(targetIP.toString()).arg(port),
                    peer)) {
    return false;
  }
  filter.layerKey = layerIn;
  if (!enableFilter(&filter, title,
                    description.arg("from").arg(targetIP.toString()).arg(port),
                    peer)) {
    return false;
  }
  return true;
}

void WindowsFirewall::stopGatewayDiscovery()
{
    if (m_gatewayNotifier) {
        m_gatewayNotifier->setEnabled(false);
        const auto result = CancelMibChangeNotify2(m_gatewayWatch);
        if (result == NO_ERROR) {
            const auto event = m_gatewayNotifier->handle();
            delete m_gatewayNotifier;
            m_gatewayNotifier = nullptr;
            m_gatewayWatch = nullptr;
            CloseHandle(event);
        } else {
            logger.error() << "Failed to cancel IPv6 route notifications" << result;
        }
    }
    clearGatewayRules();
}

bool WindowsFirewall::allowDirectRelay(const QString &program, quint64 uplink)
{
    if (m_directSession || !uplink || KillSwitch::instance()->isStrictKillSwitchEnabled()) {
        return false;
    }
    return withSystemUplink(program, uplink, [&](auto &conditions) {
        conditions[3].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
        conditions[3].conditionValue.type = FWP_UINT8;

        return startDynamicFilters(m_directSession, [&](HANDLE engine) {
            wchar_t name[] = L"AmneziaVPN Directly";
            FWPM_FILTER0 filter {};
            filter.displayData.name = name;
            filter.action.type = FWP_ACTION_PERMIT;
            filter.subLayerKey = ST_FW_WINFW_BASELINE_SUBLAYER_KEY;
            filter.weight.type = FWP_UINT8;
            filter.weight.uint8 = LOW_WEIGHT + 1;
            filter.numFilterConditions = std::size(conditions);
            filter.filterCondition = conditions;
            for (const auto &layer : { FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6 }) {
                filter.layerKey = layer;
                for (const auto protocol : { IPPROTO_TCP, IPPROTO_UDP }) {
                    conditions[3].conditionValue.uint8 = static_cast<UINT8>(protocol);
                    if (FwpmFilterAdd0(engine, &filter, nullptr, nullptr) != ERROR_SUCCESS) {
                        return false;
                    }
                }
            }
            return true;
        });
    });
}

bool WindowsFirewall::stopDirectRelay()
{
    return closeDynamicFilters(m_directSession);
}

bool WindowsFirewall::guardXrayTransition(bool enabled)
{
    if (!enabled) {
        return closeDynamicFilters(m_xrayTransition);
    }
    if (m_xrayTransition) {
        return true;
    }
    return startDynamicFilters(m_xrayTransition,
                               [](HANDLE engine) { return WindowsXrayTransition::install(engine) == ERROR_SUCCESS; });
}

bool WindowsFirewall::clearGatewayRules()
{
    if (!closeDynamicFilters(m_gatewaySession)) {
        return false;
    }
    m_gatewayAddress.clear();
    return true;
}

namespace
{
    void CALLBACK ipv6RouteChanged(PVOID event, PMIB_IPFORWARD_ROW2 row, MIB_NOTIFICATION_TYPE)
    {
        if (row && row->DestinationPrefix.PrefixLength == 0) {
            SetEvent(event);
        }
    }

    std::optional<MIB_IPFORWARD_ROW2> ipv6Gateway(quint64 interfaceLuid)
    {
        MIB_IPFORWARD_TABLE2 *routes = nullptr;
        if (GetIpForwardTable2(AF_INET6, &routes) != NO_ERROR) {
            return std::nullopt;
        }
        const auto releaseRoutes = qScopeGuard([&] { FreeMibTable(routes); });
        std::optional<MIB_IPFORWARD_ROW2> gateway;
        for (ULONG i = 0; i < routes->NumEntries; ++i) {
            const auto &route = routes->Table[i];
            if (route.InterfaceLuid.Value != interfaceLuid || route.DestinationPrefix.PrefixLength != 0
                || !route.ValidLifetime || route.Loopback || route.NextHop.si_family != AF_INET6) {
                continue;
            }
            const auto &address = route.NextHop.Ipv6.sin6_addr;
            if (IN6_IS_ADDR_UNSPECIFIED(&address) || IN6_IS_ADDR_MULTICAST(&address) || IN6_IS_ADDR_LOOPBACK(&address)
                || IN6_IS_ADDR_V4MAPPED(&address)) {
                continue;
            }
            if (!gateway || route.Metric < gateway->Metric) {
                gateway = route;
            }
        }
        return gateway;
    }

    std::optional<IN6_ADDR> gatewayLinkLocalAddress(const MIB_IPFORWARD_ROW2 &gateway)
    {
        if (IN6_IS_ADDR_LINKLOCAL(&gateway.NextHop.Ipv6.sin6_addr)) {
            return std::nullopt;
        }
        MIB_IPNET_ROW2 nextHop {};
        nextHop.InterfaceLuid = gateway.InterfaceLuid;
        nextHop.Address = gateway.NextHop;
        if (GetIpNetEntry2(&nextHop) != NO_ERROR || nextHop.IsUnreachable || !nextHop.PhysicalAddressLength
            || nextHop.PhysicalAddressLength > sizeof(nextHop.PhysicalAddress)) {
            return std::nullopt;
        }

        MIB_IPNET_TABLE2 *neighbors = nullptr;
        if (GetIpNetTable2(AF_INET6, &neighbors) != NO_ERROR) {
            return std::nullopt;
        }
        const auto releaseNeighbors = qScopeGuard([&] { FreeMibTable(neighbors); });
        std::optional<IN6_ADDR> linkLocal;
        for (ULONG i = 0; i < neighbors->NumEntries; ++i) {
            const auto &entry = neighbors->Table[i];
            if (entry.InterfaceLuid.Value != gateway.InterfaceLuid.Value || entry.IsUnreachable
                || !IN6_IS_ADDR_LINKLOCAL(&entry.Address.Ipv6.sin6_addr)
                || entry.PhysicalAddressLength != nextHop.PhysicalAddressLength
                || !std::equal(nextHop.PhysicalAddress, nextHop.PhysicalAddress + nextHop.PhysicalAddressLength,
                               entry.PhysicalAddress)) {
                continue;
            }
            if (linkLocal) {
                return std::nullopt;
            }
            linkLocal = entry.Address.Ipv6.sin6_addr;
        }
        return linkLocal;
    }

    bool addDiscoveryRule(HANDLE engine, UINT64 luid, const GUID &layer, UINT16 type, const IN6_ADDR &address)
    {
        FWP_BYTE_ARRAY16 destination {};
        std::copy_n(address.s6_addr, sizeof(destination.byteArray16), destination.byteArray16);
        wchar_t systemApp[] = L"System";
        FWP_BYTE_BLOB systemId { sizeof(systemApp), reinterpret_cast<UINT8 *>(systemApp) };
        FWPM_FILTER_CONDITION0 conditions[6] {};
        conditions[0].fieldKey = FWPM_CONDITION_ALE_APP_ID;
        conditions[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
        conditions[0].conditionValue.byteBlob = &systemId;
        conditions[1].fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
        conditions[1].conditionValue.type = FWP_UINT64;
        conditions[1].conditionValue.uint64 = &luid;
        conditions[2].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
        conditions[2].conditionValue.type = FWP_UINT8;
        conditions[2].conditionValue.uint8 = IPPROTO_ICMPV6;
        conditions[3].fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
        conditions[3].conditionValue.type = FWP_UINT16;
        conditions[3].conditionValue.uint16 = type;
        conditions[4].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
        conditions[4].conditionValue.type = FWP_UINT16;
        conditions[4].conditionValue.uint16 = 0;
        conditions[5].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
        conditions[5].conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
        conditions[5].conditionValue.byteArray16 = &destination;
        for (auto &condition : conditions) {
            condition.matchType = FWP_MATCH_EQUAL;
        }

        wchar_t title[] = L"AmneziaVPN Directly gateway discovery";
        FWPM_FILTER0 filter {};
        filter.displayData.name = title;
        filter.layerKey = layer;
        filter.subLayerKey = ST_FW_WINFW_BASELINE_SUBLAYER_KEY;
        filter.weight.type = FWP_UINT8;
        filter.weight.uint8 = LOW_WEIGHT + 1;
        filter.action.type = FWP_ACTION_PERMIT;
        filter.filterCondition = conditions;
        filter.numFilterConditions = std::size(conditions);
        return FwpmFilterAdd0(engine, &filter, nullptr, nullptr) == ERROR_SUCCESS;
    }
}

void WindowsFirewall::startGatewayDiscovery(int adapterIndex, const QString &peer)
{
    if (m_gatewaySession || m_gatewayNotifier || adapterIndex <= 0 || !m_peerRules.contains(peer)) {
        return;
    }
    NET_LUID adapter {};
    if (ConvertInterfaceIndexToLuid(static_cast<NET_IFINDEX>(adapterIndex), &adapter) != NO_ERROR || !adapter.Value) {
        return;
    }
    if (const auto event = CreateEventW(nullptr, FALSE, FALSE, nullptr)) {
        const auto result = NotifyRouteChange2(AF_INET6, ipv6RouteChanged, event, FALSE, &m_gatewayWatch);
        if (result == NO_ERROR) {
            m_gatewayNotifier = new QWinEventNotifier(event, this);
            connect(m_gatewayNotifier, &QWinEventNotifier::activated, m_gatewayNotifier,
                    [this, luid = adapter.Value] { updateGatewayDiscovery(luid); });
        } else {
            CloseHandle(event);
            logger.error() << "Failed to watch IPv6 routes" << result;
        }
    }
    updateGatewayDiscovery(adapter.Value);
}

void WindowsFirewall::updateGatewayDiscovery(quint64 interfaceLuid)
{
    const auto gateway = ipv6Gateway(interfaceLuid);
    const auto address = gateway ? QHostAddress(gateway->NextHop.Ipv6.sin6_addr.s6_addr) : QHostAddress();
    if (address == m_gatewayAddress) {
        return;
    }
    if (!clearGatewayRules() || !gateway) {
        return;
    }

    const auto &nextHop = gateway->NextHop.Ipv6.sin6_addr;
    IN6_ADDR multicast {};
    multicast.s6_addr[0] = 0xff;
    multicast.s6_addr[1] = 0x02;
    multicast.s6_addr[11] = 1;
    multicast.s6_addr[12] = 0xff;
    std::copy_n(nextHop.s6_addr + 13, 3, multicast.s6_addr + 13);
    const auto linkLocal = gatewayLinkLocalAddress(*gateway);
    const auto luid = gateway->InterfaceLuid.Value;
    if (!startDynamicFilters(m_gatewaySession, [&](HANDLE engine) {
            constexpr UINT16 solicitation = 135;
            constexpr UINT16 advertisement = 136;
            const auto allowResponse = [&](const IN6_ADDR &remote) {
                return addDiscoveryRule(engine, luid, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, solicitation, remote)
                        && addDiscoveryRule(engine, luid, FWPM_LAYER_ALE_AUTH_CONNECT_V6, advertisement, remote);
            };
            return addDiscoveryRule(engine, luid, FWPM_LAYER_ALE_AUTH_CONNECT_V6, solicitation, multicast)
                    && addDiscoveryRule(engine, luid, FWPM_LAYER_ALE_AUTH_CONNECT_V6, solicitation, nextHop)
                    && allowResponse(nextHop) && (!linkLocal || allowResponse(*linkLocal));
        })) {
        logger.error() << "Failed to enable gateway discovery";
        return;
    }
    m_gatewayAddress = address;
}

bool WindowsFirewall::allowDHCPTraffic(uint8_t weight, const QString& title) {
  // Allow outbound DHCPv4
  {
    FWPM_FILTER_CONDITION0 conds[4];
    // Condition: Request must be targeting the TUN interface
    conds[0].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
    conds[0].matchType = FWP_MATCH_EQUAL;
    conds[0].conditionValue.type = FWP_UINT8;
    conds[0].conditionValue.uint8 = (IPPROTO_UDP);

    conds[1].fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
    conds[1].matchType = FWP_MATCH_EQUAL;
    conds[1].conditionValue.type = FWP_UINT16;
    conds[1].conditionValue.uint16 = (68);

    conds[2].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
    conds[2].matchType = FWP_MATCH_EQUAL;
    conds[2].conditionValue.type = FWP_UINT16;
    conds[2].conditionValue.uint16 = 67;

    conds[3].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
    conds[3].matchType = FWP_MATCH_EQUAL;
    conds[3].conditionValue.type = FWP_UINT32;
    conds[3].conditionValue.uint32 = (0xffffffff);

    // Assemble the Filter base
    FWPM_FILTER0 filter;
    memset(&filter, 0, sizeof(filter));
    filter.filterCondition = conds;
    filter.numFilterConditions = 4;
    filter.action.type = FWP_ACTION_PERMIT;
    filter.weight.type = FWP_UINT8;
    filter.weight.uint8 = weight;
    filter.subLayerKey = ST_FW_WINFW_BASELINE_SUBLAYER_KEY;

    filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;

    if (!enableFilter(&filter, title, "Allow Outbound DHCP")) {
      return false;
    }
  }
  // Allow inbound DHCPv4
  {
    FWPM_FILTER_CONDITION0 conds[3];
    conds[0].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
    conds[0].matchType = FWP_MATCH_EQUAL;
    conds[0].conditionValue.type = FWP_UINT8;
    conds[0].conditionValue.uint8 = (IPPROTO_UDP);

    conds[1].fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
    conds[1].matchType = FWP_MATCH_EQUAL;
    conds[1].conditionValue.type = FWP_UINT16;
    conds[1].conditionValue.uint16 = (68);

    conds[2].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
    conds[2].matchType = FWP_MATCH_EQUAL;
    conds[2].conditionValue.type = FWP_UINT16;
    conds[2].conditionValue.uint16 = 67;

    // Assemble the Filter base
    FWPM_FILTER0 filter;
    memset(&filter, 0, sizeof(filter));
    filter.filterCondition = conds;
    filter.numFilterConditions = 3;
    filter.action.type = FWP_ACTION_PERMIT;
    filter.weight.type = FWP_UINT8;
    filter.weight.uint8 = weight;
    filter.subLayerKey = ST_FW_WINFW_BASELINE_SUBLAYER_KEY;
    filter.layerKey = FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;

    if (!enableFilter(&filter, title, "Allow inbound DHCP")) {
      return false;
    }
  }

  // Allow outbound DHCPv6
  {
    FWPM_FILTER_CONDITION0 conds[3];
    // Condition: Request must be targeting the TUN interface
    conds[0].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
    conds[0].matchType = FWP_MATCH_EQUAL;
    conds[0].conditionValue.type = FWP_UINT8;
    conds[0].conditionValue.uint8 = (IPPROTO_UDP);

    conds[1].fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
    conds[1].matchType = FWP_MATCH_EQUAL;
    conds[1].conditionValue.type = FWP_UINT16;
    conds[1].conditionValue.uint16 = (68);

    conds[2].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
    conds[2].matchType = FWP_MATCH_EQUAL;
    conds[2].conditionValue.type = FWP_UINT16;
    conds[2].conditionValue.uint16 = 67;

    // Assemble the Filter base
    FWPM_FILTER0 filter;
    memset(&filter, 0, sizeof(filter));
    filter.filterCondition = conds;
    filter.numFilterConditions = 3;
    filter.action.type = FWP_ACTION_PERMIT;
    filter.weight.type = FWP_UINT8;
    filter.weight.uint8 = weight;
    filter.subLayerKey = ST_FW_WINFW_BASELINE_SUBLAYER_KEY;
    filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V6;

    if (!enableFilter(&filter, title, "Allow outbound DHCPv6")) {
      return false;
    }
  }

  // Allow inbound DHCPv6
  {
    FWPM_FILTER_CONDITION0 conds[3];
    conds[0].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
    conds[0].matchType = FWP_MATCH_EQUAL;
    conds[0].conditionValue.type = FWP_UINT8;
    conds[0].conditionValue.uint8 = (IPPROTO_UDP);

    conds[1].fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
    conds[1].matchType = FWP_MATCH_EQUAL;
    conds[1].conditionValue.type = FWP_UINT16;
    conds[1].conditionValue.uint16 = (68);

    conds[2].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
    conds[2].matchType = FWP_MATCH_EQUAL;
    conds[2].conditionValue.type = FWP_UINT16;
    conds[2].conditionValue.uint16 = 67;

    // Assemble the Filter base
    FWPM_FILTER0 filter;
    memset(&filter, 0, sizeof(filter));
    filter.filterCondition = conds;
    filter.numFilterConditions = 3;
    filter.action.type = FWP_ACTION_PERMIT;
    filter.weight.type = FWP_UINT8;
    filter.weight.uint8 = weight;
    filter.subLayerKey = ST_FW_WINFW_BASELINE_SUBLAYER_KEY;
    filter.layerKey = FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;
    if (!enableFilter(&filter, title, "Allow inbound DHCPv6")) {
      return false;
    }
  }
  return true;
}

// Allows the internal Hyper-V Switches to work.
bool WindowsFirewall::allowHyperVTraffic(uint8_t weight, const QString& title) {
  FWPM_FILTER_CONDITION0 cond;
  // Condition: Request must be targeting the TUN interface
  cond.fieldKey = FWPM_CONDITION_L2_FLAGS;
  cond.matchType = FWP_MATCH_EQUAL;
  cond.conditionValue.type = FWP_UINT32;
  cond.conditionValue.uint32 = FWP_CONDITION_L2_IS_VM2VM;

  // Assemble the Filter base
  FWPM_FILTER0 filter;
  memset(&filter, 0, sizeof(filter));
  filter.filterCondition = &cond;
  filter.numFilterConditions = 1;
  filter.action.type = FWP_ACTION_PERMIT;
  filter.weight.type = FWP_UINT8;
  filter.weight.uint8 = weight;
  filter.subLayerKey = ST_FW_WINFW_BASELINE_SUBLAYER_KEY;

  // #1 Permit Hyper-V => Hyper-V outbound.
  filter.layerKey = FWPM_LAYER_OUTBOUND_MAC_FRAME_NATIVE;
  if (!enableFilter(&filter, title, "Permit Hyper-V => Hyper-V outbound")) {
    return false;
  }
  // #2 Permit Hyper-V => Hyper-V inbound.
  filter.layerKey = FWPM_LAYER_INBOUND_MAC_FRAME_NATIVE;
  if (!enableFilter(&filter, title, "Permit Hyper-V => Hyper-V inbound")) {
    return false;
  }
  return true;
}

bool WindowsFirewall::blockTrafficTo(const IPAddress& addr, uint8_t weight,
                                     const QString& title,
                                     const QString& peer) {
  QString description("Block traffic %1 %2 ");

  auto lower = addr.address();
  auto upper = addr.broadcastAddress();

  const bool isV4 = addr.type() == QAbstractSocket::IPv4Protocol;
  const GUID layerKeyOut =
      isV4 ? FWPM_LAYER_ALE_AUTH_CONNECT_V4 : FWPM_LAYER_ALE_AUTH_CONNECT_V6;
  const GUID layerKeyIn = isV4 ? FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4
                               : FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;

  // Assemble the Filter base
  FWPM_FILTER0 filter;
  memset(&filter, 0, sizeof(filter));
  filter.action.type = FWP_ACTION_BLOCK;
  filter.weight.type = FWP_UINT8;
  filter.weight.uint8 = weight;
  filter.subLayerKey = ST_FW_WINFW_BASELINE_SUBLAYER_KEY;

  FWPM_FILTER_CONDITION0 cond[1] = {};
  FWP_RANGE0 ipRange;
  QByteArray lowIpV6Buffer;
  QByteArray highIpV6Buffer;

  importAddress(lower, ipRange.valueLow, &lowIpV6Buffer);
  importAddress(upper, ipRange.valueHigh, &highIpV6Buffer);

  cond[0].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
  cond[0].matchType = FWP_MATCH_RANGE;
  cond[0].conditionValue.type = FWP_RANGE_TYPE;
  cond[0].conditionValue.rangeValue = &ipRange;

  filter.numFilterConditions = 1;
  filter.filterCondition = cond;

  filter.layerKey = layerKeyOut;
  if (!enableFilter(&filter, title, description.arg("to").arg(addr.toString()),
                    peer)) {
    return false;
  }
  filter.layerKey = layerKeyIn;
  if (!enableFilter(&filter, title,
                    description.arg("from").arg(addr.toString()), peer)) {
    return false;
  }
  return true;
}

bool WindowsFirewall::blockTrafficTo(const QList<IPAddress>& rangeList,
                                     uint8_t weight, const QString& title,
                                     const QString& peer) {
  for (auto range : rangeList) {
    if (!blockTrafficTo(range, weight, title, peer)) {
      logger.info() << "Setting Range of" << range.toString() << "failed";
      return false;
    }
  }
  return true;
}

// Returns the Path of the Current Executable this runs in
QString WindowsFirewall::getCurrentPath() {
  const unsigned char initValue = 0xff;
  QByteArray buffer(2048, initValue);
  auto ok = GetModuleFileNameA(NULL, buffer.data(), buffer.size());

  if (ok == ERROR_INSUFFICIENT_BUFFER) {
    buffer.resize(buffer.size() * 2);
    ok = GetModuleFileNameA(NULL, buffer.data(), buffer.size());
  }
  if (ok == 0) {
    WindowsUtils::windowsLog("Err fetching dos path");
    return "";
  }

  return QString::fromLocal8Bit(buffer);
}

void WindowsFirewall::importAddress(const QHostAddress& addr,
                                    OUT FWP_VALUE0_& value,
                                    OUT QByteArray* v6DataBuffer) {
  const bool isV4 = addr.protocol() == QAbstractSocket::IPv4Protocol;
  if (isV4) {
    value.type = FWP_UINT32;
    value.uint32 = addr.toIPv4Address();
    return;
  }
  auto v6bytes = addr.toIPv6Address();
  v6DataBuffer->append((const char*)v6bytes.c, IPV6_ADDRESS_SIZE);
  value.type = FWP_BYTE_ARRAY16_TYPE;
  value.byteArray16 = (FWP_BYTE_ARRAY16*)v6DataBuffer->data();
}
void WindowsFirewall::importAddress(const QHostAddress& addr,
                                    OUT FWP_CONDITION_VALUE0_& value,
                                    OUT QByteArray* v6DataBuffer) {
  const bool isV4 = addr.protocol() == QAbstractSocket::IPv4Protocol;
  if (isV4) {
    value.type = FWP_UINT32;
    value.uint32 = addr.toIPv4Address();
    return;
  }
  auto v6bytes = addr.toIPv6Address();
  v6DataBuffer->append((const char*)v6bytes.c, IPV6_ADDRESS_SIZE);
  value.type = FWP_BYTE_ARRAY16_TYPE;
  value.byteArray16 = (FWP_BYTE_ARRAY16*)v6DataBuffer->data();
}

bool WindowsFirewall::blockTrafficOnPort(uint port, uint8_t weight,
                                         const QString& title) {
  // Allow Traffic to IP with PORT using any protocol
  FWPM_FILTER_CONDITION0 conds[3];
  conds[0].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
  conds[0].matchType = FWP_MATCH_EQUAL;
  conds[0].conditionValue.type = FWP_UINT8;
  conds[0].conditionValue.uint8 = (IPPROTO_UDP);

  conds[1].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
  conds[1].matchType = FWP_MATCH_EQUAL;
  conds[1].conditionValue.type = FWP_UINT8;
  conds[1].conditionValue.uint8 = (IPPROTO_TCP);

  conds[2].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
  conds[2].matchType = FWP_MATCH_EQUAL;
  conds[2].conditionValue.type = FWP_UINT16;
  conds[2].conditionValue.uint16 = port;

  // Assemble the Filter base
  FWPM_FILTER0 filter;
  memset(&filter, 0, sizeof(filter));
  filter.filterCondition = conds;
  filter.numFilterConditions = 3;
  filter.action.type = FWP_ACTION_BLOCK;
  filter.weight.type = FWP_UINT8;
  filter.weight.uint8 = weight;
  filter.subLayerKey = ST_FW_WINFW_BASELINE_SUBLAYER_KEY;

  QString description("Block %1 on Port %2");
  filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
  if (!enableFilter(&filter, title, description.arg("outgoing v6").arg(port))) {
    return false;
  }
  filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
  if (!enableFilter(&filter, title, description.arg("outgoing v4").arg(port))) {
    return false;
  }

  filter.layerKey = FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;
  if (!enableFilter(&filter, title, description.arg("incoming v4").arg(port))) {
    return false;
  }
  filter.layerKey = FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;
  if (!enableFilter(&filter, title, description.arg("incoming v6").arg(port))) {
    return false;
  }
  return true;
}

bool WindowsFirewall::enableFilter(FWPM_FILTER0* filter, const QString& title,
                                   const QString& description,
                                   const QString& peer) {
  uint64_t filterID = 0;
  auto name = title.toStdWString();
  auto desc = description.toStdWString();
  filter->displayData.name = (PWSTR)name.c_str();
  filter->displayData.description = (PWSTR)desc.c_str();
  auto result = FwpmFilterAdd0(m_sessionHandle, filter, NULL, &filterID);
  if (result != ERROR_SUCCESS) {
    logger.error() << "Failed to enable filter: " << title << " "
                   << description;
    return false;
  }
  logger.info() << "Filter added: " << title << ":" << description;
  if (peer.isEmpty()) {
    m_activeRules.append(filterID);
  } else {
    m_peerRules.insert(peer, filterID);
  }
  return true;
}

bool WindowsFirewall::allowLoopbackTraffic(uint8_t weight,
                                           const QString& title) {
  QList<QNetworkInterface> networkInterfaces =
      QNetworkInterface::allInterfaces();
  for (const auto& iface : networkInterfaces) {
    if (iface.type() != QNetworkInterface::Loopback) {
      continue;
    }
    if (!allowTrafficOfAdapter(iface.index(), weight,
                               title.arg(iface.name()))) {
      return false;
    }
  }
  return true;
}
