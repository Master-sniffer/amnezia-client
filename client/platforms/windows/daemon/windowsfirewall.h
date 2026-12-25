/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef WINDOWSFIREWALL_H
#define WINDOWSFIREWALL_H

#pragma comment(lib, "Fwpuclnt")

// Note: The windows.h import needs to come before the fwpmu.h import.
// clang-format off
#include <windows.h>
#include <fwpmu.h>
// clang-format on

#include <QByteArray>
#include <QHostAddress>
#include <QObject>
#include <QString>

#include "../client/daemon/interfaceconfig.h"

class IpAdressRange;
class QWinEventNotifier;
struct FWP_VALUE0_;
struct FWP_CONDITION_VALUE0_;

class WindowsFirewall final : public QObject {
 public:
  /**
   * @brief Opens the Windows Filtering Platform, initializes the session,
   * sublayer. Returns a WindowsFirewall object if successful, otherwise
   * nullptr. If there is already a WindowsFirewall object, it will be returned.
   *
   * @param parent - parent QObject
   * @return WindowsFirewall* - nullptr if failed to open the Windows Filtering
   * Platform.
   */
  static WindowsFirewall* create(QObject* parent);
  ~WindowsFirewall() override;

  bool enableInterface(int vpnAdapterIndex, bool replaceExisting = false);
  bool allowDirectRelay(const QString &program, quint64 uplink);
  bool stopDirectRelay();
  bool guardXrayTransition(bool enabled);
  void startGatewayDiscovery(int adapterIndex, const QString &peer);
  void stopGatewayDiscovery();
  bool enableLanBypass(const QList<IPAddress>& ranges);
  bool enablePeerTraffic(const InterfaceConfig &config);
  bool enableXrayTunnel(const InterfaceConfig &config, int vpnAdapterIndex, int uplinkIndex);
  bool disablePeerTraffic(const QString& pubkey);
  bool disableKillSwitch();
  bool allowAllTraffic();
  bool allowTrafficRange(const QStringList &ranges, bool strict, bool append = false);

  private:
  static bool initSublayer();
  WindowsFirewall(HANDLE session, QObject* parent);
  void updateGatewayDiscovery(quint64 interfaceLuid);
  bool clearGatewayRules();
  bool deleteRules(const QList<uint64_t> &rules);
  template<typename Install> bool updateRules(bool replace, Install install);
  HANDLE m_sessionHandle;
  HANDLE m_directSession = nullptr;
  HANDLE m_xrayTransition = nullptr;
  HANDLE m_gatewaySession = nullptr;
  HANDLE m_gatewayWatch = nullptr;
  QWinEventNotifier *m_gatewayNotifier = nullptr;
  QHostAddress m_gatewayAddress;
  bool m_init = false;
  bool m_interfaceRulesInstalled = false;
  QList<uint64_t> m_activeRules;
  QList<uint64_t> m_rangeRules;
  QStringList m_allowedRanges;
  QMultiMap<QString, uint64_t> m_peerRules;

  bool addInterfaceRules(int vpnAdapterIndex, bool allowService);
  bool addPeerRules(const InterfaceConfig &config, quint64 dnsInterface = 0);
  bool allowXrayPeer(const QHostAddress &address, int uplinkIndex, const QString &peer);
  bool allowTrafficForAppOnAll(const QString& exePath, int weight,
                               const QString& title);
  bool blockTrafficTo(const QList<IPAddress>& range, uint8_t weight,
                      const QString& title, const QString& peer = QString());
  bool blockTrafficTo(const IPAddress& addr, uint8_t weight,
                      const QString& title, const QString& peer = QString());
  bool blockTrafficOnPort(uint port, uint8_t weight, const QString& title);
  bool allowTrafficTo(const IPAddress& addr, int weight, const QString& title,
                      const QString& peer = QString());
  bool allowTrafficTo(const QHostAddress &targetIP, uint port, int weight, const QString &title,
                      const QString &peer = QString(), quint64 dnsInterface = 0);
  bool allowTrafficOfAdapter(int networkAdapter, uint8_t weight,
                             const QString& title);
  bool allowDHCPTraffic(uint8_t weight, const QString& title);
  bool allowHyperVTraffic(uint8_t weight, const QString& title);
  bool allowLoopbackTraffic(uint8_t weight, const QString& title);

  // Utils
  QString getCurrentPath();
  void importAddress(const QHostAddress& addr, OUT FWP_VALUE0_& value,
                     OUT QByteArray* v6DataBuffer);
  void importAddress(const QHostAddress& addr, OUT FWP_CONDITION_VALUE0_& value,
                     OUT QByteArray* v6DataBuffer);
  bool enableFilter(FWPM_FILTER0* filter, const QString& title,
                    const QString& description,
                    const QString& peer = QString());
};

#endif  // WINDOWSFIREWALL_H
