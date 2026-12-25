#include "../core/protocols/xrayRoutes.h"
#include "xrayipv6routepolicy.h"

#ifdef Q_OS_WIN
    #include "xraywindowsroutes.h"

    #include "../platforms/windows/daemon/windowsxraytransition.h"
    #include <QNetworkInterface>
    #include <QRandomGenerator>
    #include <QScopeGuard>
#endif

#include <QtTest>

#include <algorithm>

class XrayIpv6RoutePolicyTest : public QObject
{
    Q_OBJECT

private slots:
    void fullTunnelOwnsOnlyItsIpv4DnsRoutes()
    {
        using namespace amnezia::protocols::xray;
        const QHostAddress dns(QStringLiteral("192.0.2.53"));
        const auto prefixes =
                fullTunnelIpv4Routes({ dns, dns, QHostAddress::AnyIPv4, QHostAddress::LocalHost,
                                       QHostAddress::Broadcast, QHostAddress(QStringLiteral("2001:db8::53")),
                                       QHostAddress(QStringLiteral("224.0.0.1")), QHostAddress() });
        QCOMPARE(prefixes.size(), 9);
        QCOMPARE(prefixes.last(), QStringLiteral("192.0.2.53/32"));
        for (quint32 high = 0; high <= 255; ++high) {
            const QHostAddress ip(high << 24);
            const auto matches = std::count_if(prefixes.cbegin(), prefixes.cend(), [&](const auto &prefix) {
                return ip.isInSubnet(QHostAddress::parseSubnet(prefix));
            });
            QCOMPARE(matches, high == 0 ? 0 : 1);
        }
    }

#ifdef Q_OS_WIN
    void nativeTransitionFiltersRollBackTogether()
    {
        if (qgetenv("AMNEZIA_TEST_RUNNER") != "github-hosted" || qgetenv("GITHUB_ACTIONS") != "true") {
            QSKIP("Requires the disposable Windows routing job");
        }
        FWPM_SESSION0 session {};
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        HANDLE engine = nullptr;
        QCOMPARE(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine), DWORD(ERROR_SUCCESS));
        const auto close = qScopeGuard([&] { FwpmEngineClose0(engine); });
        QCOMPARE(FwpmTransactionBegin0(engine, 0), DWORD(ERROR_SUCCESS));
        auto abort = qScopeGuard([&] { FwpmTransactionAbort0(engine); });
        QCOMPARE(WindowsXrayTransition::install(engine), DWORD(ERROR_SUCCESS));
        QCOMPARE(FwpmTransactionAbort0(engine), DWORD(ERROR_SUCCESS));
        abort.dismiss();

        FWPM_SUBLAYER0 *sublayer = nullptr;
        const auto release = qScopeGuard([&] {
            if (sublayer) {
                FwpmFreeMemory0(reinterpret_cast<void **>(&sublayer));
            }
        });
        QCOMPARE(FwpmSubLayerGetByKey0(engine, &WindowsXrayTransition::key, &sublayer), DWORD(FWP_E_SUBLAYER_NOT_FOUND));
    }

    void nativeLoopbackRouteLifecycle()
    {
        if (qgetenv("AMNEZIA_TEST_RUNNER") != "github-hosted" || qgetenv("GITHUB_ACTIONS") != "true") {
            QSKIP("Requires the disposable Windows routing job");
        }
        NET_LUID loopback {};
        for (const auto &iface : QNetworkInterface::allInterfaces()) {
            if (iface.flags().testFlag(QNetworkInterface::IsLoopBack)) {
                QCOMPARE(ConvertInterfaceIndexToLuid(iface.index(), &loopback), DWORD(NO_ERROR));
                break;
            }
        }
        QVERIFY(loopback.Value != 0);
        auto bytes = QHostAddress(QStringLiteral("2001:db8::")).toIPv6Address();
        for (int i = 4; i < 15; ++i) {
            bytes[i] = static_cast<quint8>(QRandomGenerator::system()->generate());
        }
        const auto guard = XrayWindowsRoutes::route(loopback, QHostAddress(bytes).toString() + QStringLiteral("/127"));
        bytes[15] = 1;
        const auto target = XrayWindowsRoutes::route(loopback, QHostAddress(bytes).toString() + QStringLiteral("/128"));
        const auto missing = [](MIB_IPFORWARD_ROW2 row) {
            const auto status = GetIpForwardEntry2(&row);
            return status == ERROR_NOT_FOUND || status == ERROR_FILE_NOT_FOUND;
        };
        QVERIFY(missing(guard));
        QVERIFY(missing(target));
        QList<MIB_IPFORWARD_ROW2> owned;
        const auto cleanup = qScopeGuard([&] {
            if (!XrayWindowsRoutes::remove(owned)) {
                QTest::qFail("Failed to clean up test-owned loopback routes", __FILE__, __LINE__);
            }
        });
        QCOMPARE(CreateIpForwardEntry2(&guard), DWORD(NO_ERROR));
        owned.append(guard);
        QCOMPARE(CreateIpForwardEntry2(&target), DWORD(NO_ERROR));
        owned.append(target);
        const auto duplicate = CreateIpForwardEntry2(&target);
        QVERIFY(duplicate == ERROR_OBJECT_ALREADY_EXISTS || duplicate == ERROR_ALREADY_EXISTS);
        QCOMPARE(DeleteIpForwardEntry2(&target), DWORD(NO_ERROR));
        QVERIFY(missing(target));
        QVERIFY(!missing(guard));
        QVERIFY(XrayWindowsRoutes::ensure(owned, 2));
        QVERIFY(XrayWindowsRoutes::ensure(owned, 2));
        QVERIFY(!missing(target));
        QVERIFY(XrayWindowsRoutes::remove(owned));
        QVERIFY(missing(guard));
        QVERIFY(missing(target));
    }
#endif

    void tunnelCoversBlockedRangesWithoutWidening()
    {
        using namespace XrayIpv6RoutePolicy;
        for (int byte = 0; byte <= 255; ++byte) {
            Q_IPV6ADDR bytes {};
            bytes[0] = static_cast<quint8>(byte);
            const QHostAddress address(bytes);
            const auto matches = [&address](const auto &prefixes) {
                return std::count_if(prefixes.cbegin(), prefixes.cend(), [&address](const QString &cidr) {
                    return address.isInSubnet(QHostAddress::parseSubnet(cidr));
                });
            };
            const bool shouldRoute = (byte >= 0x20 && byte <= 0x3f) || byte == 0xfc || byte == 0xfd;
            QCOMPARE(matches(blockedPrefixes), shouldRoute ? 1 : 0);
            QCOMPARE(matches(tunnelPrefixes), shouldRoute ? 1 : 0);
        }

        for (const auto &route : tunnelPrefixes) {
            const auto subnet = QHostAddress::parseSubnet(route);
            QVERIFY(std::any_of(blockedPrefixes.cbegin(), blockedPrefixes.cend(), [&subnet](const QString &cidr) {
                const auto parent = QHostAddress::parseSubnet(cidr);
                return subnet.second == parent.second + 1 && subnet.first.isInSubnet(parent);
            }));
        }
    }

    void rejectsInvalidOrStaleOwners()
    {
        using namespace XrayIpv6RoutePolicy;
        QVERIFY(owns(9, 9));
        QVERIFY(!owns(0, 0));
        QVERIFY(!owns(-1, -1));
        QVERIFY(!owns(8, 9));
        QVERIFY(!owns(9, 0));

        QVERIFY(canConfigure(9, 9, false));
        QVERIFY(!canConfigure(9, 9, true));
        QVERIFY(!canConfigure(8, 9, false));
    }

    void handsOffOnlyACompleteGuardToANewerTunnel()
    {
        using namespace XrayIpv6RoutePolicy;
        const auto count = blockedPrefixes.size();
        QVERIFY(canTransferGuard(9, 10, count));
        QVERIFY(!canTransferGuard(9, 0, count));
        QVERIFY(!canTransferGuard(9, 8, count));
        QVERIFY(!canTransferGuard(9, 9, count));
        QVERIFY(!canTransferGuard(0, 1, count));
        QVERIFY(!canTransferGuard(9, 10, count - 1));
    }

    void repairsOnlyMissingGuardRows()
    {
        using namespace XrayIpv6RoutePolicy;
        using Route = QPair<quint64, QString>;
        QList<Route> owned;
        for (const auto &prefix : blockedPrefixes) {
            owned.append(Route { 1, prefix });
        }
        auto table = owned;
        const auto missing = table.takeAt(1);
        const Route other { 2, missing.second };
        table.append(other);
        const auto present = [&](const Route &row) { return table.contains(row); };
        const auto deny = [](const Route &) { return false; };
        QVERIFY(!ensureRoutes(owned, blockedPrefixes.size(), present, deny));
        QList<Route> created;
        const auto install = [&](const Route &row) {
            created.append(row);
            table.append(row);
            return true;
        };
        QVERIFY(ensureRoutes(owned, blockedPrefixes.size(), present, install));
        QVERIFY(ensureRoutes(owned, blockedPrefixes.size(), present, install));
        QCOMPARE(created, QList<Route> { missing });
        QVERIFY(!ensureRoutes(owned.mid(1), blockedPrefixes.size(), present, install));

        const auto remove = [&](const Route &row) { return table.removeOne(row); };
        QVERIFY(!removeOwnedRows(owned, [&](const Route &row) { return row != missing && remove(row); }));
        QCOMPARE(owned.size(), 2);
        QCOMPARE(owned.constLast(), missing);
        QVERIFY(removeOwnedRows(owned, remove));
        QVERIFY(owned.isEmpty());
        QCOMPARE(table, QList<Route> { other });
    }

    void cannotMixLegacyAndFullModesUnderOneOwner()
    {
        using namespace XrayIpv6RoutePolicy;
        QVERIFY(canPrepareMode(TunnelMode::Unset, TunnelMode::Legacy));
        QVERIFY(canPrepareMode(TunnelMode::Unset, TunnelMode::Full));
        QVERIFY(canPrepareMode(TunnelMode::Legacy, TunnelMode::Legacy));
        QVERIFY(canPrepareMode(TunnelMode::Full, TunnelMode::Full));
        QVERIFY(!canPrepareMode(TunnelMode::Legacy, TunnelMode::Full));
        QVERIFY(!canPrepareMode(TunnelMode::Full, TunnelMode::Legacy));
        QVERIFY(!canPrepareMode(TunnelMode::Full, TunnelMode::Unset));
    }

    void capsWindowsTunMtuWithoutIncreasingIt()
    {
        using namespace XrayIpv6RoutePolicy;
        QCOMPARE(boundedWindowsTunMtu(1280), quint32(1280));
        QCOMPARE(boundedWindowsTunMtu(1420), quint32(1420));
        QCOMPARE(boundedWindowsTunMtu(1500), quint32(1420));
        QVERIFY(shouldRestoreWindowsTunMtu(1500, 1420));
        QVERIFY(!shouldRestoreWindowsTunMtu(1500, 1280));
        QVERIFY(!shouldRestoreWindowsTunMtu(1280, 1420));
    }

    void acceptsOnlyConfiguredUnicastPeers()
    {
        using namespace XrayIpv6RoutePolicy;
        const QStringList hosts { QStringLiteral("2001:db8::1"),
                                  QStringLiteral("vpn.example"),
                                  QStringLiteral("::"),
                                  QStringLiteral("::1"),
                                  QStringLiteral("fe80::1"),
                                  QStringLiteral("ff02::1"),
                                  QStringLiteral("::ffff:192.0.2.1") };
        const auto resolve = [](const QString &host) {
            if (host == QStringLiteral("vpn.example")) {
                return QList<QHostAddress> { QHostAddress(QStringLiteral("2001:db8::2")) };
            }
            return QList<QHostAddress> {};
        };
        QVERIFY(isConfiguredPeer(QHostAddress(QStringLiteral("2001:db8::1")), hosts, resolve));
        QVERIFY(isConfiguredPeer(QHostAddress(QStringLiteral("2001:db8::2")), hosts, resolve));
        QVERIFY(!isConfiguredPeer(QHostAddress(QStringLiteral("2001:db8::3")), hosts, resolve));
        QVERIFY(!isConfiguredPeer(QHostAddress(QStringLiteral("::")), hosts, resolve));
        QVERIFY(!isConfiguredPeer(QHostAddress(QStringLiteral("::1")), hosts, resolve));
        QVERIFY(!isConfiguredPeer(QHostAddress(QStringLiteral("fe80::1")), hosts, resolve));
        QVERIFY(!isConfiguredPeer(QHostAddress(QStringLiteral("ff02::1")), hosts, resolve));
        QVERIFY(!isConfiguredPeer(QHostAddress(QStringLiteral("192.0.2.1")), hosts, resolve));
        QVERIFY(!isConfiguredPeer(QHostAddress(QStringLiteral("::ffff:192.0.2.1")), hosts, resolve));
    }
};

QTEST_APPLESS_MAIN(XrayIpv6RoutePolicyTest)
#include "testXrayIpv6RoutePolicy.moc"
