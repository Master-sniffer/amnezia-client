#include "../core/protocols/windowsXrayPeer.h"
#include "../core/protocols/windowsXrayStartup.h"
#include "../core/protocols/xrayRoutes.h"
#include "xrayipv6routepolicy.h"
#include "xraywindowswatchdog.h"

#ifdef Q_OS_WIN
    #include "xraywindowsguard.h"
    #include "xraywindowsroutes.h"

    #include "../platforms/windows/daemon/windowsroutingfilters.h"
    #include "../platforms/windows/windowsXrayRoute.h"
    #include <QNetworkInterface>
    #include <QRandomGenerator>
    #include <QScopeGuard>
#endif

#include <QLocalServer>
#include <QProcess>
#include <QtTest>

#include <algorithm>

class XrayIpv6RoutePolicyTest : public QObject
{
    Q_OBJECT

    static QLocalSocket *connectControl(QLocalServer &server, QLocalSocket &client)
    {
        if (!server.listen(QUuid::createUuid().toString(QUuid::WithoutBraces))) {
            return nullptr;
        }
        client.connectToServer(server.serverName());
        if (!client.waitForConnected(5000) || (!server.hasPendingConnections() && !server.waitForNewConnection(5000))) {
            return nullptr;
        }
        return server.nextPendingConnection();
    }

    static QJsonObject xrayPeer()
    {
        return QJsonDocument::fromJson(R"({
            "inbounds": [{"protocol":"socks","listen":"127.0.0.1"}],
            "outbounds": [{
                "protocol":"vless",
                "settings":{"vnext":[{"address":"peer.invalid","port":443,"users":[]}]},
                "streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"tls.invalid"}}
            }]
        })")
                .object();
    }

#ifdef Q_OS_WIN
    static NET_LUID loopbackLuid()
    {
        NET_LUID loopback {};
        for (const auto &iface : QNetworkInterface::allInterfaces()) {
            if (iface.flags().testFlag(QNetworkInterface::IsLoopBack)
                && ConvertInterfaceIndexToLuid(iface.index(), &loopback) == NO_ERROR) {
                return loopback;
            }
        }
        return {};
    }

    static bool missing(MIB_IPFORWARD_ROW2 row)
    {
        const auto status = GetIpForwardEntry2(&row);
        return status == ERROR_NOT_FOUND || status == ERROR_FILE_NOT_FOUND;
    }

    static auto removeOnExit(QList<MIB_IPFORWARD_ROW2> &owned)
    {
        return qScopeGuard([&owned] {
            if (!XrayWindowsRoutes::remove(owned)) {
                QTest::qFail("Failed to clean up test-owned loopback routes", __FILE__, __LINE__);
            }
        });
    }
#endif

private slots:
    void wintunStartupRequiresDeviceNotReadyBeforeRouting()
    {
        WindowsXrayStartup startup;
        const QByteArray diagnostic =
                "[ENGINE] failed to start: create tun: Error creating interface: The device is not ready for use.";
        for (qsizetype split = 0; split <= diagnostic.size(); ++split) {
            startup.beginHelper();
            QVERIFY(!startup.observe(diagnostic.left(split)));
            QVERIFY(!startup.observe(diagnostic.mid(split)));
            QVERIFY(startup.deviceNotReady(1, QProcess::NormalExit));
            QVERIFY(!startup.deviceNotReady(1, QProcess::CrashExit));
            QVERIFY(!startup.deviceNotReady(0, QProcess::NormalExit));
            QVERIFY(!startup.deviceNotReady(2, QProcess::NormalExit));
        }

        startup.beginHelper();
        QVERIFY(!startup.observe("[ENGINE] failed to start: create tun: Access denied"));
        QVERIFY(!startup.deviceNotReady(1, QProcess::NormalExit));
        QVERIFY(!startup.observe("Wintun: adapter error 0x000010DF"));
        QVERIFY(startup.deviceNotReady(1, QProcess::NormalExit));
        QVERIFY(!startup.observe("[STACK] tun://tun2 <-> so"));
        QVERIFY(startup.observe("cks5://"));
        QVERIFY(!startup.observe("[STACK] tun://tun2 <-> socks5://"));
        QVERIFY(!startup.observe("The device is not ready"));
        QVERIFY(!startup.deviceNotReady(1, QProcess::NormalExit));
        QVERIFY(startup.routingStarted());
    }

    void onlyWintunDeviceQueryTimeoutCanRetry()
    {
        WindowsXrayStartup startup;
        const QByteArray diagnostic =
                "Wintun: Timed out waiting for device query: The wait operation timed out (0x00000102)";
        for (qsizetype split = 0; split <= diagnostic.size(); ++split) {
            startup.beginHelper();
            QVERIFY(!startup.observe(diagnostic.left(split)));
            QVERIFY(!startup.observe(diagnostic.mid(split)));
            QVERIFY(startup.deviceNotReady(1, QProcess::NormalExit));
            QVERIFY(!startup.deviceNotReady(1, QProcess::CrashExit));
            QVERIFY(!startup.deviceNotReady(0, QProcess::NormalExit));
        }

        startup.beginHelper();
        QVERIFY(!startup.observe("SOCKS5: The wait operation timed out (0x00000102)"));
        QVERIFY(!startup.deviceNotReady(1, QProcess::NormalExit));
        QVERIFY(startup.observe("[STACK] tun://tun2 <-> socks5://"));
        QVERIFY(!startup.observe(diagnostic));
        QVERIFY(!startup.deviceNotReady(1, QProcess::NormalExit));
    }

    void retryRejectsReplacedOrPartiallyConfiguredOwners()
    {
        using namespace XrayIpv6RoutePolicy;
        QVERIFY(canRetryStartup(9, 0, 9, 9, TunnelMode::Unset, false));
        QVERIFY(canRetryStartup(9, 9, 9, 0, TunnelMode::Unset, true));
        QVERIFY(!canRetryStartup(9, 9, 9, 0, TunnelMode::Unset, false));
        QVERIFY(!canRetryStartup(9, 0, 9, 0, TunnelMode::Unset, false));
        QVERIFY(!canRetryStartup(9, 0, 10, 9, TunnelMode::Unset, false));
        QVERIFY(!canRetryStartup(9, 10, 10, 9, TunnelMode::Unset, true));
        QVERIFY(!canRetryStartup(0, 0, 0, 0, TunnelMode::Unset, true));
        QVERIFY(!canRetryStartup(9, 9, 9, 0, TunnelMode::Full, true));
        QVERIFY(!canRetryStartup(9, 0, 9, 9, TunnelMode::Legacy, false));
    }

    void onlyInitialWindowsStartupCanRetryFailedHelper()
    {
        QLocalServer server;
        QLocalSocket client;
        auto *control = connectControl(server, client);
        QVERIFY(control);

        XrayWindowsWatchdog watchdog;
        QProcess helper;
#ifdef Q_OS_WIN
        helper.setProgram(qEnvironmentVariable("SystemRoot") + QStringLiteral("/System32/cmd.exe"));
        helper.setArguments({ QStringLiteral("/D"), QStringLiteral("/Q") });
#else
        helper.setProgram(QStringLiteral("/bin/sh"));
#endif
        for (const bool initial : { true, false }) {
            for (const bool extended : { false, true }) {
                watchdog.waitForRoutes(7, initial);
                helper.start();
                QVERIFY(helper.waitForStarted(5000));
                watchdog.watchTun2Socks(7, control, &helper);
                if (extended) {
                    QVERIFY(watchdog.extendOrExpireStartup());
                    QCOMPARE(watchdog.interval(), 30000);
                }
                QCOMPARE(watchdog.retryOwner(), 0);
                helper.write("exit 1\n");
                helper.closeWriteChannel();
                QVERIFY(helper.waitForFinished(5000));
                QCOMPARE(helper.exitCode(), 1);
                QCOMPARE(watchdog.retryOwner(), initial ? 7 : 0);
                watchdog.retryCleanup();
                QCOMPARE(watchdog.retryOwner(), 0);
            }
        }
    }

    void slowWindowsTunnelStartupKeepsCleanupBounded()
    {
        XrayWindowsWatchdog watchdog;
        QSignalSpy expired(&watchdog, &QTimer::timeout);
        watchdog.waitForRoutes(1);
        QVERIFY(watchdog.isActive());
        QCOMPARE(watchdog.timerType(), Qt::PreciseTimer);
        QCOMPARE(watchdog.interval(), 60000);

        QTimerEvent abandoned(watchdog.timerId());
        QCoreApplication::sendEvent(&watchdog, &abandoned);
        QCOMPARE(expired.size(), 1);
        QVERIFY(!watchdog.isActive());

        watchdog.retryCleanup();
        QCOMPARE(watchdog.interval(), 5000);
        QVERIFY(watchdog.isActive());
        QTimerEvent retry(watchdog.timerId());
        QCoreApplication::sendEvent(&watchdog, &retry);
        QCOMPARE(expired.size(), 2);
        QVERIFY(!watchdog.isActive());

        watchdog.retryCleanup();
        QTimerEvent stale(watchdog.timerId());
        watchdog.disarm();
        watchdog.waitForRoutes(2);
        QCoreApplication::sendEvent(&watchdog, &stale);
        QCOMPARE(expired.size(), 2);
        QVERIFY(watchdog.isActive());
        QCOMPARE(watchdog.interval(), 60000);

        QTimerEvent completed(watchdog.timerId());
        watchdog.disarm();
        QCoreApplication::sendEvent(&watchdog, &completed);
        QCOMPARE(expired.size(), 2);
        QVERIFY(!watchdog.isActive());
    }

    void onlyLiveWindowsTunnelStartupGetsOneExtension()
    {
        QLocalServer server;
        QLocalSocket client;
        auto *control = connectControl(server, client);
        QVERIFY(control);

        QProcess helper;
#ifdef Q_OS_WIN
        helper.start(qEnvironmentVariable("SystemRoot") + QStringLiteral("/System32/sort.exe"));
#else
        helper.start(QStringLiteral("/bin/cat"));
#endif
        QVERIFY(helper.waitForStarted(5000));
        XrayWindowsWatchdog watchdog;
        int cleanups = 0;
        QList<qint64> retries;
        connect(&watchdog, &QTimer::timeout, &watchdog, [&] {
            if (const auto owner = watchdog.retryOwner()) {
                retries.append(owner);
            }
            if (!watchdog.extendOrExpireStartup()) {
                ++cleanups;
            }
        });
        const auto expire = [&] {
            QTimerEvent event(watchdog.timerId());
            QCoreApplication::sendEvent(&watchdog, &event);
        };
        watchdog.waitForRoutes(1);
        watchdog.watchTun2Socks(1, control, &helper);
        expire();
        QCOMPARE(cleanups, 0);
        QVERIFY(retries.isEmpty());
        QVERIFY(watchdog.isActive());
        QCOMPARE(watchdog.interval(), 30000);
        watchdog.watchTun2Socks(0, control, &helper);
        watchdog.watchTun2Socks(1, control, &helper);
        expire();
        QCOMPARE(cleanups, 1);
        QCOMPARE(retries, QList<qint64> { 1 });
        QVERIFY(!watchdog.isActive());
        QCOMPARE(helper.state(), QProcess::Running);

        watchdog.waitForRoutes(1);
        watchdog.watchTun2Socks(1, control, &helper);
        QTimerEvent previousOwner(watchdog.timerId());
        watchdog.waitForRoutes(2);
        watchdog.watchTun2Socks(1, control, &helper);
        QCoreApplication::sendEvent(&watchdog, &previousOwner);
        QVERIFY(watchdog.isActive());
        QCOMPARE(watchdog.interval(), 60000);
        QCOMPARE(cleanups, 1);
        expire();
        QCOMPARE(cleanups, 2);

        watchdog.waitForRoutes(3);
        watchdog.watchTun2Socks(3, control, &helper);
        watchdog.retryCleanup();
        watchdog.watchTun2Socks(3, control, &helper);
        QCOMPARE(watchdog.interval(), 5000);
        expire();
        QCOMPARE(cleanups, 3);

        watchdog.waitForRoutes(4);
        watchdog.watchTun2Socks(4, control, &helper);
        helper.closeWriteChannel();
        QVERIFY(helper.waitForFinished(5000));
        expire();
        QCOMPARE(cleanups, 4);

        helper.start();
        QVERIFY(helper.waitForStarted(5000));
        watchdog.waitForRoutes(5);
        watchdog.watchTun2Socks(5, control, &helper);
        expire();
        QCOMPARE(watchdog.interval(), 30000);
        control->abort();
        expire();
        QCOMPARE(cleanups, 5);
        QTRY_COMPARE_WITH_TIMEOUT(helper.state(), QProcess::NotRunning, 5000);

        helper.start();
        QVERIFY(helper.waitForStarted(5000));
        watchdog.waitForRoutes(6);
        watchdog.watchTun2Socks(6, control, &helper);
        expire();
        QCOMPARE(cleanups, 6);
        QTRY_COMPARE_WITH_TIMEOUT(helper.state(), QProcess::NotRunning, 5000);

        helper.start();
        QVERIFY(helper.waitForStarted(5000));
        watchdog.waitForRoutes(7);
        watchdog.watchTun2Socks(7, control, &helper);
        watchdog.waitForRoutes(8);
        expire();
        QCOMPARE(cleanups, 7);
        QVERIFY(!helper.waitForFinished(100));

        watchdog.waitForRoutes(9);
        watchdog.watchTun2Socks(9, control, &helper);
        helper.closeWriteChannel();
        QVERIFY(helper.waitForFinished(5000));
        helper.start();
        QVERIFY(helper.waitForStarted(5000));
        expire();
        QCOMPARE(cleanups, 8);
        QCOMPARE(retries, QList<qint64> { 1 });
        QVERIFY(!helper.waitForFinished(100));
        helper.closeWriteChannel();
        QVERIFY(helper.waitForFinished(5000));
    }

    void pinsOneReachablePeerWithoutChangingTheTlsName()
    {
        using namespace WindowsXrayPeer;
        const QHostAddress v4("192.0.2.1"_L1);
        const QHostAddress v6("2001:db8::7"_L1);
        const auto original = xrayPeer();
        const auto peer = directPeer(original);
        QVERIFY(peer);
        QCOMPARE(peer->host, "peer.invalid"_L1);
        QStringList queries;
        const auto selected = selectAddress(
                *peer,
                [&](const QString &host) {
                    queries.append(host);
                    return QList<QHostAddress> { QHostAddress::LocalHostIPv6, QHostAddress("::ffff:192.0.2.1"_L1), v4,
                                                 v6 };
                },
                [&](const QHostAddress &address) { return address == v4 ? Route::Missing : Route::Uplink; });
        QCOMPARE(queries, QStringList { peer->host });
        QCOMPARE(selected, v6);
        const auto behindGuard = [&](const QHostAddress &ip) { return ip == v6 ? Route::Tunnel : Route::Uplink; };
        QCOMPARE(selectAddress(*peer, [&](const QString &) { return QList<QHostAddress> { v6, v4 }; }, behindGuard), v4);
        QCOMPARE(selectAddress(*peer, [&](const QString &) { return QList<QHostAddress> { v6 }; }, behindGuard), v6);
        const auto bound = QJsonDocument::fromJson(bindXrayPeer(original, peer->host, selected)).object();
        QCOMPARE(tunnelPin(bound, peer->host), v6);
        QVERIFY(pinnedAddress(bound, "other.invalid"_L1).isNull());
        const auto outbound = bound.value("outbounds"_L1).toArray().first().toObject();
        const auto stream = outbound.value("streamSettings"_L1).toObject();
        QCOMPARE(stream.value("tlsSettings"_L1).toObject().value("serverName"_L1).toString(), "tls.invalid"_L1);
        QCOMPARE(outbound.value("settings"_L1),
                 original.value("outbounds"_L1).toArray().first().toObject().value("settings"_L1));
        QCOMPARE(bound.value("inbounds"_L1), original.value("inbounds"_L1));
        QVERIFY(!stream.value("sockopt"_L1).toObject().contains("interface"_L1));
        QVERIFY(!directPeer(bound));
        const auto via = QJsonDocument::fromJson(bindXrayPeer(original, peer->host, v4, "uplink"_L1)).object();
        QCOMPARE(pinnedAddress(via, peer->host), v4);
        QCOMPARE(via.value("outbounds"_L1)
                         .toArray()
                         .first()
                         .toObject()
                         .value("streamSettings"_L1)
                         .toObject()
                         .value("sockopt"_L1)
                         .toObject()
                         .value("interface"_L1)
                         .toString(),
                 "uplink"_L1);
    }

    void checksBothPeerFamiliesBehindTheOldTunnel()
    {
        using namespace WindowsXrayPeer;
        const auto peer = directPeer(xrayPeer());
        QVERIFY(peer);
        const QHostAddress v4("192.0.2.1"_L1);
        const QHostAddress v6("2001:db8::7"_L1);
        const auto resolve = [&](const QString &) { return QList<QHostAddress> { v6, v4 }; };
        const auto covered = [](const QHostAddress &) { return Route::Tunnel; };
        const auto onlyV4 = [&](const QHostAddress &ip) { return ip == v4; };
        const auto onlyV6 = [&](const QHostAddress &ip) { return ip == v6; };
        QCOMPARE(selectAddress(*peer, resolve, covered, onlyV4), v4);
        QCOMPARE(selectAddress(*peer, resolve, covered, onlyV6), v6);
        QVERIFY(selectAddress(*peer, resolve, covered, [](const QHostAddress &) { return false; }).isNull());
        const auto directV4 = [&](const QHostAddress &ip) { return ip == v4 ? Route::Uplink : Route::Tunnel; };
        QCOMPARE(selectAddress(*peer, resolve, directV4, onlyV6), v4);
    }

    void respectsSourceFamilyAndLiteralPeers()
    {
        using namespace WindowsXrayPeer;
        const QHostAddress v4("192.0.2.1"_L1);
        const QHostAddress v6("2001:db8::7"_L1);
        const auto any = [](const QHostAddress &) { return Route::Uplink; };
        auto config = xrayPeer();
        auto outbound = config.value("outbounds"_L1).toArray().first().toObject();
        for (const auto &source : { "0.0.0.0"_L1, "::"_L1 }) {
            outbound.insert("sendThrough"_L1, source);
            config.insert("outbounds"_L1, QJsonArray { outbound });
            const auto peer = directPeer(config);
            QVERIFY(peer);
            const auto expected = source == "0.0.0.0"_L1 ? v4 : v6;
            const auto other = expected == v4 ? v6 : v4;
            const auto pin = [&](const QHostAddress &ip) {
                return tunnelPin(QJsonDocument::fromJson(bindXrayPeer(config, peer->host, ip)).object(), peer->host);
            };
            QCOMPARE(pin(expected), expected);
            QVERIFY(pin(other).isNull());
            QCOMPARE(selectAddress(
                             *peer, [&](const QString &) { return QList<QHostAddress> { other, expected }; }, any),
                     expected);
            QVERIFY(selectAddress(*peer, [&](const QString &) { return QList<QHostAddress> { other }; }, any).isNull());
        }
        const auto numeric = QJsonDocument::fromJson(R"({"outbounds":[{"protocol":"trojan",
            "settings":{"servers":[{"address":"2001:db8::7","port":443}]}}]})")
                                     .object();
        const auto peer = directPeer(numeric);
        QVERIFY(peer);
        bool queried = false;
        QCOMPARE(selectAddress(
                         *peer,
                         [&](const QString &) {
                             queried = true;
                             return QList<QHostAddress> {};
                         },
                         any),
                 v6);
        QVERIFY(!queried);
    }

    void leavesCustomOrAmbiguousOutboundsAlone()
    {
        using namespace WindowsXrayPeer;
        const auto profile = xrayPeer();
        const auto outbound = profile.value("outbounds"_L1).toArray().first().toObject();
        auto config = profile;
        config.insert("dns"_L1, QJsonObject { { "hosts"_L1, QJsonObject { { "domain:invalid"_L1, "192.0.2.3"_L1 } } } });
        QVERIFY(!directPeer(config));
        config = profile;
        config.insert("outbounds"_L1, QJsonArray { outbound, outbound });
        QVERIFY(!directPeer(config));
        auto custom = outbound;
        const auto peer = custom.value("settings"_L1).toObject().value("vnext"_L1).toArray().first();
        custom.insert("settings"_L1, QJsonObject { { "vnext"_L1, QJsonArray { peer, peer } } });
        config.insert("outbounds"_L1, QJsonArray { custom });
        QVERIFY(!directPeer(config));
        for (const auto &option : { "domainStrategy"_L1, "dialerProxy"_L1, "interface"_L1 }) {
            custom = outbound;
            custom.insert("streamSettings"_L1, QJsonObject { { "sockopt"_L1, QJsonObject { { option, "custom"_L1 } } } });
            config.insert("outbounds"_L1, QJsonArray { custom });
            QVERIFY(!directPeer(config));
        }
    }

    void fullTunnelOwnsOnlyItsIpv4DnsRoutes()
    {
        using namespace amnezia::protocols::xray;
        const QHostAddress dns(QStringLiteral("192.0.2.53"));
        const auto prefixes = fullTunnelRoutes({ dns, dns, QHostAddress::AnyIPv4, QHostAddress::LocalHost,
                                                 QHostAddress::Broadcast, QHostAddress(QStringLiteral("224.0.0.1")),
                                                 QHostAddress(QStringLiteral("2001:db8::53")), QHostAddress() },
                                               {});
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

    void fullTunnelDnsIpv6HostRoutes()
    {
        using namespace amnezia::protocols::xray;
        const QHostAddress global(QStringLiteral("2001:db8::53"));
        const QHostAddress uniqueLocal(QStringLiteral("fd12:3456:789a::53"));
        const auto prefixes =
                fullTunnelRoutes({ global, uniqueLocal, global, QHostAddress::AnyIPv6, QHostAddress::LocalHostIPv6,
                                   QHostAddress(QStringLiteral("fe80::53")), QHostAddress(QStringLiteral("ff02::53")),
                                   QHostAddress(QStringLiteral("::ffff:192.0.2.53")),
                                   QHostAddress(QStringLiteral("fd12:3456:789a::53%7")) },
                                 XrayIpv6RoutePolicy::tunnelPrefixes);
        QCOMPARE(prefixes,
                 fullTunnelIpv4Prefixes + XrayIpv6RoutePolicy::tunnelPrefixes
                         + QStringList({ QStringLiteral("2001:db8::53/128"), QStringLiteral("fd12:3456:789a::53/128") }));

        const auto lan = QHostAddress::parseSubnet(QStringLiteral("fd12:3456:789a::/64"));
        const auto host = QHostAddress::parseSubnet(prefixes.last());
        QVERIFY(uniqueLocal.isInSubnet(lan));
        QVERIFY(uniqueLocal.isInSubnet(host));
        QVERIFY(host.second > lan.second);
        const QHostAddress neighbor(QStringLiteral("fd12:3456:789a::54"));
        QVERIFY(neighbor.isInSubnet(lan));
        QVERIFY(!neighbor.isInSubnet(host));
    }

#ifdef Q_OS_WIN
    void nativeRoutingFiltersRollBackTogether()
    {
        if (qgetenv("AMNEZIA_TEST_RUNNER") != "github-hosted" || qgetenv("GITHUB_ACTIONS") != "true") {
            QSKIP("Requires the disposable Windows routing job");
        }
        wchar_t path[MAX_PATH];
        const auto length = GetModuleFileNameW(nullptr, path, MAX_PATH);
        QVERIFY(length > 0 && length < MAX_PATH);
        const auto program = QString::fromWCharArray(path, int(length));
        const auto loopback = loopbackLuid();
        QVERIFY(loopback.Value != 0);
        FWPM_SESSION0 session {};
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        HANDLE engine = nullptr;
        QCOMPARE(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine), DWORD(ERROR_SUCCESS));
        const auto close = qScopeGuard([&] { FwpmEngineClose0(engine); });
        QCOMPARE(FwpmTransactionBegin0(engine, 0), DWORD(ERROR_SUCCESS));
        auto abort = qScopeGuard([&] { FwpmTransactionAbort0(engine); });
        QCOMPARE(WindowsRoutingFilters::installTransition(engine), DWORD(ERROR_SUCCESS));
        QVERIFY(WindowsRoutingFilters::installDirectRelay(engine, WindowsRoutingFilters::transitionKey, program,
                                                          loopback.Value, 1));
        QCOMPARE(FwpmTransactionAbort0(engine), DWORD(ERROR_SUCCESS));
        abort.dismiss();

        FWPM_SUBLAYER0 *sublayer = nullptr;
        const auto release = qScopeGuard([&] {
            if (sublayer) {
                FwpmFreeMemory0(reinterpret_cast<void **>(&sublayer));
            }
        });
        QCOMPARE(FwpmSubLayerGetByKey0(engine, &WindowsRoutingFilters::transitionKey, &sublayer),
                 DWORD(FWP_E_SUBLAYER_NOT_FOUND));
    }

    void nativeUplinkBehindLoopbackRoute()
    {
        if (qgetenv("AMNEZIA_TEST_RUNNER") != "github-hosted" || qgetenv("GITHUB_ACTIONS") != "true") {
            QSKIP("Requires the disposable Windows routing job");
        }
        const auto loopback = loopbackLuid();
        QVERIFY(loopback.Value != 0);
        NET_IFINDEX loopbackIndex = 0;
        QCOMPARE(ConvertInterfaceLuidToIndex(&loopback, &loopbackIndex), DWORD(NO_ERROR));

        const QHostAddress peer(QStringLiteral("192.0.2.%1").arg(QRandomGenerator::system()->bounded(1, 255)));
        const auto destination = windowsinclude::socketAddress(peer).Ipv4.sin_addr.s_addr;
        MIB_IPFORWARDROW baseline {};
        QCOMPARE(GetBestRoute(destination, 0, &baseline), DWORD(NO_ERROR));
        QVERIFY(baseline.dwForwardMask != 0xffffffffU);
        QVERIFY(baseline.dwForwardIfIndex != loopbackIndex);
        NET_LUID uplink {};
        QCOMPARE(ConvertInterfaceIndexToLuid(baseline.dwForwardIfIndex, &uplink), DWORD(NO_ERROR));
        QCOMPARE(WindowsXrayPeer::coveredUplink(peer, uplink.Value).index, int(baseline.dwForwardIfIndex));

        const auto row = XrayWindowsRoutes::route(loopback, peer.toString() + QStringLiteral("/32"));
        QList<MIB_IPFORWARD_ROW2> owned;
        const auto cleanup = removeOnExit(owned);
        QCOMPARE(CreateIpForwardEntry2(&row), DWORD(NO_ERROR));
        owned.append(row);
        MIB_IPFORWARDROW redirected {};
        QCOMPARE(GetBestRoute(destination, 0, &redirected), DWORD(NO_ERROR));
        QCOMPARE(redirected.dwForwardMask, DWORD(0xffffffffU));
        QCOMPARE(redirected.dwForwardIfIndex, loopbackIndex);
        QVERIFY(XrayWindowsRoutes::resolverRoutesUseTunnel(owned));
        auto expected = row;
        expected.InterfaceLuid = uplink;
        QVERIFY(!XrayWindowsRoutes::resolverRoutesUseTunnel({ expected }));
        const auto covered = WindowsXrayPeer::coveredUplink(peer);
        QCOMPARE(covered.index, int(baseline.dwForwardIfIndex));
        QCOMPARE(covered.luid, uplink.Value);
        QVERIFY(XrayWindowsRoutes::remove(owned));
        MIB_IPFORWARDROW restored {};
        QCOMPARE(GetBestRoute(destination, 0, &restored), DWORD(NO_ERROR));
        QCOMPARE(restored.dwForwardIfIndex, baseline.dwForwardIfIndex);
        QCOMPARE(restored.dwForwardMask, baseline.dwForwardMask);
        QVERIFY(!XrayWindowsRoutes::resolverRoutesUseTunnel({ row }));
    }

    void nativeGuardRecoveryAfterServiceExit()
    {
        if (qgetenv("AMNEZIA_TEST_RUNNER") != "github-hosted" || qgetenv("GITHUB_ACTIONS") != "true") {
            QSKIP("Requires the disposable Windows routing job");
        }
        using namespace XrayWindowsRoutes;
        const auto loopback = loopbackLuid();
        QVERIFY(loopback.Value);
        const auto inherited = qgetenv("AMNEZIA_TEST_GUARD_ID");
        const quint64 id = inherited.isEmpty() ? QRandomGenerator::system()->generate64() : inherited.toULongLong();
        QVERIFY(id);
        const auto key = QStringLiteral("SOFTWARE\\AmneziaVPN-GuardTest-%1").arg(id);
        auto bytes = QHostAddress(QStringLiteral("2001:db8::")).toIPv6Address();
        std::memcpy(&bytes[4], &id, sizeof(id));
        const auto first = QHostAddress(bytes).toString() + QStringLiteral("/127");
        bytes[15] = 2;
        const auto second = QHostAddress(bytes).toString() + QStringLiteral("/127");
        const QStringList prefixes { first, second };
        QList<MIB_IPFORWARD_ROW2> state;
        if (!inherited.isEmpty()) {
            QVERIFY(GuardJournal(key).install(loopback, { first }, state));
            ExitProcess(73);
        }

        const auto guard = route(loopback, first);
        const auto foreign = route(loopback, second);
        QVERIFY(missing(guard));
        QVERIFY(missing(foreign));
        const auto path = reinterpret_cast<LPCWSTR>(key.utf16());
        HKEY root = nullptr;
        DWORD disposition = 0;
        QCOMPARE(RegCreateKeyExW(HKEY_LOCAL_MACHINE, path, 0, nullptr, REG_OPTION_NON_VOLATILE, KEY_CREATE_SUB_KEY,
                                 nullptr, &root, &disposition),
                 LSTATUS(ERROR_SUCCESS));
        RegCloseKey(root);
        QCOMPARE(disposition, DWORD(REG_CREATED_NEW_KEY));
        const auto cleanupKey = qScopeGuard([&] {
            if (RegDeleteTreeW(HKEY_LOCAL_MACHINE, path) != ERROR_SUCCESS) {
                QTest::qFail("Failed to clean up test registry key", __FILE__, __LINE__);
            }
        });
        QList<MIB_IPFORWARD_ROW2> cleanupRows { guard };
        const auto cleanup = removeOnExit(cleanupRows);
        QProcess child;
        auto env = QProcessEnvironment::systemEnvironment();
        env.insert(QStringLiteral("AMNEZIA_TEST_GUARD_ID"), QString::number(id));
        child.setProcessEnvironment(env);
        child.start(QCoreApplication::applicationFilePath(), { QStringLiteral("nativeGuardRecoveryAfterServiceExit") });
        QVERIFY(child.waitForFinished(15000));
        QCOMPARE(child.exitCode(), 73);
        QVERIFY(!missing(guard));
        QCOMPARE(CreateIpForwardEntry2(&foreign), DWORD(NO_ERROR));
        cleanupRows.append(foreign);

        GuardJournal journal(key);
        NET_LUID other = loopback;
        other.Value ^= 1;
        QVERIFY(!journal.recover(other, prefixes));
        QVERIFY(!missing(guard));
        QVERIFY(journal.recover(loopback, prefixes));
        QVERIFY(missing(guard));
        QVERIFY(!missing(foreign));
        QVERIFY(journal.recover(loopback, prefixes));
        QVERIFY(!journal.install(loopback, prefixes, state));
        QVERIFY(state.isEmpty());
        QVERIFY(missing(guard));
        QVERIFY(!missing(foreign));

        QVERIFY(journal.install(loopback, { first }, state));
        QVERIFY(journal.release({ first }, state));
        QVERIFY(missing(guard));
        QVERIFY(journal.install(loopback, { first }, state));
        auto changed = guard;
        changed.Metric = 123;
        QCOMPARE(SetIpForwardEntry2(&changed), DWORD(NO_ERROR));
        cleanupRows[0] = changed;
        QVERIFY(!ensure(state, 1));
        QVERIFY(journal.release({ first }, state));
        QVERIFY(state.isEmpty());
        QVERIFY(!missing(changed));
        QVERIFY(!missing(foreign));
        QVERIFY(XrayWindowsRoutes::remove(cleanupRows));
        QVERIFY(missing(changed));
        QVERIFY(missing(foreign));
    }

    void nativeLoopbackRouteLifecycle()
    {
        if (qgetenv("AMNEZIA_TEST_RUNNER") != "github-hosted" || qgetenv("GITHUB_ACTIONS") != "true") {
            QSKIP("Requires the disposable Windows routing job");
        }
        const auto loopback = loopbackLuid();
        QVERIFY(loopback.Value != 0);
        auto bytes = QHostAddress(QStringLiteral("fd00::")).toIPv6Address();
        for (int i = 1; i < 8; ++i) {
            bytes[i] = static_cast<quint8>(QRandomGenerator::system()->generate());
        }
        const auto guard = XrayWindowsRoutes::route(loopback, QHostAddress(bytes).toString() + QStringLiteral("/64"));
        bytes[15] = 1;
        const auto prefixes =
                amnezia::protocols::xray::fullTunnelRoutes({ QHostAddress(bytes) }, XrayIpv6RoutePolicy::tunnelPrefixes);
        const auto target = XrayWindowsRoutes::route(loopback, prefixes.constLast());
        QCOMPARE(target.DestinationPrefix.PrefixLength, UINT8(128));
        QVERIFY(missing(guard));
        QVERIFY(missing(target));
        QList<MIB_IPFORWARD_ROW2> owned;
        const auto cleanup = removeOnExit(owned);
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
        QVERIFY(XrayWindowsRoutes::resolverRoutesUseTunnel(owned));
        auto other = target;
        other.InterfaceLuid = {};
        QVERIFY(!XrayWindowsRoutes::resolverRoutesUseTunnel({ guard, other }));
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

    void reconnectRequiresThePreviousReadyOwner()
    {
        using namespace XrayIpv6RoutePolicy;
        QVERIFY(canStartTunnel(0, 0, false));
        QVERIFY(canStartTunnel(9, 9, true));
        QVERIFY(!canStartTunnel(9, 9, false));
        QVERIFY(!canStartTunnel(9, 10, true));
        QVERIFY(!canStartTunnel(9, 0, false));
        QVERIFY(!canStartTunnel(-1, 9, true));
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

QTEST_GUILESS_MAIN(XrayIpv6RoutePolicyTest)
#include "testXrayIpv6RoutePolicy.moc"
