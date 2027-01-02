#include "core/models/protocols/awgProtocolConfig.h"
#include "core/protocols/protocolUtils.h"
#include "core/protocols/windowsAppIncludeStop.h"
#include "core/utils/constants/configKeys.h"
#include "platforms/windows/daemon/windowstunnelstartup.h"
#include "windows_app_include_ipc.h"
#include "windowsappincludefilters.h"
#include "windowsappincludeprofile.h"

#include <QFutureWatcher>
#include <QJsonArray>
#include <QJsonDocument>
#include <QPromise>
#include <QTest>

namespace
{
    using namespace amnezia;
    using namespace Qt::Literals::StringLiterals;

    QJsonObject connection(const QJsonObject &profile)
    {
        return {
            { configKey::vpnProto, configKey::awg },
            { ProtocolUtils::key_proto_config_data(Proto::Awg), profile },
            { configKey::description, "outer-description"_L1 },
            { configKey::hostName, "outer-host.example"_L1 },
            { configKey::dns1, "192.0.2.53"_L1 },
            { configKey::configVersion, 3 },
        };
    }

    QJsonObject modeledAwgProfile(const QString &source)
    {
        const auto key = [](char sample) { return QString::fromLatin1(QByteArray(32, sample).toBase64()); };
        QJsonObject lastConfig {
            { configKey::hostName, "192.0.2.1"_L1 },
            { configKey::port, 40223 },
            { configKey::clientPrivKey, key('c') },
            { configKey::serverPubKey, key('s') },
            { configKey::clientIp, "10.0.0.2/32,fd00::2/128"_L1 },
            { configKey::allowedIps, QJsonArray { "0.0.0.0/0"_L1, "::/0"_L1 } },
            { configKey::junkPacketCount, "4"_L1 },
            { configKey::mtu, "1320"_L1 },
        };
        const bool native = source == "Native"_L1;
        if (native || source == "SelfHosted"_L1) {
            lastConfig[configKey::config] = u"[Interface]\nPrivateKey = %1\nAddress = 10.0.0.2/32,fd00::2/128\n"
                                            "DNS = 192.0.2.54\nListenPort = 40224\nJc = 4\n"
                                            "[Peer]\nPublicKey = %2\nAllowedIPs = 0.0.0.0/0,::/0\n"
                                            "Endpoint = 192.0.2.1:40223\n# fixture"_s.arg(key('c'), key('s'));
        }
        if (source == "SelfHosted"_L1) {
            lastConfig[configKey::clientPubKey] = key('l');
            lastConfig[configKey::clientId] = "test-client"_L1;
            lastConfig[configKey::cascadeEndpoint] = "192.0.2.2"_L1;
            lastConfig[configKey::cascadePort] = "40226"_L1;
        } else if (source == "Free"_L1) {
            lastConfig[configKey::allowedIps] = QJsonArray { "192.0.2.0/24"_L1 };
        } else if (source == "Premium"_L1) {
            lastConfig[configKey::persistentKeepAlive] = "25-35"_L1;
            lastConfig[configKey::rekeyAfterTime] = "75-85"_L1;
        }
        const QJsonObject config {
            { configKey::lastConfig, QString::fromUtf8(QJsonDocument(lastConfig).toJson(QJsonDocument::Compact)) },
            { configKey::isThirdPartyConfig, native },
            { configKey::junkPacketCount, "12"_L1 },
        };
        const auto parsed = AwgProtocolConfig::fromJson(config);
        return parsed.clientConfig ? parsed.clientConfig->toJson() : QJsonObject();
    }
}

class TestWindowsAppIncludeAwg : public QObject
{
    Q_OBJECT

private slots:
    void verifiesStopOnOriginalTransport_data()
    {
        QTest::addColumn<bool>("stopReply");
        QTest::addColumn<bool>("queryReply");
        QTest::newRow("late-stop") << true << true;
        QTest::newRow("verified-release") << false << true;
        QTest::newRow("missing-replies") << false << false;
    }

    void verifiesStopOnOriginalTransport()
    {
        QFETCH(bool, stopReply);
        QFETCH(bool, queryReply);
        int warnings = 0;
        int verifications = 0;
        int reconnects = 0;
        WindowsAppIncludeStop stop(100, [&] { ++warnings; });
        QPromise<void> release;
        QPromise<void> session;
        release.start();
        session.start();
        QFutureWatcher<void> request;
        QFutureWatcher<void> query(&request);
        request.setFuture(release.future());
        query.setFuture(session.future());
        QVERIFY(stop.request());
        stop.watchVerification(
                &request, &query,
                [&](auto *answer) {
                    QCOMPARE(answer, &query);
                    ++verifications;
                    stop.confirmed();
                },
                [&] { ++reconnects; });
        if (stopReply) {
            release.finish();
            stop.confirmed();
        }
        if (queryReply) {
            session.finish();
        }
        QTest::qWait(250);
        QCOMPARE(verifications, int(queryReply && !stopReply));
        QCOMPARE(reconnects, int(!queryReply && !stopReply));
        QCOMPARE(warnings, int(!queryReply && !stopReply));
    }

    void verifiesSlowStopBeforeWarning()
    {
        int warnings = 0;
        WindowsAppIncludeStop stop(50, [&] { ++warnings; });
        QVERIFY(!stop.requested());
        QVERIFY(stop.request());
        QVERIFY(stop.requested());
        QTest::qWait(55);
        QCOMPARE(warnings, 0);
        stop.confirmed();
        QTest::qWait(60);
        QCOMPARE(warnings, 0);
    }

    void warnsOnUnconfirmedStop()
    {
        int warnings = 0;
        WindowsAppIncludeStop stop(25, [&] { ++warnings; });
        QVERIFY(stop.request());
        QVERIFY(!stop.request());
        QTRY_COMPARE_WITH_TIMEOUT(warnings, 1, 1000);
        QVERIFY(!stop.request());
        QTest::qWait(70);
        QCOMPARE(warnings, 1);
        for (int i = 0; i < 5; ++i) {
            QVERIFY(!stop.repeatedFailure());
        }
        QVERIFY(stop.repeatedFailure());
    }

    void waitsOnceForBusyPermitBeforeInstallingRoutes()
    {
        using Activation = WindowsAppIncludeFilters::Activation;
        WindowsAppIncludeFilters::Startup startup;
        int installs = 0;
        const auto install = [&] {
            ++installs;
            return true;
        };
        QCOMPARE(startup.finish(Activation::TransactionBusy, install), Activation::TransactionBusy);
        QCOMPARE(installs, 0);
        QCOMPARE(startup.finish(Activation::Active, install), Activation::Active);
        QCOMPARE(installs, 1);

        startup = {};
        QCOMPARE(startup.finish(Activation::TransactionBusy, install), Activation::TransactionBusy);
        QCOMPARE(startup.finish(Activation::TransactionBusy, install), Activation::Failed);
        QCOMPARE(installs, 1);
    }

    void rejectsUnverifiedPermitAndFailedRoutes()
    {
        using Activation = WindowsAppIncludeFilters::Activation;
        WindowsAppIncludeFilters::Startup startup;
        int installs = 0;
        const auto install = [&] {
            ++installs;
            return false;
        };
        QCOMPARE(startup.finish(Activation::Failed, install), Activation::Failed);
        QCOMPARE(installs, 0);
        startup = {};
        QCOMPARE(startup.finish(Activation::TransactionBusy, install), Activation::TransactionBusy);
        QCOMPARE(startup.finish(Activation::Failed, install), Activation::Failed);
        QCOMPARE(installs, 0);
        startup = {};
        QCOMPARE(startup.finish(Activation::Active, install), Activation::Failed);
        QCOMPARE(installs, 1);
    }

    void retriesUnavailableWintunOnce()
    {
        using namespace WindowsTunnelStartup;
        const QList<Status> sequence { Status::Pending, Status::Pending, Status::DeviceUnavailable, Status::Pending,
                                       Status::Ready };
        int starts = 0;
        int polls = 0;
        int pauses = 0;
        const auto start = [&] { return ++starts <= 2; };
        const auto poll = [&] { return sequence.value(polls++, Status::Failed); };
        const auto result = run(start, poll, [&] { ++pauses; }, [] { return false; });
        QCOMPARE(result, Status::Ready);
        QCOMPARE(starts, 2);
        QCOMPARE(polls, sequence.size());
        QCOMPARE(pauses, 4);
    }

    void stopsAfterPermanentOrRepeatedWintunFailure()
    {
        using namespace WindowsTunnelStartup;
        int starts = 0;
        const auto start = [&] {
            ++starts;
            return true;
        };
        const auto unavailable = [] { return Status::DeviceUnavailable; };
        const auto active = [] { return false; };
        QCOMPARE(run(start, [] { return Status::Failed; }, [] {}, active), Status::Failed);
        QCOMPARE(starts, 1);
        starts = 0;
        QCOMPARE(run(start, unavailable, [] { }, active), Status::DeviceUnavailable);
        QCOMPARE(starts, 2);
        starts = 0;
        QCOMPARE(run(start, unavailable, [] { }, active, QDeadlineTimer(1000)), Status::DeviceUnavailable);
        QCOMPARE(starts, 1);
        starts = 0;
        QDeadlineTimer deadline(timeoutMs);
        QCOMPARE(run(start, unavailable, [&] { deadline.setRemainingTime(0); }, active, deadline), Status::Failed);
        QCOMPARE(starts, 1);
    }

    void cancelsWintunRetry()
    {
        using namespace WindowsTunnelStartup;
        int starts = 0;
        bool cancelled = false;
        const auto start = [&] {
            ++starts;
            return true;
        };
        const auto poll = [&] { return starts == 1 ? Status::DeviceUnavailable : Status::Ready; };
        QCOMPARE(run(start, poll, [&] { cancelled = true; }, [&] { return cancelled; }), Status::Cancelled);
        QCOMPARE(starts, 1);
        starts = 0;
        QCOMPARE(run(start, poll, [] {}, [&] { return starts == 2; }), Status::Cancelled);
        QCOMPARE(starts, 2);
    }

    void checksPendingWintunCommandsWithoutConsumingThem()
    {
        using namespace WindowsTunnelStartup;
        bool checking = false;
        struct Socket
        {
            enum State {
                ConnectedState,
                Closed
            };
            bool &checking;
            bool reentered = false;
            State connection = ConnectedState;
            QByteArray bytes;
            void waitForReadyRead(int timeout)
            {
                reentered = !checking || timeout != 0;
            }
            State state() const
            {
                return connection;
            }
            qint64 bytesAvailable() const
            {
                return bytes.size();
            }
            QByteArray peek(qint64 count) const
            {
                return bytes.left(count);
            }
        } socket { checking };

        const QByteArray prefix = "{\"type\":\"status\"}\n{\"type\":\"deac";
        socket.bytes = "tivate\"}";
        QVERIFY(!cancellationRequested(socket, prefix, checking));
        QVERIFY(!socket.reentered);
        QVERIFY(!checking);
        socket.bytes += '\n';
        QVERIFY(cancellationRequested(socket, prefix, checking));
        QCOMPARE(socket.bytes, QByteArray("tivate\"}\n"));
        socket.bytes = "{\"type\":\"activate\"}\n";
        QVERIFY(cancellationRequested(socket, {}, checking));
        socket.bytes = QByteArray(maxPendingBytes + 1, ' ');
        QVERIFY(cancellationRequested(socket, {}, checking));
        socket.bytes.clear();
        socket.connection = Socket::Closed;
        QVERIFY(cancellationRequested(socket, {}, checking));
    }

    void mapsAwgClientConfig_data()
    {
        QTest::addColumn<QString>("source");
        QTest::addColumn<QString>("serverHost");
        QTest::addColumn<int>("port");
        QTest::addColumn<int>("listenPort");
        QTest::newRow("native") << u"Native"_s << u"192.0.2.1"_s << 40223 << 40224;
        QTest::newRow("self-hosted") << u"SelfHosted"_s << u"192.0.2.2"_s << 40226 << 40224;
        QTest::newRow("free") << u"Free"_s << u"192.0.2.1"_s << 40223 << 0;
        QTest::newRow("premium") << u"Premium"_s << u"192.0.2.1"_s << 40223 << 0;
    }

    void mapsAwgClientConfig()
    {
        QFETCH(QString, source);
        QFETCH(QString, serverHost);
        QFETCH(int, port);
        QFETCH(int, listenPort);
        const auto typed = modeledAwgProfile(source);
        QVERIFY(!typed.isEmpty());
        auto configuration = connection(typed);
        configuration[configKey::description] = QString(windowsinclude::maxAwgProfileBytes + 1, u'a');
        const auto encoded = windowsinclude::encodeAwgProfile(configuration);
        QVERIFY(encoded);
        const auto decoded = windowsinclude::decodeAwgProfile(*encoded);
        QVERIFY(decoded && *decoded == typed);
        const auto profile = windowsinclude::buildAwgProfile(*encoded);
        QVERIFY(profile);
        QCOMPARE(profile->serverHost, serverHost);
        QCOMPARE(profile->peer.value("port"_L1).toInt(), port);
        QCOMPARE(profile->endpoint.value("listen_port"_L1).toInt(), listenPort);
        QCOMPARE(profile->endpoint.value("jc"_L1).toInt(), 4);
        QCOMPARE(profile->endpoint.value("mtu"_L1).toInt(), 1320);
        QCOMPARE(profile->usesTunnelIpv6, source != "Free"_L1);
        QCOMPARE(profile->peer.value("allowed_ips"_L1).toArray(), typed.value(configKey::allowedIps).toArray());
        QVERIFY(!profile->endpoint.contains(configKey::clientId));
        QVERIFY(!profile->endpoint.contains(configKey::clientPubKey));
        if (source == "Premium"_L1) {
            QCOMPARE(profile->endpoint.value("rekey_after_time"_L1).toString(), u"75-85"_s);
            QCOMPARE(profile->peer.value("persistent_keepalive_interval"_L1).toString(), u"25-35"_s);
        }
    }

    void enforcesProfileByteLimit()
    {
        auto typed = modeledAwgProfile(u"Native"_s);
        const auto raw = typed.value(configKey::config).toString();
        const auto initial = windowsinclude::encodeAwgProfile(connection(typed));
        QVERIFY(initial);
        const auto padding = windowsinclude::maxAwgProfileBytes - initial->size();
        QVERIFY(padding > 1);
        typed[configKey::config] = raw + QString(padding, u'a');
        const auto atLimit = windowsinclude::encodeAwgProfile(connection(typed));
        QVERIFY(atLimit);
        QCOMPARE(atLimit->size(), windowsinclude::maxAwgProfileBytes);
        QVERIFY(windowsinclude::buildAwgProfile(*atLimit));
        QVERIFY(!windowsinclude::buildAwgProfile(*atLimit + ' '));

        typed[configKey::config] = raw + QString(padding + 1, u'a');
        QVERIFY(!windowsinclude::encodeAwgProfile(connection(typed)));
        const auto aboveLimit = QJsonDocument(typed).toJson(QJsonDocument::Compact);
        QCOMPARE(aboveLimit.size(), windowsinclude::maxAwgProfileBytes + 1);
        QVERIFY(!windowsinclude::buildAwgProfile(aboveLimit));

        typed[configKey::config] = raw + QString(padding / 2 + 1, u'\u00e9');
        QVERIFY(!windowsinclude::encodeAwgProfile(connection(typed)));
    }

    void rejectsUnknownProfileFields()
    {
        auto typed = modeledAwgProfile(u"Premium"_s);
        typed[u"display_name"_s] = u"Example"_s;
        QVERIFY(!windowsinclude::encodeAwgProfile(connection(typed)));
        QVERIFY(!windowsinclude::buildAwgProfile(QJsonDocument(typed).toJson(QJsonDocument::Compact)));
    }
};

QTEST_GUILESS_MAIN(TestWindowsAppIncludeAwg)
#include "testWindowsAppIncludeAwg.moc"
