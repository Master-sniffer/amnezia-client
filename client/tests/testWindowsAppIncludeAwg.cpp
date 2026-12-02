#include "core/models/protocols/awgProtocolConfig.h"
#include "core/protocols/protocolUtils.h"
#include "core/utils/constants/configKeys.h"
#include "windows_app_include_ipc.h"
#include "windowsappincludeprofile.h"

#include <QJsonArray>
#include <QJsonDocument>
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
    void mapsAwgClientConfig_data()
    {
        QTest::addColumn<QString>("source");
        QTest::addColumn<QString>("serverHost");
        QTest::addColumn<int>("port");
        QTest::addColumn<int>("listenPort");
        QTest::newRow("native") << u"Native"_s << u"192.0.2.1"_s << 40223 << 40224;
        QTest::newRow("self-hosted") << u"SelfHosted"_s << u"192.0.2.2"_s << 40226 << 40224;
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
        QVERIFY(profile->usesTunnelIpv6);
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

QTEST_APPLESS_MAIN(TestWindowsAppIncludeAwg)
#include "testWindowsAppIncludeAwg.moc"
