#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTest>
#include <QUuid>

#include "utils/testCoreController.h"
#include "core/utils/serialization/serialization.h"
#include "secureQSettings.h"
#include "utils/testUtils.h"
#include "vpnConnection.h"

using namespace amnezia;
using namespace amnezia::test;

class TestXraySerialization : public QObject
{
    Q_OBJECT

private:
    TestCoreController *m_coreController;
    SecureQSettings *m_settings;

    static QString importUri(const QString &variable, const QString &example)
    {
        const auto value = getEnvValue(variable);
        return isEnvValueConfigured(value) ? value : example;
    }

    static QString encoded(const QJsonObject &object)
    {
        return QString::fromLatin1(QJsonDocument(object)
                                           .toJson(QJsonDocument::Compact)
                                           .toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
    }

    static QString testId()
    {
        return QUuid::createUuid().toString(QUuid::WithoutBraces);
    }

    using Deserialize = QJsonObject (*)(const QString &, QString *, QString *);

    void verifyImported(const QString &uri, const QJsonObject &expected, ConfigTypes type,
                        const QString &outboundProtocol, const QString &description)
    {
        QVERIFY(!expected.isEmpty());
        QVERIFY(expected.value("inbounds").isArray());
        const auto expectedOutbounds = expected.value("outbounds").toArray();
        QVERIFY(!expectedOutbounds.isEmpty());
        QJsonObject endpoint;
        for (const auto &value : expectedOutbounds) {
            const auto outbound = value.toObject();
            if (outbound.value("protocol").toString() == outboundProtocol) {
                const auto settings = outbound.value("settings").toObject();
                const auto endpoints =
                        settings.value(outboundProtocol == "vless" || outboundProtocol == "vmess" ? "vnext" : "servers")
                                .toArray();
                QVERIFY(!endpoints.isEmpty());
                endpoint = endpoints.at(0).toObject();
                break;
            }
        }
        const QString expectedHost = endpoint.value("address").toString();
        QVERIFY(!expectedHost.isEmpty());
        const int expectedPort = endpoint.value("port").toInt();
        QVERIFY(expectedPort > 0 && expectedPort <= 65535);

        const auto imported = m_coreController->m_importCoreController->extractConfigFromData(uri);
        QCOMPARE(imported.errorCode, ErrorCode::NoError);
        QCOMPARE(imported.configType, type);
        const QString containerName =
                type == ConfigTypes::ShadowSocks ? configKey::amneziaSsxray : configKey::amneziaXray;
        const QString protocolName = type == ConfigTypes::ShadowSocks ? configKey::ssxray : configKey::xray;
        QVERIFY2(imported.config.value(configKey::hostName).toString() == expectedHost,
                 "Imported host does not match the decoded endpoint");
        QCOMPARE(imported.config.value(configKey::defaultContainer).toString(), containerName);
        const auto expectedName =
                description.isEmpty() ? m_coreController->m_serversRepository->nextAvailableServerName() : description;
        QVERIFY2(imported.config.value(configKey::description).toString() == expectedName,
                 "Unexpected imported profile name");

        const auto containers = imported.config.value(configKey::containers).toArray();
        QCOMPARE(containers.size(), 1);
        const auto container = containers.at(0).toObject();
        QCOMPARE(container.value(configKey::container).toString(), containerName);
        const auto settings = container.value(protocolName).toObject();
        QVERIFY(settings.value(configKey::isThirdPartyConfig).toBool());
        const auto native = QJsonDocument::fromJson(settings.value(configKey::lastConfig).toString().toUtf8());
        QVERIFY(native.isObject());
        QVERIFY2(native.object() == expected, "Imported native JSON differs from the decoded profile");
    }

    void verifyUri(const QString &uri, Deserialize deserialize, ConfigTypes type, const QString &outboundProtocol)
    {
        QString description;
        QString error;
        const auto expected = deserialize(uri, &description, &error);
        QVERIFY(error.isEmpty());
        verifyImported(uri, expected, type, outboundProtocol, description);
    }

private slots:
    void initTestCase()
    {
        const QString testOrg = "AmneziaVPN-Test-" + QUuid::createUuid().toString();
        m_settings = new SecureQSettings(testOrg, "amnezia-client", nullptr, false);
        auto vpnConnection = QSharedPointer<VpnConnection>::create(nullptr, nullptr);
        m_coreController = new TestCoreController(vpnConnection, m_settings, nullptr, this);
    }

    void cleanupTestCase()
    {
        m_settings->clearSettings();
        delete m_coreController;
        delete m_settings;
    }

    void init()
    {
        m_settings->clearSettings();
        if (m_coreController->m_serversModel) {
            m_coreController->m_serversModel->updateModel(QVector<ServerDescription>(), QString{});
        }
    }

    void testVless()
    {
        const QString uri =
                importUri("THIRD_PARTY_VLESS_IMPORT_DATA",
                          QStringLiteral("vless://%1@vless.invalid:443?encryption=none&type=tcp#Offline").arg(testId()));
        QVERIFY(uri.startsWith("vless://"));
        verifyUri(uri, serialization::vless::Deserialize, ConfigTypes::Xray, "vless");
    }

    void testVmessNew()
    {
        const QString uri = importUri("THIRD_PARTY_VMESS_NEW_IMPORT_DATA",
                                      QStringLiteral("vmess://tcp:%1-0@vmess-new.invalid:443#Offline").arg(testId()));
        QVERIFY(uri.startsWith("vmess://") && uri.contains('@'));
        verifyUri(uri, serialization::vmess_new::Deserialize, ConfigTypes::Xray, "vmess");
    }

    void testVmess()
    {
        const QString uri = importUri("THIRD_PARTY_VMESS_IMPORT_DATA",
                                      QStringLiteral("vmess://")
                                              + encoded({ { "v", "2" },
                                                          { "ps", "Offline" },
                                                          { "add", "vmess.invalid" },
                                                          { "port", "443" },
                                                          { "id", testId() },
                                                          { "aid", "0" },
                                                          { "net", "tcp" },
                                                          { "type", "none" },
                                                          { "tls", "" } }));
        QVERIFY(uri.startsWith("vmess://") && !uri.contains('@'));
        verifyUri(uri, serialization::vmess::Deserialize, ConfigTypes::Xray, "vmess");
    }

    void testTrojan()
    {
        const QString uri = importUri("THIRD_PARTY_TROJAN_IMPORT_DATA",
                                      QStringLiteral("trojan://%1@trojan.invalid:443#Offline").arg(testId()));
        QVERIFY(uri.startsWith("trojan://"));
        verifyUri(uri, serialization::trojan::Deserialize, ConfigTypes::Xray, "trojan");
    }

    void testSS()
    {
        const QString uri =
                importUri("THIRD_PARTY_SHADOWSOCKS_IMPORT_DATA",
                          QStringLiteral("ss://%1@ss.invalid:8388#Offline")
                                  .arg(QString::fromLatin1(("aes-128-gcm:" + testId().toUtf8())
                                                                   .toBase64(QByteArray::Base64UrlEncoding
                                                                             | QByteArray::OmitTrailingEquals))));
        QVERIFY(uri.startsWith("ss://") && !uri.contains("plugin="));
        verifyUri(uri, serialization::ss::Deserialize, ConfigTypes::ShadowSocks, "shadowsocks");
    }

    void testSSd()
    {
        const QString uri = importUri("THIRD_PARTY_SHADOWSOCKS_SUBSCRIPTION_IMPORT_DATA",
                                      QStringLiteral("ssd://")
                                              + encoded({ { "airport", "Offline" },
                                                          { "port", 8388 },
                                                          { "encryption", "aes-128-gcm" },
                                                          { "password", testId() },
                                                          { "servers",
                                                            QJsonArray { QJsonObject { { "server", "ssd.invalid" },
                                                                                       { "remarks", "Offline" } } } } }));
        QVERIFY(uri.startsWith("ssd://"));
        QString groupName;
        QStringList errors;
        const auto servers = serialization::ssd::Deserialize(uri, &groupName, &errors);
        QVERIFY(!servers.isEmpty());
        QVERIFY(errors.isEmpty());
        const auto &server = servers.first();
        verifyImported(uri, server.second, ConfigTypes::ShadowSocks, "shadowsocks", server.first);
    }
};

QTEST_MAIN(TestXraySerialization)
#include "testXraySerialization.moc"
