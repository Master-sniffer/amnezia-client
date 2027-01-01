#include <QDebug>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSignalSpy>
#include <QStandardPaths>
#include <QTest>
#include <QUuid>

#include <functional>

#include "amneziaApplication.h"
#include "core/controllers/connectionController.h"
#include "core/utils/utilities.h"
#include "secureQSettings.h"
#include "utils/testCoreController.h"
#include "utils/testUtils.h"
#include "version.h"
#include "vpnConnection.h"

#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    #include "core/protocols/protocolUtils.h"
    #include "core/protocols/xrayProtocol.h"
    #include "core/utils/constants/configKeys.h"
#endif

using namespace amnezia;
using namespace amnezia::test;

namespace
{
    class TestProtocol final : public VpnProtocol
    {
    public:
        TestProtocol() : VpnProtocol({})
        {
        }

        ErrorCode start() override
        {
            resetStopGuard();
            if (startHandler) {
                return startHandler();
            }
            setConnectionState(Vpn::Connected);
            return ErrorCode::NoError;
        }

        void stop() override
        {
            if (!guardStop() && !deferStop) {
                setConnectionState(Vpn::Disconnected);
            }
        }

        void failHelper()
        {
            stop();
            QTest::ignoreMessage(QtCriticalMsg, QRegularExpression("VpnProtocol error, code .*804"));
            setLastError(ErrorCode::Tun2SockExecutableCrashed);
        }

        std::function<ErrorCode()> startHandler;
        bool deferStop = false;
    };

    class TestVpnConnection final : public VpnConnection
    {
    public:
        using VpnConnection::startProtocol;

        TestVpnConnection() : VpnConnection(nullptr, nullptr)
        {
            m_vpnProtocol = protocol;
            connect(protocol.get(), &VpnProtocol::connectionStateChanged, this, [this](Vpn::ConnectionState state) {
                QTest::ignoreMessage(QtCriticalMsg,
                                     "VpnConnection::onConnectionStateChanged: repositories not initialized");
                setConnectionState(state);
            });
        }

        QSharedPointer<TestProtocol> protocol = QSharedPointer<TestProtocol>::create();
        ConnectionController controller { nullptr, nullptr, this };
        ConnectionUiController ui { &controller, nullptr };
    };
}

class TestConnection : public QObject
{
    Q_OBJECT

private:
    TestCoreController *m_coreController;
    SecureQSettings *m_settings;
    QSharedPointer<VpnConnection> m_vpnConnection;

private slots:
    void initTestCase()
    {
        QString testOrg = "AmneziaVPN-Test-" + QUuid::createUuid().toString();
        m_settings = new SecureQSettings(testOrg, "amnezia-client", nullptr, false);
        m_vpnConnection = QSharedPointer<VpnConnection>::create(nullptr, nullptr);
        m_coreController = new TestCoreController(m_vpnConnection, m_settings, nullptr, this);
    }

    void cleanupTestCase()
    {
        auto *ui = m_coreController->m_connectionUiController;
        const auto disconnected = [this, ui] {
            return !m_vpnConnection->vpnProtocol() && ui->getCurrentConnectionState() == Vpn::Disconnected;
        };
        if (!disconnected()) {
            ui->closeConnection();
        }
        const bool closed = QTest::qWaitFor(disconnected, 15000);
        m_settings->clearSettings();
        delete m_coreController;
        m_vpnConnection.reset();
        delete m_settings;
        QVERIFY(closed);
    }

    void init()
    {
        m_settings->clearSettings();
        m_coreController->m_serversRepository->invalidateCache();
        if (m_coreController->m_serversModel) {
            m_coreController->m_serversModel->updateModel(QVector<ServerDescription>(), "");
        }
    }

    void testStaleValidationDoesNotAffectOrdinaryAttempt()
    {
        auto *controller = m_coreController->findChild<ConnectionController *>();
        QVERIFY(controller);
        auto *ui = m_coreController->m_connectionUiController;
        auto *installer = m_coreController->m_installUiController;
        QVERIFY(m_coreController->m_serversController->getDefaultServerId().isEmpty());

        QSignalSpy state(controller, &ConnectionController::connectionStateChanged);
        QSignalSpy open(controller, &ConnectionController::openConnectionRequested);
        QSignalSpy error(ui, &ConnectionUiController::connectionErrorOccurred);
        QSignalSpy validated(installer, &InstallUiController::configValidated);
        controller->setConnectionState(Vpn::Preparing);
        QCOMPARE(ui->getCurrentConnectionState(), Vpn::Preparing);
        state.clear();

        constexpr quint64 staleAttempt = 17;
        installer->validateConfig(staleAttempt);
        QCOMPARE(validated.size(), 1);
        QCOMPARE(validated.first().at(0).toBool(), false);
        QCOMPARE(validated.first().at(1).toULongLong(), staleAttempt);
        ui->completeConfigValidation(true, staleAttempt);
        QCOMPARE(ui->getCurrentConnectionState(), Vpn::Preparing);
        QVERIFY(state.isEmpty());
        QVERIFY(open.isEmpty());
        QVERIFY(error.isEmpty());

        installer->validateConfig();
        QCOMPARE(validated.size(), 2);
        QCOMPARE(validated.last().at(1).toULongLong(), quint64 { 0 });
        QCOMPARE(ui->getCurrentConnectionState(), Vpn::Disconnected);
        QCOMPARE(state.size(), 1);
        ui->completeConfigValidation(true, staleAttempt);
        QCOMPARE(state.size(), 1);
        QVERIFY(open.isEmpty());
        QVERIFY(error.isEmpty());
    }

    void testStartupError_data()
    {
        QTest::addColumn<ErrorCode>("error");
        QTest::addColumn<bool>("reported");
        QTest::newRow("service-unavailable") << ErrorCode::AmneziaServiceConnectionFailed << false;
        QTest::newRow("xray-start") << ErrorCode::XrayExecutableCrashed << false;
        QTest::newRow("already-reported") << ErrorCode::AmneziaServiceConnectionFailed << true;
    }

    void testStartupError()
    {
        QFETCH(ErrorCode, error);
        QFETCH(bool, reported);
        TestVpnConnection connection;
        QSignalSpy protocol(&connection, &VpnConnection::vpnProtocolError);
        QSignalSpy shown(&connection.ui, &ConnectionUiController::connectionErrorOccurred);
        connection.protocol->startHandler = [&] {
            if (reported) {
                connection.protocol->setLastError(error);
            }
            return error;
        };
        connection.setConnectionState(Vpn::Connecting);
        QVERIFY(connection.ui.isConnectionInProgress());
        QTest::ignoreMessage(QtCriticalMsg,
                             QRegularExpression(QStringLiteral("VpnProtocol error, code .*%1").arg(error)));
        QVERIFY(!connection.startProtocol());
        QCOMPARE(protocol.size(), 1);
        QCOMPARE(protocol.first().first().value<ErrorCode>(), error);
        QCOMPARE(shown.size(), 1);
        QCOMPARE(shown.first().first().value<ErrorCode>(), error);
        QCOMPARE(connection.ui.getLastConnectionError(), error);
        QCOMPARE(connection.ui.getCurrentConnectionState(), Vpn::Error);
        QVERIFY(!connection.ui.isConnectionInProgress());
        connection.protocol->startHandler = {};
        QVERIFY(connection.startProtocol());
        QVERIFY(connection.ui.isConnected());
        QCOMPARE(shown.size(), 1);
    }

    void testCancelledStartupError()
    {
        TestVpnConnection connection;
        QSignalSpy protocol(&connection, &VpnConnection::vpnProtocolError);
        QSignalSpy shown(&connection.ui, &ConnectionUiController::connectionErrorOccurred);
        connection.protocol->startHandler = [&] {
            connection.disconnectFromVpn();
            return ErrorCode::XrayExecutableCrashed;
        };
        connection.setConnectionState(Vpn::Connecting);
        QVERIFY(!connection.startProtocol());
        QVERIFY(!connection.vpnProtocol());
        QVERIFY(!connection.startProtocol());
        QCOMPARE(connection.ui.getCurrentConnectionState(), Vpn::Disconnected);
        QVERIFY(!connection.ui.isConnectionInProgress());
        QVERIFY(protocol.isEmpty());
        QVERIFY(shown.isEmpty());
    }

    void testLateDisconnect_data()
    {
        QTest::addColumn<bool>("failed");
        QTest::newRow("already-disconnected") << false;
        QTest::newRow("helper-failed") << true;
    }

    void testLateDisconnect()
    {
        QFETCH(bool, failed);
        TestVpnConnection connection;
        QCOMPARE(connection.protocol->start(), ErrorCode::NoError);
        QVERIFY(connection.ui.isConnected());
        connection.ui.closeConnection();
        if (failed) {
            connection.protocol->failHelper();
        } else {
            connection.protocol->stop();
        }
        QSignalSpy changes(&connection.ui, &ConnectionUiController::connectionStateChanged);
        QCoreApplication::sendPostedEvents(&connection, QEvent::MetaCall);
        QCOMPARE(connection.ui.getCurrentConnectionState(), failed ? Vpn::Error : Vpn::Disconnected);
        QVERIFY(!connection.ui.isConnectionInProgress());
        QVERIFY(!connection.ui.isConnected());
        QVERIFY(changes.isEmpty());
    }

#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    void testWindowsIncludeAfterXrayError_data()
    {
        QTest::addColumn<ErrorCode>("error");
        QTest::newRow("helper") << ErrorCode::Tun2SockExecutableCrashed;
        QTest::newRow("routing") << ErrorCode::InternalError;
    }

    void testWindowsIncludeAfterXrayError()
    {
        QFETCH(ErrorCode, error);
        const QJsonObject wrapper { { configKey::config, QStringLiteral(R"({"inbounds":[]})") } };
        const QJsonObject config { { ProtocolUtils::key_proto_config_data(Proto::Xray), wrapper } };
        XrayProtocol xray(config);
        VpnProtocol &protocol = xray;
        protocol.setConnectionState(Vpn::Connecting);
        QVERIFY(!protocol.canStartAppInclude());
        protocol.setConnectionState(Vpn::Error);
        QVERIFY(!protocol.canStartAppInclude());
        protocol.stop();
        QVERIFY(protocol.isDisconnected());
        QVERIFY(protocol.canStartAppInclude());
        QTest::ignoreMessage(QtCriticalMsg,
                             QRegularExpression(QStringLiteral("VpnProtocol error, code .*%1").arg(int(error))));
        protocol.setLastError(error);
        QVERIFY(protocol.canStartAppInclude());
        QCOMPARE(protocol.connectionState(), Vpn::Error);
        QCOMPARE(protocol.lastError(), error);

        TestProtocol other;
        other.failHelper();
        QVERIFY(!other.canStartAppInclude());
    }
#endif

    void testReentrantDisconnect()
    {
        TestVpnConnection connection;
        connection.protocol->failHelper();
        QCOMPARE(connection.ui.getCurrentConnectionState(), Vpn::Error);
        QCOMPARE(connection.protocol->start(), ErrorCode::NoError);
        QVERIFY(connection.ui.isConnected());
        connect(&connection, &VpnConnection::connectionStateChanged, &connection, [&](Vpn::ConnectionState state) {
            if (state == Vpn::Disconnected) {
                connection.disconnectFromVpn();
            }
        });
        connection.ui.closeConnection();
        QCoreApplication::sendPostedEvents(&connection, QEvent::MetaCall);
        QCOMPARE(connection.ui.getCurrentConnectionState(), Vpn::Disconnected);
        QVERIFY(!connection.ui.isConnectionInProgress());
        QVERIFY(!connection.vpnProtocol());
    }

    void testDisconnectWaitsForConfirmation()
    {
        TestVpnConnection connection;
        QCOMPARE(connection.protocol->start(), ErrorCode::NoError);
        connection.protocol->deferStop = true;
        connection.ui.closeConnection();
        connection.ui.closeConnection();
        QCoreApplication::sendPostedEvents(&connection, QEvent::MetaCall);
        QCOMPARE(connection.ui.getCurrentConnectionState(), Vpn::Disconnecting);
        QVERIFY(connection.ui.isConnectionInProgress());
        QVERIFY(connection.vpnProtocol());
        connection.protocol->setConnectionState(Vpn::Disconnected);
        QCOMPARE(connection.ui.getCurrentConnectionState(), Vpn::Disconnected);
        QVERIFY(!connection.ui.isConnectionInProgress());
    }

    void testConnect()
    {
        const char *fixtures[] = { "THIRD_PARTY_AWG_VPN_KEY", "THIRD_PARTY_XRAY_VPN_KEY",
                                   "THIRD_PARTY_WIRE_GUARD_VPN_KEY", "THIRD_PARTY_OPEN_VPN_KEY",
                                   "THIRD_PARTY_IKEV_VPN_KEY" };
        for (const char *fixture : fixtures) {
            logEnvValueState(fixture);
        }

        // toggleConnection() silently refuses to emit prepareConfig when the
        // AmneziaVPN service process is not running (isConnectionSupported returns
        // AmneziaServiceNotRunning), so this test needs an installed client.
        if (!Utils::processIsRunning(Utils::executable(SERVICE_NAME, false), true)) {
            QSKIP("AmneziaVPN service is not running - connection flow cannot be tested");
        }

        auto *controller = m_coreController->findChild<ConnectionController *>();
        QVERIFY(controller);
        auto *ui = m_coreController->m_connectionUiController;
        auto *importer = m_coreController->m_importCoreController;
        auto *servers = m_coreController->m_serversController;
        bool verified = false;

        for (const char *fixture : fixtures) {
            const QString key = getEnvValue(fixture);
            if (key.isEmpty()) {
                qInfo().noquote() << "Unconfigured connection fixture:" << fixture;
                continue;
            }

            const auto imported = importer->extractConfigFromData(key);
            QCOMPARE(imported.errorCode, ErrorCode::NoError);
            const int count = servers->getServersCount();
            importer->importConfig(imported.config);
            QCOMPARE(servers->getServersCount(), count + 1);
            const auto serverId = servers->getServerId(count);
            QVERIFY(!serverId.isEmpty());
            servers->setDefaultServer(serverId);
            QCOMPARE(servers->getDefaultServerId(), serverId);
            const auto container = servers->getDefaultContainer(serverId);
            QVERIFY(container != DockerContainer::None);

            QSignalSpy prepare(ui, &ConnectionUiController::prepareConfig);
            QSignalSpy preparing(ui, &ConnectionUiController::preparingConfig);
            QSignalSpy open(controller, &ConnectionController::openConnectionRequested);
            QSignalSpy close(controller, &ConnectionController::closeConnectionRequested);
            QSignalSpy states(controller, &ConnectionController::connectionStateChanged);
            QSignalSpy errors(ui, &ConnectionUiController::connectionErrorOccurred);
            QSignalSpy protocolErrors(m_vpnConnection.get(), &VpnConnection::vpnProtocolError);

            ui->toggleConnection();
            QCOMPARE(prepare.size(), 1);
            QCOMPARE(ui->getCurrentConnectionState(), Vpn::Preparing);
            ui->toggleConnection();
            QCOMPARE(prepare.size(), 1);
            QCOMPARE(preparing.size(), 1);

            QTRY_VERIFY_WITH_TIMEOUT(!open.isEmpty() || !errors.isEmpty(), 7500);
            QCOMPARE(open.size(), 1);
            QCOMPARE(open.first().at(0).toString(), serverId);
            QCOMPARE(open.first().at(1).value<DockerContainer>(), container);
            QVERIFY(!open.first().at(2).toJsonObject().isEmpty());

            const QList<QVariant> connecting { QVariant::fromValue(Vpn::Connecting) };
            QTRY_VERIFY_WITH_TIMEOUT(
                    ui->isConnected() || !errors.isEmpty() || !protocolErrors.isEmpty()
                            || (states.contains(connecting) && ui->getCurrentConnectionState() == Vpn::Disconnected),
                    15000);
            QVERIFY(errors.isEmpty());
            QVERIFY(protocolErrors.isEmpty());
            QVERIFY(states.contains(connecting));
            QVERIFY2(ui->isConnected(), "Configured protocol returned to Disconnected before Connected");
            QCOMPARE(ui->getCurrentConnectionState(), Vpn::Connected);

            emit ui->connectButtonClicked();
            QTRY_COMPARE(close.size(), 1);
            QTRY_COMPARE_WITH_TIMEOUT(ui->getCurrentConnectionState(), Vpn::Disconnected, 15000);
            QVERIFY(!ui->isConnected());
            QCOMPARE(prepare.size(), 1);
            QCOMPARE(open.size(), 1);
            QVERIFY(errors.isEmpty());
            QVERIFY(protocolErrors.isEmpty());
            verified = true;
            qInfo().noquote() << "Verified connection fixture:" << fixture;
        }

        if (!verified) {
            QSKIP("No third-party connection fixtures configured");
        }
    }
};

int main(int argc, char *argv[])
{
    QStandardPaths::setTestModeEnabled(true);
    AmneziaApplication application(argc, argv);
    TestConnection test;
    QTEST_SET_MAIN_SOURCE_PATH
    return QTest::qExec(&test, argc, argv);
}

#include "testConnection.moc"
