#include <QCoreApplication>
#include <QDebug>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcessEnvironment>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QTest>
#include <QUuid>

#include "utils/testCoreController.h"
#include "core/models/serverDescription.h"
#include "secureQSettings.h"
#include "vpnConnection.h"

using namespace amnezia;

class TestUiAppSTModelAndController : public QObject
{
    Q_OBJECT

private:
    TestCoreController *m_coreController;
    SecureQSettings *m_settings;

private slots:
    void initTestCase()
    {
        QString testOrg = "AmneziaVPN-Test-" + QUuid::createUuid().toString();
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

    void testRolesAndSignals()
    {
        QSignalSpy finishedSpy(m_coreController->m_appSplitTunnelingUiController, &AppSplitTunnelingUiController::finished);
        QSignalSpy errorOccurredSpy(m_coreController->m_appSplitTunnelingUiController, &AppSplitTunnelingUiController::errorOccurred);
        QSignalSpy isSplitTunnelingChangedSpy(m_coreController->m_appSplitTunnelingUiController, &AppSplitTunnelingUiController::isSplitTunnelingEnabledChanged);

        m_coreController->m_appSplitTunnelingUiController->toggleSplitTunneling(true);
        QVERIFY2(isSplitTunnelingChangedSpy.count() == 1, "isSplitTunnelingChangedSpy signal should be emitted");
        QVERIFY2(m_coreController->m_appSplitTunnelingUiController->isSplitTunnelingEnabled() == true, "AppSplitTunneling should be enabled");

        m_coreController->m_appSplitTunnelingUiController->toggleSplitTunneling(false);
        QVERIFY2(isSplitTunnelingChangedSpy.count() == 2, "isSplitTunnelingChangedSpy signal should be emitted 2nd time");
        QVERIFY2(m_coreController->m_appSplitTunnelingUiController->isSplitTunnelingEnabled() == false, "AppSplitTunneling should be disabled");

        const QString app = QCoreApplication::applicationFilePath();

        m_coreController->m_appSplitTunnelingUiController->addApp(app);
        m_coreController->m_appSplitTunnelingUiController->updateModel();
        QVERIFY2(finishedSpy.count() == 1, "finished signal should be emitted");
        QVERIFY2(m_coreController->m_appSplitTunnelingModel->rowCount() == 1, "AppSplitTunnelingModel should have 1 row");

        QModelIndex appSTModelIndex = m_coreController->m_appSplitTunnelingModel->index(0, 0);
        QVERIFY2(appSTModelIndex.isValid(), "Site model index should be valid");

        auto appPath = m_coreController->m_appSplitTunnelingModel->data(appSTModelIndex, AppSplitTunnelingModel::AppPathRole);
        QString msg = QString("app path should be %1, got %2").arg(app, appPath.toString());
        QVERIFY2(app.contains(appPath.toString()) == true, msg.toLocal8Bit().constData());

        auto pkgAppName = m_coreController->m_appSplitTunnelingModel->data(appSTModelIndex, AppSplitTunnelingModel::PackageAppNameRole);
        QVERIFY2(pkgAppName == true, "app name should be set");

        auto pkgAppIcon = m_coreController->m_appSplitTunnelingModel->data(appSTModelIndex, AppSplitTunnelingModel::PackageAppIconRole);
        QVERIFY2(pkgAppIcon == true, "app image should be set");

        m_coreController->m_appSplitTunnelingUiController->addApp(app);
        m_coreController->m_appSplitTunnelingUiController->updateModel();
        QVERIFY2(errorOccurredSpy.count() == 1, "errorOccurred signal should be emitted");
        QVERIFY2(m_coreController->m_appSplitTunnelingModel->rowCount() == 1, "AppSplitTunnelingModel should have 3 rows (same app should not be added)");

        m_coreController->m_appSplitTunnelingUiController->removeApp(0);
        m_coreController->m_appSplitTunnelingUiController->updateModel();
        QVERIFY2(finishedSpy.count() == 2, "finished signal should be emitted");
        QVERIFY2(m_coreController->m_appSplitTunnelingModel->rowCount() == 0, "AppSplitTunnelingModel should have 0 rows");
    }

    void testWindowsRestoreKeepsIncludedApps_data()
    {
        QTest::addColumn<QString>("backupPlatform");
        QTest::newRow("same-platform") << QStringLiteral("Windows");
        QTest::newRow("other-platform") << QStringLiteral("Android");
    }

    void testWindowsRestoreKeepsIncludedApps()
    {
#ifndef Q_OS_WINDOWS
        QSKIP("Windows app routing settings");
#endif
        QFETCH(QString, backupPlatform);
        const QString includedPath = QCoreApplication::applicationFilePath();
        const QString excludedPath = includedPath + QStringLiteral(".excluded.exe");
        const QJsonObject backup {
            { "AppPlatform", backupPlatform },
            { "Conf/appsRouteMode", AppsRouteMode::VpnOnlyForwardApps },
            { "Conf/appsSplitTunnelingEnabled", true },
            { "Conf/ForwardApps", QJsonArray { QJsonObject { { "appPath", includedPath } } } },
            { "Conf/ExceptApps", QJsonArray { QJsonObject { { "appPath", excludedPath } } } },
        };

        QCOMPARE(m_coreController->m_settingsController->restoreAppConfigFromData(QJsonDocument(backup).toJson()),
                 ErrorCode::NoError);

        const QJsonObject partialBackup { { "AppPlatform", backupPlatform } };
        QCOMPARE(m_coreController->m_settingsController->restoreAppConfigFromData(QJsonDocument(partialBackup).toJson()),
                 ErrorCode::NoError);

        const auto *settings = m_coreController->m_appSettingsRepository;
        QVERIFY(settings->isAppsSplitTunnelingEnabled());
        QCOMPARE(settings->appsRouteMode(), AppsRouteMode::VpnOnlyForwardApps);
        QCOMPARE(m_coreController->m_appSplitTunnelingController->getRouteMode(), AppsRouteMode::VpnOnlyForwardApps);

        const auto included = settings->vpnApps(AppsRouteMode::VpnOnlyForwardApps);
        const auto excluded = settings->vpnApps(AppsRouteMode::VpnAllExceptApps);
        QCOMPARE(included.size(), 1);
        QCOMPARE(excluded.size(), 1);
        QCOMPARE(included.first().appPath, includedPath);
        QCOMPARE(excluded.first().appPath, excludedPath);
    }

    void testWindowsRejectsIncludeBeforeStarting_data()
    {
        QTest::addColumn<bool>("appsSelected");
        QTest::addColumn<ErrorCode>("expectedError");
        QTest::newRow("empty-selection") << false << ErrorCode::AppSplitIncludeEmpty;
        QTest::newRow("backend-unavailable") << true << ErrorCode::AppSplitIncludeUnavailable;
    }

    void testWindowsRejectsIncludeBeforeStarting()
    {
#ifndef Q_OS_WINDOWS
        QSKIP("Windows app routing capability");
#endif
        QFETCH(bool, appsSelected);
        QFETCH(ErrorCode, expectedError);

        auto *settings = m_coreController->m_appSettingsRepository;
        settings->setAppsSplitTunnelingEnabled(true);
        settings->setAppsRouteMode(AppsRouteMode::VpnOnlyForwardApps);
        if (appsSelected) {
            settings->setVpnApps(AppsRouteMode::VpnOnlyForwardApps,
                                 { { QStringLiteral("Probe"), {}, QCoreApplication::applicationFilePath() } });
        }

        VpnConnection vpnConnection(m_coreController->m_serversRepository, settings);
        ConnectionController connectionController(m_coreController->m_serversRepository, settings, &vpnConnection);
        QSignalSpy openRequests(&connectionController, &ConnectionController::openConnectionRequested);
        QSignalSpy rejections(&vpnConnection, &VpnConnection::connectionRejected);
        QSignalSpy stateChanges(&vpnConnection, &VpnConnection::connectionStateChanged);
        QCOMPARE(connectionController.openConnection(QStringLiteral("test-profile")), expectedError);
        QVERIFY(openRequests.isEmpty());

        vpnConnection.connectToVpn(QStringLiteral("test-profile"), DockerContainer::None, {});
        QCOMPARE(rejections.size(), 1);
        QCOMPARE(rejections.first().first().value<ErrorCode>(), expectedError);
        QVERIFY(stateChanges.isEmpty());
        QVERIFY(vpnConnection.vpnProtocol().isNull());

        settings->setAppsSplitTunnelingEnabled(false);
        QCOMPARE(vpnConnection.appSplitTunnelingError(), ErrorCode::NoError);
        settings->setAppsSplitTunnelingEnabled(true);
        settings->setAppsRouteMode(AppsRouteMode::VpnAllExceptApps);
        QCOMPARE(vpnConnection.appSplitTunnelingError(), ErrorCode::NoError);
    }
};

QTEST_MAIN(TestUiAppSTModelAndController)
#include "testUiAppSTModelAndController.moc"
