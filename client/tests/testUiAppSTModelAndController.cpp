#include <QCoreApplication>
#include <QDebug>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcessEnvironment>
#include <QRegularExpression>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QTest>
#include <QUuid>

#include "utils/testCoreController.h"
#include "core/models/serverDescription.h"
#include "secureQSettings.h"
#include "vpnConnection.h"

#ifdef Q_OS_WIN
    #include "core/protocols/windowsAppIncludeProtocol.h"

    #include <QRemoteObjectDynamicReplica>
    #include <QRemoteObjectHost>
    #include <QScopedPointer>
    #include <QTimer>
#endif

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

    void testExecutablePathsAndRemoval()
    {
        constexpr auto include = AppsRouteMode::VpnOnlyForwardApps;
        constexpr auto exclude = AppsRouteMode::VpnAllExceptApps;
        const QString firstPath = QStringLiteral("R:/Fixture/First [1]/\u041F\u0443\u0442\u044C/flowprobe.exe");
        const QString secondPath = QStringLiteral(R"(R:\Fixture\Second\flowprobe.exe)");
        const InstalledAppInfo first { {}, {}, firstPath };
        const InstalledAppInfo second { QStringLiteral("flowprobe.exe"), {}, secondPath };
        const InstalledAppInfo legacy { QStringLiteral("Legacy name"), {}, {} };
        auto *settings = m_coreController->m_appSettingsRepository;
        settings->setVpnApps(include, { first, second, legacy });
        settings->setVpnApps(exclude, { first });
        settings->setAppsRouteMode(include);

        AppSplitTunnelingController apps(settings);
        AppSplitTunnelingModel model;
        AppSplitTunnelingUiController controller(&apps, &model);
#ifdef Q_OS_WIN
        QVERIFY(controller.displayExecutablePaths());
#else
        QVERIFY(!controller.displayExecutablePaths());
#endif
        QCOMPARE(model.rowCount(), 3);
        const auto firstIndex = model.index(0);
        const auto secondIndex = model.index(1);
        const auto legacyIndex = model.index(2);
        QCOMPARE(model.data(firstIndex, AppSplitTunnelingModel::AppPathRole).toString(), QString());
        QCOMPARE(model.data(secondIndex, AppSplitTunnelingModel::AppPathRole).toString(), second.appName);
        QCOMPARE(model.data(legacyIndex, AppSplitTunnelingModel::AppPathRole).toString(), legacy.appName);
        QCOMPARE(model.data(secondIndex, AppSplitTunnelingModel::ExecutablePathRole).toString(), secondPath);
        QCOMPARE(model.data(legacyIndex, AppSplitTunnelingModel::ExecutablePathRole).toString(), QString());

        const QString selectedPath = model.data(firstIndex, AppSplitTunnelingModel::ExecutablePathRole).toString();
        QCOMPARE(selectedPath, firstPath);
        settings->setVpnApps(include, { second, first, legacy });
        controller.setRouteMode(include);
        controller.updateModel();
        controller.removeAppByPath(selectedPath);

        const auto included = settings->vpnApps(include);
        QCOMPARE(included.size(), 2);
        QCOMPARE(included[0].appPath, secondPath);
        QCOMPARE(included[0].appName, second.appName);
        QCOMPARE(included[1].appName, legacy.appName);
        QCOMPARE(included[1].appPath, QString());
        QCOMPARE(settings->vpnApps(exclude).first().appPath, firstPath);

        controller.setRouteMode(exclude);
        QVERIFY(!controller.displayExecutablePaths());
        controller.removeAppByPath(firstPath);
        QCOMPARE(settings->vpnApps(exclude).size(), 1);
        QCOMPARE(settings->vpnApps(exclude).first().appPath, firstPath);
    }

    void testExecutablePathFilter()
    {
        const auto *controller = m_coreController->m_appSplitTunnelingUiController;
        const auto pattern = controller->executablePathFilter(QStringLiteral(R"(r:\fixture (+)\[1]\flowprobe.exe)"));
        const QRegularExpression filter(pattern, QRegularExpression::CaseInsensitiveOption);
        QVERIFY(filter.isValid());
        QVERIFY(filter.match(QStringLiteral("R:/Fixture (+)/[1]/flowprobe.exe")).hasMatch());
        QVERIFY(filter.match(QStringLiteral(R"(R:\Fixture (+)\[1]\flowprobe.exe)")).hasMatch());
        QVERIFY(!filter.match(QStringLiteral("R:/Fixture (+)/[2]/flowprobe.exe")).hasMatch());
        QVERIFY(!filter.match(QStringLiteral("R:/Fixture (+)/[1]/flowprobeZexe")).hasMatch());
    }

#ifdef Q_OS_WIN
    void testWindowsIncludeSelectionLimit()
    {
        constexpr auto include = AppsRouteMode::VpnOnlyForwardApps;
        constexpr auto exclude = AppsRouteMode::VpnAllExceptApps;
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const auto first = QCoreApplication::applicationFilePath();
        const auto second = dir.filePath(QStringLiteral("Second probe.exe"));
        QVERIFY(QFile::copy(first, second));

        QVector<InstalledAppInfo> selected;
        for (int i = 0; i < 255; ++i) {
            const auto name = QStringLiteral("probe-%1.exe").arg(i);
            selected.append(InstalledAppInfo { name, {}, dir.filePath(name) });
        }
        auto *settings = m_coreController->m_appSettingsRepository;
        settings->setVpnApps(include, selected);
        settings->setAppsRouteMode(include);
        AppSplitTunnelingController apps(settings);
        AppSplitTunnelingModel model;
        AppSplitTunnelingUiController controller(&apps, &model);
        QSignalSpy errors(&controller, &AppSplitTunnelingUiController::errorOccurred);
        QSignalSpy finished(&controller, &AppSplitTunnelingUiController::finished);
        QVERIFY(controller.isExecutableAvailable(second));
        QVERIFY(!controller.isExecutableAvailable(first + QChar::Null + QStringLiteral(".exe")));
        QVERIFY(!controller.isExecutableAvailable(QStringLiteral("Second probe.exe")));

        controller.addApp(first);
        QCOMPARE(finished.size(), 1);
        QVERIFY(errors.isEmpty());
        selected.append(InstalledAppInfo { {}, {}, first });
        QCOMPARE(settings->vpnApps(include), selected);
        controller.addApp(second);
        QCOMPARE(errors.size(), 1);
        QVERIFY(errors.first().first().toString().contains(QStringLiteral("256")));
        QCOMPARE(finished.size(), 1);
        QCOMPARE(settings->vpnApps(include), selected);
        QVERIFY(settings->vpnApps(exclude).isEmpty());

        controller.setRouteMode(exclude);
        controller.addApp(second);
        QCOMPARE(finished.size(), 2);
        QCOMPARE(errors.size(), 1);
        QCOMPARE(settings->vpnApps(exclude).size(), 1);
        QCOMPARE(settings->vpnApps(exclude).first().appPath, second);
        QCOMPARE(settings->vpnApps(include), selected);
    }

    void testWindowsWaitsForCapabilitySource()
    {
        const QUrl address(QStringLiteral("local:") + QUuid::createUuid().toString(QUuid::Id128));
        const QString name = QStringLiteral("capability");
        QObject source;
        QRemoteObjectHost host(address);
        QRemoteObjectNode node;
        QVERIFY(node.connectToNode(address));
        QScopedPointer<QRemoteObjectDynamicReplica> replica(node.acquireDynamic(name));
        QVERIFY(replica && !replica->isReplicaValid());
        QTimer::singleShot(3400, Qt::PreciseTimer, &host, [&] { QVERIFY(host.enableRemoting(&source, name)); });
        QVERIFY(WindowsAppIncludeProtocol::waitForServiceSource(*replica));
        QVERIFY(replica->isReplicaValid());
        QVERIFY(!WindowsAppIncludeProtocol::waitForServiceSource(*replica, QDeadlineTimer(0, Qt::PreciseTimer)));

        QScopedPointer<QRemoteObjectDynamicReplica> missing(node.acquireDynamic(QStringLiteral("missing")));
        QVERIFY(missing);
        QVERIFY(!WindowsAppIncludeProtocol::waitForServiceSource(*missing));
        QVERIFY(!missing->isReplicaValid());
    }
#endif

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

#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    void testWindowsIncludeConflicts()
    {
        auto *settings = m_coreController->m_appSettingsRepository;
        settings->setAppsSplitTunnelingEnabled(true);
        settings->setAppsRouteMode(AppsRouteMode::VpnOnlyForwardApps);
        settings->setVpnApps(AppsRouteMode::VpnOnlyForwardApps,
                             { { QStringLiteral("Probe"),
                                 {},
                                 QCoreApplication::applicationFilePath() } });

        VpnConnection connection(m_coreController->m_serversRepository, settings);
        ConnectionController controller(m_coreController->m_serversRepository, settings, &connection);
        const QString server = QStringLiteral("test-profile");
        settings->setSitesSplitTunnelingEnabled(true);
        QCOMPARE(controller.guardSelectedApps(server), ErrorCode::AppSplitIncludeConflictingSettings);
        settings->setSitesSplitTunnelingEnabled(false);
        settings->setStrictKillSwitchEnabled(true);
        QCOMPARE(controller.guardSelectedApps(server), ErrorCode::AppSplitIncludeConflictingSettings);
        QVERIFY(!controller.hasPreparedApps());
        settings->setAppsRouteMode(AppsRouteMode::VpnAllExceptApps);
        QCOMPARE(controller.guardSelectedApps(server), ErrorCode::NoError);
        QVERIFY(!controller.hasPreparedApps());
    }

    void testWindowsIncludeSupportedProtocols()
    {
        QVERIFY(WindowsAppIncludeProtocol::supports(DockerContainer::Awg));
        QVERIFY(WindowsAppIncludeProtocol::supports(DockerContainer::Awg2));
        QVERIFY(WindowsAppIncludeProtocol::supports(DockerContainer::Xray));
        QVERIFY(!WindowsAppIncludeProtocol::supports(DockerContainer::WireGuard));
        QVERIFY(!WindowsAppIncludeProtocol::supports(DockerContainer::OpenVpn));
        QVERIFY(!WindowsAppIncludeProtocol::supports(DockerContainer::None));
    }
#endif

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
