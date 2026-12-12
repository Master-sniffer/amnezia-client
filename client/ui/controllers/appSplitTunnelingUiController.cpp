#include "appSplitTunnelingUiController.h"

#include "windows_app_include_ipc.h"

#include <QDir>
#include <QFileInfo>
#include <QRegularExpression>
#include <QStringList>

#include <algorithm>
#include <iterator>

#include "core/utils/errorCodes.h"
#include "core/utils/routeModes.h"
#include "core/utils/commonStructs.h"
#if defined(Q_OS_WIN)
    #include <windows.h>
#endif
#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    #include <QtConcurrent/QtConcurrentRun>
    #include "core/protocols/windowsAppIncludeProtocol.h"
#endif

namespace
{
    QString executablePathKey(const QString &appPath)
    {
        QString path = QDir::fromNativeSeparators(appPath);
        if (path.startsWith(QStringLiteral("//?/"))) {
            path.remove(0, 4);
        }
        return QDir::cleanPath(path);
    }
}

AppSplitTunnelingUiController::AppSplitTunnelingUiController(AppSplitTunnelingController* appSplitTunnelingController,
                                                              AppSplitTunnelingModel* appSplitTunnelingModel,
                                                              QObject *parent)
    : QObject(parent),
      m_appSplitTunnelingController(appSplitTunnelingController),
      m_appSplitTunnelingModel(appSplitTunnelingModel)
{
#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    connect(&m_availabilityWatcher, &QFutureWatcher<bool>::finished, this, [this] {
        m_refreshInFlight = false;
        const bool available = m_availabilityWatcher.result();
        if (!m_includeChecked || m_includeAvailable != available) {
            m_includeChecked = true;
            m_includeAvailable = available;
            emit includeAvailabilityChanged();
        }
    });
#endif
    m_appSplitTunnelingModel->updateModel(m_appSplitTunnelingController->getApps());
}

bool AppSplitTunnelingUiController::isExecutableAvailable(const QString &appPath) const
{
    static const QRegularExpression localExecutable(QStringLiteral(R"(^(?://\?/)?[a-zA-Z]:/)"));
    const QString path = QDir::fromNativeSeparators(appPath);
    if (path.size() >= windowsinclude::maxApplicationPathSize || path.contains(QChar::Null)
        || !path.endsWith(QStringLiteral(".exe"), Qt::CaseInsensitive) || !localExecutable.match(path).hasMatch()) {
        return false;
    }
#if defined(Q_OS_WIN)
    const auto root = QDir::toNativeSeparators(executablePathKey(path).left(3)).toStdWString();
    const auto type = GetDriveTypeW(root.c_str());
    if (type != DRIVE_FIXED && type != DRIVE_REMOVABLE && type != DRIVE_CDROM && type != DRIVE_RAMDISK) {
        return false;
    }
#endif
    return QFileInfo(path).isFile();
}

void AppSplitTunnelingUiController::addApp(const QString &appPath)
{
    if (displayExecutablePaths()) {
        if (!isExecutableAvailable(appPath)) {
            emit errorOccurred(tr("Choose an existing local executable file (*.exe)."));
            return;
        }

        const auto apps = m_appSplitTunnelingController->getApps();
        if (apps.size() >= windowsinclude::maxApplicationCount) {
            emit errorOccurred(tr("You can select up to %1 applications.").arg(windowsinclude::maxApplicationCount));
            return;
        }
        const auto matchesPath = [path = executablePathKey(appPath)](const amnezia::InstalledAppInfo &app) {
            return executablePathKey(app.appPath).compare(path, Qt::CaseInsensitive) == 0;
        };
        if (std::any_of(apps.cbegin(), apps.cend(), matchesPath)) {
            emit errorOccurred(tr("The application has already been added"));
            return;
        }
    }

    amnezia::InstalledAppInfo appInfo { "", "", appPath };
    if (!appPath.isEmpty()) {
        QFileInfo fileInfo(appPath);
        appInfo.appName = fileInfo.fileName();
    }

    if (m_appSplitTunnelingController->addApp(appInfo)) {
        emit finished(tr("Application added: %1").arg(appInfo.appName));
    } else {
        emit errorOccurred(tr("The application has already been added"));
    }
}

void AppSplitTunnelingUiController::addApps(QVector<QPair<QString, QString>> apps)
{
    for (const auto &app : apps) {
        amnezia::InstalledAppInfo appInfo { app.first, app.second, "" };
        m_appSplitTunnelingController->addApp(appInfo);
    }
    emit finished(tr("The selected applications have been added"));
}

void AppSplitTunnelingUiController::removeApp(const int index)
{
    auto modelIndex = m_appSplitTunnelingModel->index(index);
    auto appPath = m_appSplitTunnelingModel->data(modelIndex, AppSplitTunnelingModel::Roles::AppPathRole).toString();
    m_appSplitTunnelingController->removeApp(index);

    QFileInfo fileInfo(appPath);
    emit finished(tr("Application removed: %1").arg(fileInfo.fileName()));
}

void AppSplitTunnelingUiController::removeAppByPath(const QString &appPath)
{
    if (appPath.isEmpty() || m_appSplitTunnelingController->getRouteMode() != amnezia::AppsRouteMode::VpnOnlyForwardApps) {
        return;
    }

    const auto apps = m_appSplitTunnelingController->getApps();
    const auto match = std::find_if(apps.cbegin(), apps.cend(),
                                    [&appPath](const amnezia::InstalledAppInfo &app) { return app.appPath == appPath; });
    if (match != apps.cend()) {
        removeApp(static_cast<int>(std::distance(apps.cbegin(), match)));
    }
}

void AppSplitTunnelingUiController::toggleSplitTunneling(bool enabled)
{
    m_appSplitTunnelingController->toggleSplitTunneling(enabled);
    emit isSplitTunnelingEnabledChanged();
}

void AppSplitTunnelingUiController::setRouteMode(int routeMode)
{
    m_appSplitTunnelingController->setRouteMode(static_cast<amnezia::AppsRouteMode>(routeMode));
    emit routeModeChanged();
}

int AppSplitTunnelingUiController::getRouteMode() const
{
    return static_cast<int>(m_appSplitTunnelingController->getRouteMode());
}

bool AppSplitTunnelingUiController::isSplitTunnelingEnabled() const
{
    return m_appSplitTunnelingController->isSplitTunnelingEnabled();
}

bool AppSplitTunnelingUiController::includeAvailable() const
{
    return m_includeAvailable;
}

bool AppSplitTunnelingUiController::includeChecked() const
{
#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    return m_includeChecked;
#else
    return true;
#endif
}

void AppSplitTunnelingUiController::refreshIncludeAvailability()
{
#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    if (!m_refreshInFlight) {
        m_refreshInFlight = true;
        m_availabilityWatcher.setFuture(QtConcurrent::run(&WindowsAppIncludeProtocol::isAvailable));
    }
#endif
}

bool AppSplitTunnelingUiController::displayExecutablePaths() const
{
#ifdef Q_OS_WIN
    return m_appSplitTunnelingController->getRouteMode() == amnezia::AppsRouteMode::VpnOnlyForwardApps;
#else
    return false;
#endif
}

QString AppSplitTunnelingUiController::executablePathFilter(const QString &text) const
{
    const auto separator = QStringLiteral(R"([\\/])");
    auto parts = text.split(QRegularExpression(separator));
    for (QString &part : parts) {
        part = QRegularExpression::escape(part);
    }
    return parts.join(separator);
}

void AppSplitTunnelingUiController::updateModel()
{
    m_appSplitTunnelingModel->updateModel(m_appSplitTunnelingController->getApps());
}

