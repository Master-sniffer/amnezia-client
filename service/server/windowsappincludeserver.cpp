#include <winsock2.h>

#include <windows.h>

#include "core/utils/errorCodes.h"
#include "killswitch.h"
#include "windows_app_include_ipc.h"
#include "windowsappincludeprofile.h"
#include "windowsappincludeserver.h"
#include "xray.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QLocalSocket>

#include <utility>

namespace
{
    bool installedUnderProgramFiles()
    {
        const auto directory = QFileInfo(QCoreApplication::applicationDirPath()).canonicalFilePath();
        const auto programFiles = QFileInfo(qEnvironmentVariable("ProgramFiles")).canonicalFilePath();
        return !directory.isEmpty() && !programFiles.isEmpty()
                && directory.startsWith(programFiles + QLatin1Char('/'), Qt::CaseInsensitive);
    }

    bool installedClient(QLocalSocket &socket)
    {
        ULONG pid = 0;
        if (!GetNamedPipeClientProcessId(reinterpret_cast<HANDLE>(socket.socketDescriptor()), &pid) || pid == 0) {
            return false;
        }
        const HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (!process) {
            return false;
        }
        wchar_t path[32768] {};
        DWORD length = sizeof(path) / sizeof(*path);
        const bool hasImage = QueryFullProcessImageNameW(process, 0, path, &length);
        CloseHandle(process);
        if (!hasImage) {
            return false;
        }
        const auto expected =
                QFileInfo(QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral("AmneziaVPN.exe")))
                        .canonicalFilePath();
        const auto actual = QFileInfo(QString::fromWCharArray(path, length)).canonicalFilePath();
        return !expected.isEmpty() && expected.compare(actual, Qt::CaseInsensitive) == 0;
    }
}

WindowsAppIncludeServer::WindowsAppIncludeServer(QObject *parent) : WindowsAppIncludeInterfaceSource(parent)
{
    if (!installedUnderProgramFiles()) {
        return;
    }
    connect(&m_session, &WindowsAppInclude::stateChanged, this,
            [this](quint64 generation, WindowsAppInclude::State state) {
                emit stateChanged(generation, static_cast<int>(state));
            });
    connect(&m_listener, &QLocalServer::newConnection, this, [this] {
        while (auto *socket = m_listener.nextPendingConnection()) {
            if (!installedClient(*socket)) {
                socket->abort();
                socket->deleteLater();
                continue;
            }
            connect(socket, &QLocalSocket::disconnected, socket, &QObject::deleteLater);
            m_host.addHostSideConnection(socket);
            if (!m_remotingEnabled) {
                m_remotingEnabled = m_host.enableRemoting(this);
            }
        }
    });
    m_listener.setSocketOptions(QLocalServer::WorldAccessOption);
    m_listener.listen(windowsinclude::pipeName);
}

bool WindowsAppIncludeServer::isAvailable()
{
    if (!m_listener.isListening() || !m_remotingEnabled) {
        return false;
    }
    constexpr int capabilityCacheMs = 10000;
    if (!m_lastCapabilityCheck.isValid() || m_lastCapabilityCheck.elapsed() >= capabilityCacheMs) {
        m_componentsAvailable = m_session.isAvailable();
        m_lastCapabilityCheck.start();
    }
    return m_componentsAvailable;
}

quint64 WindowsAppIncludeServer::instanceId()
{
    return m_instanceId;
}

WindowsAppIncludeSession WindowsAppIncludeServer::currentSession(const QByteArray &owner)
{
    quint64 generation = 0;
    const auto guarded = m_session.ownsSession(owner, generation);
    return WindowsAppIncludeSession(guarded.has_value(), guarded.value_or(false), generation);
}

WindowsAppIncludeStart WindowsAppIncludeServer::guardApplications(const QStringList &applications, const QByteArray &owner)
{
    if (KillSwitch::instance()->isStrictKillSwitchEnabled()) {
        return WindowsAppIncludeStart(0, amnezia::ErrorCode::AppSplitIncludeConflictingSettings);
    }
    const auto generation = isAvailable() ? m_session.guardApplications(applications, owner) : 0;
    return WindowsAppIncludeStart(
            generation, generation != 0 ? amnezia::ErrorCode::NoError : amnezia::ErrorCode::AppSplitIncludeUnavailable);
}

bool WindowsAppIncludeServer::cancelPreparation(const QByteArray &owner)
{
    return m_session.cancelPreparation(owner);
}

WindowsAppIncludeStart WindowsAppIncludeServer::startAwg(const QStringList &applications, const QByteArray &encoded,
                                                         const QByteArray &owner, bool recovering)
{
    if (KillSwitch::instance()->isStrictKillSwitchEnabled()) {
        qWarning("Application include cannot start AWG with strict KillSwitch enabled");
        return WindowsAppIncludeStart(0, amnezia::ErrorCode::AppSplitIncludeConflictingSettings);
    }
    auto profile = windowsinclude::buildAwgProfile(encoded);
    if (!profile) {
        qWarning("Application include rejected the AWG profile");
        return WindowsAppIncludeStart(0, amnezia::ErrorCode::AppSplitIncludeUnsupportedProfile);
    }
    const auto generation = m_session.begin(applications, owner, recovering);
    if (generation == 0) {
        return WindowsAppIncludeStart(0, amnezia::ErrorCode::AppSplitIncludeUnavailable);
    }
    if (!m_session.startAwg(generation, std::move(*profile))) {
        qWarning("Application include could not start the AWG transport");
    }
    return WindowsAppIncludeStart(generation, amnezia::ErrorCode::NoError);
}

WindowsAppIncludeStart WindowsAppIncludeServer::prepareXray(const QStringList &applications, quint16 port,
                                                            const QString &username, const QString &password,
                                                            const QByteArray &owner, bool recovering)
{
    if (KillSwitch::instance()->isStrictKillSwitchEnabled()) {
        return WindowsAppIncludeStart(0, amnezia::ErrorCode::AppSplitIncludeConflictingSettings);
    }
    if (Xray::getInstance().currentToken() != 0 && !(recovering && m_session.canRenewXray(applications, owner))) {
        return WindowsAppIncludeStart(0, amnezia::ErrorCode::AppSplitIncludeProxyInUse);
    }
    const auto generation = m_session.prepareXray(applications, port, username, password, owner, recovering);
    return WindowsAppIncludeStart(
            generation, generation != 0 ? amnezia::ErrorCode::NoError : amnezia::ErrorCode::AppSplitIncludeUnavailable);
}

bool WindowsAppIncludeServer::attachXray(quint64 generation, qint64 ownerToken, quint16 port, const QString &username,
                                         const QString &password, const QHostAddress &serverAddress)
{
    return m_session.startXray(generation, { ownerToken, port, username, password, serverAddress });
}

bool WindowsAppIncludeServer::stop(const QByteArray &owner)
{
    return m_session.stop(owner);
}

int WindowsAppIncludeServer::status(quint64 generation)
{
    return static_cast<int>(m_session.state(generation));
}
