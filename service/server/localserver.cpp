#include "localserver.h"

#include <QCoreApplication>
#include <QDebug>
#include <QFileInfo>
#include <QLocalServer>
#include <QLocalSocket>
#include <QObject>
#include <QSharedPointer>
#include <QString>

#include "ipc.h"
#include "killswitch.h"
#include "logger.h"
#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    #include "windowsappincludeserver.h"
#endif

#ifdef Q_OS_WIN
    #include "tapcontroller_win.h"
#endif

namespace {
Logger logger("WgDaemonServer");
}

LocalServer::LocalServer(QObject *parent) : QObject(parent),
    m_ipcServer(this)
{
    // Create the server and listen outside of QtRO
    m_server = QSharedPointer<QLocalServer>(new QLocalServer(this));
    m_server->setSocketOptions(QLocalServer::WorldAccessOption);

    QObject::connect(m_server.data(), &QLocalServer::newConnection, this, [this]() {
        while (auto *socket = m_server->nextPendingConnection()) {
            qDebug() << "LocalServer new connection";
            connect(socket, &QLocalSocket::disconnected, socket, &QObject::deleteLater);
            m_serverNode.addHostSideConnection(socket);
            if (!m_isRemotingEnabled) {
                m_isRemotingEnabled = m_serverNode.enableRemoting(&m_ipcServer);
            }
        }
    });

    if (!m_server->listen(amnezia::getIpcServiceUrl())) {
        qDebug() << QString("Unable to start the server: %1.").arg(m_server->errorString());
        return;
    }

    // Init Mozilla Wireguard Daemon
    if (!server.initialize()) {
        logger.error() << "Failed to initialize the server";
        return;
    }

    m_networkWatcher.initialize();
    connect(&m_networkWatcher, &NetworkWatcher::networkChanged, &m_ipcServer, &IpcServer::networkChanged);
    connect(&m_networkWatcher, &NetworkWatcher::wakeup, &m_ipcServer, &IpcServer::wakeup);
    KillSwitch::instance()->init();

#ifdef Q_OS_LINUX
    // Signal handling for a proper shutdown.
    QObject::connect(qApp, &QCoreApplication::aboutToQuit,
                     []() { LinuxDaemon::instance()->deactivate(); });
#endif

#ifdef Q_OS_MAC
    // Signal handling for a proper shutdown.
    QObject::connect(qApp, &QCoreApplication::aboutToQuit,
                     []() { MacOSDaemon::instance()->deactivate(); });
#endif

#ifdef Q_OS_WIN
    m_windowsDaemonReady = true;
#endif
#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    m_windowsAppInclude = std::make_unique<WindowsAppIncludeServer>(this);
#endif
}

LocalServer::~LocalServer()
{
#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    m_windowsAppInclude.reset();
#endif
#ifdef Q_OS_WIN
    if (m_windowsDaemonReady) {
        daemon.deactivate();
    }
#endif
    qDebug() << "Local server stopped";
}

