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
    #include "platforms/windows/daemon/windowsdirect.h"
    #include "router_win.h"
    #include "tapcontroller_win.h"
    #include "xray.h"
#endif

namespace {
Logger logger("WgDaemonServer");
}

LocalServer::LocalServer(QObject *parent)
    : QObject(parent),
      m_standard(this)
#ifdef Q_OS_WIN
      ,
      m_installed(this, IpcServer::Client::Installed)
#endif
{
    // Create the server and listen outside of QtRO
    m_server = QSharedPointer<QLocalServer>(new QLocalServer(this));
    m_server->setSocketOptions(QLocalServer::WorldAccessOption);

    QObject::connect(m_server.data(), &QLocalServer::newConnection, this, [this]() {
        while (auto *socket = m_server->nextPendingConnection()) {
            qDebug() << "LocalServer new connection";
            connect(socket, &QLocalSocket::disconnected, socket, &QObject::deleteLater);
#ifdef Q_OS_WIN
            auto &channel = WindowsDirect::installedClient(*socket) ? m_installed : m_standard;
#else
            auto &channel = m_standard;
#endif
#ifdef Q_OS_LINUX
            channel.server.watchLinuxClient(socket);
#endif
            channel.node.addHostSideConnection(socket);
            if (!channel.enabled) {
                channel.enabled = channel.node.enableRemoting(&channel.server);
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
    const auto notify = [this](IpcServer &server) {
        connect(&m_networkWatcher, &NetworkWatcher::networkChanged, &server, &IpcServer::networkChanged);
        connect(&m_networkWatcher, &NetworkWatcher::wakeup, &server, &IpcServer::wakeup);
    };
    notify(m_standard.server);
#ifdef Q_OS_WIN
    notify(m_installed.server);
    if (!RouterWin::initializeXrayGuard()) {
        qWarning() << "Failed to initialize the Windows kill switch or recover the Xray IPv6 guard";
    }
#else
    KillSwitch::instance()->init();
#endif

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
        if (!Xray::getInstance().stopAny()) {
            qWarning() << "Failed to release Xray routes on service shutdown";
        }
        daemon.deactivate();
    }
#endif
    qDebug() << "Local server stopped";
}

