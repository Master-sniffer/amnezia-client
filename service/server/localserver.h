#ifndef LOCALSERVER_H
#define LOCALSERVER_H

#include <QObject>
#include <QPointer>
#include <QProcess>
#include <QSharedPointer>
#include <QStringList>
#include <QVector>
#include <memory>

#include "ipcserver.h"

#include "../../client/daemon/daemonlocalserver.h"
#include "../../client/mozilla/networkwatcher.h"

#ifdef Q_OS_WIN
#include "windows/daemon/windowsdaemon.h"
#endif

#ifdef Q_OS_LINUX
#include "linux/daemon/linuxdaemon.h"
#endif

#ifdef Q_OS_MAC
#include "macos/daemon/macosdaemon.h"
#endif

class QLocalServer;
class QLocalSocket;
class QProcess;
#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
class WindowsAppIncludeServer;
#endif

class LocalServer : public QObject
{
    Q_OBJECT

public:
    explicit LocalServer(QObject* parent = nullptr);
    ~LocalServer();
    QSharedPointer<QLocalServer> m_server;
    IpcServer m_ipcServer;
    QRemoteObjectHost m_serverNode;
    bool m_isRemotingEnabled = false;

    NetworkWatcher m_networkWatcher;
#ifdef Q_OS_LINUX
    DaemonLocalServer server{qApp};
    LinuxDaemon daemon;
#endif
#ifdef Q_OS_WIN
    DaemonLocalServer server{qApp};
    WindowsDaemon daemon;
#endif
#ifdef Q_OS_MAC
    DaemonLocalServer server{qApp};
    MacOSDaemon daemon;
#endif

private:
#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    std::unique_ptr<WindowsAppIncludeServer> m_windowsAppInclude;
#endif
#ifdef Q_OS_WIN
    bool m_windowsDaemonReady = false;
#endif
};

#endif // LOCALSERVER_H
