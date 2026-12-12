#ifndef WINDOWSAPPINCLUDESERVER_H
#define WINDOWSAPPINCLUDESERVER_H

#include "rep_windows_app_include_interface_source.h"
#include "windowsappinclude.h"

#include <QElapsedTimer>
#include <QLocalServer>
#include <QRandomGenerator>
#include <QRemoteObjectHost>

class WindowsAppIncludeServer final : public WindowsAppIncludeInterfaceSource
{
    Q_OBJECT

public:
    explicit WindowsAppIncludeServer(QObject *parent = nullptr);

    bool isAvailable() override;
    quint64 instanceId() override;
    WindowsAppIncludeSession currentSession(const QByteArray &owner) override;
    WindowsAppIncludeStart guardApplications(const QStringList &applications, const QByteArray &owner) override;
    bool cancelPreparation(const QByteArray &owner) override;
    WindowsAppIncludeStart startAwg(const QStringList &applications, const QByteArray &encoded, const QByteArray &owner,
                                    bool recovering) override;
    WindowsAppIncludeStart prepareXray(const QStringList &applications, quint16 port, const QString &username,
                                       const QString &password, const QByteArray &owner, bool recovering) override;
    bool attachXray(quint64 generation, qint64 ownerToken, quint16 port, const QString &username,
                    const QString &password, const QHostAddress &serverAddress) override;
    bool stop(const QByteArray &owner) override;
    int status(quint64 generation) override;

private:
    WindowsAppInclude m_session;
    QLocalServer m_listener;
    QRemoteObjectHost m_host;
    const quint64 m_instanceId = QRandomGenerator::system()->generate64() | 1;
    bool m_remotingEnabled = false;
    bool m_componentsAvailable = false;
    QElapsedTimer m_lastCapabilityCheck;
};

#endif
