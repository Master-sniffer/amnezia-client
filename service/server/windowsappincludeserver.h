#ifndef WINDOWSAPPINCLUDESERVER_H
#define WINDOWSAPPINCLUDESERVER_H

#include "rep_windows_app_include_interface_source.h"
#include "windowsappinclude.h"

#include <QLocalServer>
#include <QRemoteObjectHost>

class WindowsAppIncludeServer final : public WindowsAppIncludeInterfaceSource
{
    Q_OBJECT

public:
    explicit WindowsAppIncludeServer(QObject *parent = nullptr);

    bool isAvailable() override;
    WindowsAppIncludeStart startAwg(const QStringList &applications, const QJsonObject &configuration) override;
    WindowsAppIncludeStart prepareXray(const QStringList &applications, quint16 port, const QString &username,
                                       const QString &password) override;
    bool attachXray(quint64 generation, qint64 ownerToken, quint16 port, const QString &username,
                    const QString &password, const QHostAddress &serverAddress) override;
    bool stop(quint64 generation) override;
    int status(quint64 generation) override;

private:
    WindowsAppInclude m_session;
    QLocalServer m_listener;
    QRemoteObjectHost m_host;
    bool m_remotingEnabled = false;
};

#endif
