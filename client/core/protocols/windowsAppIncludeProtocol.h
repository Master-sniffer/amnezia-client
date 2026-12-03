#ifndef WINDOWSAPPINCLUDEPROTOCOL_H
#define WINDOWSAPPINCLUDEPROTOCOL_H

#include "vpnProtocol.h"
#include "core/utils/commonStructs.h"

#include <QTimer>

#include <memory>

class WindowsAppIncludePreparation final : public QObject
{
public:
    explicit WindowsAppIncludePreparation(QObject *parent);
    ~WindowsAppIncludePreparation() override;

    void warmUp(const QString &server, const QStringList &applications);
    ErrorCode reserve(const QString &server, const QStringList &applications);
    void cancel();
    bool matches(const QString &server, const QStringList &applications) const;
    const QByteArray &owner() const;

private:
    struct Channel;
    enum class Operation {
        Idle,
        WarmUp,
        Reserve,
        Cancel
    };
    void clearStandby();

    const std::unique_ptr<Channel> m_channel;
    QByteArray m_intent;
    QByteArray m_owner;
    QByteArray m_standbyOwner;
    Operation m_operation = Operation::Idle;
    quint64 m_warmUpRevision = 0;
    bool m_cancelAfterReserve = false;
    QTimer m_retry;
};

class WindowsAppIncludeProtocol final : public VpnProtocol
{
public:
    WindowsAppIncludeProtocol(const QJsonObject &configuration, DockerContainer container,
                              const QStringList &applications, const QByteArray &preparedOwner = {});
    ~WindowsAppIncludeProtocol() override;

    static QStringList applicationPaths(const QVector<amnezia::InstalledAppInfo> &applications);
    static bool isAvailable();
    static bool supports(DockerContainer container);

    ErrorCode start() override;
    void stop() override;

private:
    struct Session;

    const DockerContainer m_container;
    const QStringList m_applications;
    const std::unique_ptr<Session> m_session;
};

#endif
