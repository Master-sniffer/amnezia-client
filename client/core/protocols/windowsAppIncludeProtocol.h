#ifndef WINDOWSAPPINCLUDEPROTOCOL_H
#define WINDOWSAPPINCLUDEPROTOCOL_H

#include "vpnProtocol.h"
#include "core/utils/commonStructs.h"

#include <QDeadlineTimer>
#include <QRemoteObjectReplica>
#include <QTimer>

#include <memory>

class WindowsAppIncludePreparation final : public QObject
{
    Q_OBJECT

public:
    explicit WindowsAppIncludePreparation(QObject *parent);
    ~WindowsAppIncludePreparation() override;

    void warmUp(const QString &server, const QStringList &applications);
    ErrorCode reserve(const QString &server, const QStringList &applications);
    void cancel();
    bool matches(const QString &server, const QStringList &applications) const;
    const QByteArray &owner() const;
    bool busy() const;
    bool beginSession(const QJsonObject &configuration);
    bool matchesSession(const QString &server, const QStringList &applications, const QJsonObject &configuration) const;
    void finishSession(const QByteArray &owner);

signals:
    void sessionFound();

private:
    struct Channel;
    enum class Operation {
        Idle,
        Reserve,
        Cancel,
        PendingStop,
        Session
    };
    bool checkSession();
    bool lockPreparation();
    void restoreSession();
    void clearStandby();

    const std::unique_ptr<Channel> m_channel;
    QByteArray m_intent;
    QByteArray m_owner;
    QByteArray m_standbyOwner;
    Operation m_operation = Operation::Idle;
    bool m_cancelAfterReserve = false;
    QTimer m_retry;
};

class WindowsAppIncludeProtocol final : public VpnProtocol
{
public:
    WindowsAppIncludeProtocol(const QJsonObject &configuration, DockerContainer container,
                              const QStringList &applications, const QByteArray &preparedOwner);
    ~WindowsAppIncludeProtocol() override;

    static QStringList applicationPaths(const QVector<amnezia::InstalledAppInfo> &applications);
    static bool isAvailable();
    static bool supports(DockerContainer container);

    static constexpr int sourceTimeout = 10000;
    static bool waitForServiceSource(QRemoteObjectReplica &source,
                                     const QDeadlineTimer &deadline = QDeadlineTimer(sourceTimeout, Qt::PreciseTimer))
    {
        const auto remaining = deadline.remainingTime();
        return remaining > 0 && (source.isReplicaValid() || source.waitForSource(static_cast<int>(remaining)))
                && !deadline.hasExpired();
    }

    ErrorCode start() override;
    void resume();
    void stop() override;

private:
    struct Session;

    const DockerContainer m_container;
    const QStringList m_applications;
    const std::unique_ptr<Session> m_session;
};

#endif
