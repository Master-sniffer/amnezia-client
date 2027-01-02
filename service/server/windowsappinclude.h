#ifndef WINDOWSAPPINCLUDE_H
#define WINDOWSAPPINCLUDE_H

#include "windowsappincludefilters.h"
#include "windowsappincludeprofile.h"

#include <QFutureWatcher>
#include <QHostAddress>
#include <QJsonObject>
#include <QObject>
#include <QProcess>
#include <QStringList>
#include <QTimer>
#include <memory>
#include <optional>

class QHostInfo;

class WindowsAppInclude final : public QObject
{
    Q_OBJECT

public:
    enum class State {
        Idle,
        Guarded,
        Starting,
        Active,
        Recovering,
        DriverFailed
    };
    Q_ENUM(State)

    struct XrayProxy
    {
        qint64 ownerToken;
        quint16 port;
        QString username;
        QString password;
        QHostAddress serverAddress;
    };

    explicit WindowsAppInclude(QObject *parent = nullptr);
    ~WindowsAppInclude() override;

    static bool verifyInstallation();
    bool isAvailable();
    std::optional<bool> ownsSession(const QByteArray &owner, quint64 &generation) const;
    quint64 guardApplications(const QStringList &absoluteExePaths, const QByteArray &owner);
    bool cancelPreparation(const QByteArray &owner);
    quint64 begin(const QStringList &absoluteExePaths, const QByteArray &owner, bool recovering);
    bool canRenewXray(const QStringList &absoluteExePaths, const QByteArray &owner) const;
    quint64 prepareXray(const QStringList &absoluteExePaths, quint16 port, const QString &username,
                        const QString &password, const QByteArray &owner, bool recovering);
    bool startAwg(quint64 generation, windowsinclude::AwgProfile profile);
    bool startXray(quint64 generation, const XrayProxy &proxy);
    bool stop(const QByteArray &owner);
    State state(quint64 generation) const;

signals:
    void stateChanged(quint64 generation, WindowsAppInclude::State state);

private:
    struct NetworkState;

    bool canPrepare(const QByteArray &owner) const;
    void claimGuard(const QByteArray &owner);
    void resolveAwgPeer();
    void applyAwgPeer(const QList<QHostAddress> &addresses);
    void cancelAwgLookup();
    bool startBox(quint64 generation, QJsonObject configuration, const QHostAddress &serverAddress,
                  const QString &uplink, bool tunnelIpv6);
    void launchBox();
    void driverCheckFinished();
    void startBoxInput();
    void checkStartup();
    void checkPeerDomain();
    void enterRecovery();
    void retryBox();
    bool clearBox();
    bool clearDataplane();
    void setState(State state);

    quint64 m_generation;
    QByteArray m_owner;
    qint64 m_xrayOwnerToken = 0;
    QStringList m_xrayApplications;
    State m_state = State::Idle;
    QFutureWatcher<bool> m_driverCheck;
    QProcess m_box;
    QJsonObject m_boxConfiguration;
    QHostAddress m_serverAddress;
    QString m_uplink;
    QByteArray m_boxInput;
    QByteArray m_boxNotice;
    QTimer m_startupTimer;
    QTimer m_recoveryTimer;
    QTimer m_awgLookupTimer;
    QTimer m_peerCheckTimer;
    QString m_peerDomain;
    QFutureWatcher<QHostInfo> *m_peerLookup = nullptr;
    bool m_peerMissing = false;
    int m_awgLookupId = -1;
    int m_startupChecks = 0;
    WindowsAppIncludeFilters::Startup m_filterStartup;
    bool m_tunnelIpv6 = false;
    bool m_xrayReserved = false;
    bool m_preparing = false;
    bool m_stopping = false;
    std::optional<windowsinclude::AwgProfile> m_awgProfile;
    std::unique_ptr<WindowsAppIncludeFilters> m_filters;
    std::unique_ptr<NetworkState> m_network;
};

#endif
