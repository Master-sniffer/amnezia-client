#include "windowsAppIncludeProtocol.h"
#include "platforms/windows/windowsAppIncludeRoute.h"
#include "windowsAppIncludeStop.h"
#include "windowsXrayPeer.h"

#include "core/models/protocols/xrayProtocolConfig.h"
#include "core/utils/constants/configKeys.h"
#include "core/utils/constants/protocolConstants.h"
#include "core/utils/serialization/serialization.h"
#include "ipc.h"
#include "rep_ipc_interface_replica.h"
#include "rep_windows_app_include_interface_replica.h"
#include "windows_app_include_ipc.h"

#include <QCryptographicHash>
#include <QDataStream>
#include <QDeadlineTimer>
#include <QDir>
#include <QElapsedTimer>
#include <QFutureWatcher>
#include <QHostInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLocalSocket>
#include <QLockFile>
#include <QNetworkProxy>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QScopeGuard>
#include <QScopedValueRollback>
#include <QStandardPaths>
#include <QTcpSocket>
#include <QTimer>
#include <QUrl>
#include <QUuid>
#include <QtConcurrentRun>
#include <QtEndian>

#include <wincred.h>
#include <windows.h>

#include <algorithm>
#include <exception>
#include <limits>
#include <optional>
#include <utility>

namespace
{
    using namespace Qt::Literals::StringLiterals;
    using namespace amnezia::serialization::inbounds;
    using WindowsXrayPeer::hasOnlyFields;
    using WindowsXrayPeer::usablePeerAddress;

    constexpr int connectionTimeout = 1500;
    constexpr int reconnectInterval = 2000;
    constexpr int requestTimeout = 15000;
    constexpr int capabilityTimeout = 18000;
    constexpr int maxXrayProfileSize = 1024 * 1024;

#ifdef AMNEZIA_BUILD_TESTS
    wchar_t preparationCredentialName[] = L"AmneziaVPN-Test/WindowsAppInclude/Preparation.v1";
    wchar_t sessionCredentialName[] = L"AmneziaVPN-Test/WindowsAppInclude/Session.v1";
    wchar_t pendingStopCredentialName[] = L"AmneziaVPN-Test/WindowsAppInclude/PendingStop.v1";
#else
    wchar_t preparationCredentialName[] = L"AmneziaVPN/WindowsAppInclude/Preparation.v1";
    wchar_t sessionCredentialName[] = L"AmneziaVPN/WindowsAppInclude/Session.v1";
    wchar_t pendingStopCredentialName[] = L"AmneziaVPN/WindowsAppInclude/PendingStop.v1";
#endif
    constexpr qsizetype ownerSize = 16;
    constexpr qsizetype preparationSize = ownerSize + 32;

    QByteArray preparationIntent(const QString &server, QStringList applications)
    {
        for (auto &path : applications) {
            path = QDir::cleanPath(QDir::fromNativeSeparators(path)).toCaseFolded();
        }
        applications.sort();
        applications.removeDuplicates();
        QByteArray encoded;
        QDataStream stream(&encoded, QIODevice::WriteOnly);
        stream.setVersion(QDataStream::Qt_6_0);
        stream << server << applications;
        return QCryptographicHash::hash(encoded, QCryptographicHash::Sha256);
    }

    QByteArray sessionIntent(const QByteArray &intent, const QJsonObject &configuration)
    {
        return QCryptographicHash::hash(intent + QJsonDocument(configuration).toJson(QJsonDocument::Compact),
                                        QCryptographicHash::Sha256);
    }

    struct SessionCredential
    {
        wchar_t *name;
        qsizetype size;

        std::optional<QByteArray> read() const
        {
            PCREDENTIALW credential = nullptr;
            if (!CredReadW(name, CRED_TYPE_GENERIC, 0, &credential)) {
                return GetLastError() == ERROR_NOT_FOUND ? std::optional<QByteArray>(QByteArray {}) : std::nullopt;
            }
            const auto free = qScopeGuard([&] { CredFree(credential); });
            if (!credential->CredentialBlob || credential->CredentialBlobSize != size) {
                return std::nullopt;
            }
            return QByteArray(reinterpret_cast<const char *>(credential->CredentialBlob), size);
        }

        bool write(QByteArray record) const
        {
            if (record.size() != size) {
                return false;
            }
            CREDENTIALW credential {};
            credential.Type = CRED_TYPE_GENERIC;
            credential.TargetName = name;
            credential.CredentialBlobSize = static_cast<DWORD>(record.size());
            credential.CredentialBlob = reinterpret_cast<LPBYTE>(record.data());
            credential.Persist = CRED_PERSIST_LOCAL_MACHINE;
            return CredWriteW(&credential, 0);
        }

        bool forget(const QByteArray &owner) const
        {
            const auto saved = read();
            if (!saved) {
                return false;
            }
            if (owner.size() != ownerSize || !saved->startsWith(owner)) {
                return true;
            }
            return CredDeleteW(name, CRED_TYPE_GENERIC, 0) || GetLastError() == ERROR_NOT_FOUND;
        }
    };

    const SessionCredential preparation { preparationCredentialName, preparationSize };
    const SessionCredential activeSession { sessionCredentialName, preparationSize };
    const SessionCredential pendingStop { pendingStopCredentialName, ownerSize };

    bool forgetSession(const QByteArray &owner)
    {
        return preparation.forget(owner) && activeSession.forget(owner) && pendingStop.forget(owner);
    }

    DWORD runningServicePid()
    {
        SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (!manager) {
            return 0;
        }
        SC_HANDLE service = OpenServiceW(manager, L"AmneziaVPN-service", SERVICE_QUERY_STATUS);
        CloseServiceHandle(manager);
        if (!service) {
            return 0;
        }

        SERVICE_STATUS_PROCESS status {};
        DWORD bytesNeeded = 0;
        const auto valid = QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&status),
                                                sizeof(status), &bytesNeeded);
        CloseServiceHandle(service);
        return valid && status.dwCurrentState == SERVICE_RUNNING ? status.dwProcessId : 0;
    }

    template<typename Replica> struct ServicePipe
    {
        QLocalSocket socket;
        QRemoteObjectNode node;
        std::unique_ptr<Replica> replica;

        bool attach(const QString &name, DWORD expectedPid, bool waitForConnection)
        {
            if (expectedPid == 0) {
                return false;
            }
            socket.connectToServer(name);
            if (socket.state() != QLocalSocket::ConnectedState
                && (!waitForConnection || !socket.waitForConnected(connectionTimeout))) {
                return false;
            }

            ULONG serverPid = 0;
            const auto descriptor = socket.socketDescriptor();
            if (descriptor == -1 || !GetNamedPipeServerProcessId(reinterpret_cast<HANDLE>(descriptor), &serverPid)
                || serverPid != expectedPid || serverPid != runningServicePid()) {
                socket.abort();
                return false;
            }

            node.addClientSideConnection(&socket);
            replica.reset(node.acquire<Replica>());
            return replica != nullptr;
        }

        bool waitForSource(const QDeadlineTimer &deadline)
        {
            return replica && WindowsAppIncludeProtocol::waitForServiceSource(*replica, deadline) && ready();
        }

        bool ready() const
        {
            return socket.state() == QLocalSocket::ConnectedState && replica && replica->isReplicaValid();
        }
    };

    bool usesExternalTlsFiles(const QJsonObject &stream)
    {
        const auto tls = stream.value("tlsSettings"_L1).toObject();
        if (tls.contains("masterKeyLog"_L1)) {
            return true;
        }
        const auto certificates = tls.value("certificates"_L1).toArray();
        return std::any_of(certificates.cbegin(), certificates.cend(), [](const QJsonValue &item) {
            const auto certificate = item.toObject();
            return certificate.contains("certificateFile"_L1) || certificate.contains("keyFile"_L1);
        });
    }

    bool usesOnlyVless(const QJsonValue &routing, const QString &outboundTag)
    {
        if (routing.isUndefined()) {
            return true;
        }
        const auto config = routing.toObject();
        if (!routing.isObject() || !hasOnlyFields(config, { "domainStrategy"_L1, "rules"_L1 })) {
            return false;
        }
        const auto rules = config.value("rules"_L1);
        if (rules.isUndefined()) {
            return true;
        }
        if (!rules.isArray()) {
            return false;
        }
        const auto entries = rules.toArray();
        return std::all_of(entries.cbegin(), entries.cend(), [&outboundTag](const QJsonValue &entry) {
            const auto rule = entry.toObject();
            return !outboundTag.isEmpty() && rule.value("outboundTag"_L1).toString() == outboundTag
                    && !rule.contains("balancerTag"_L1);
        });
    }

    struct XrayProfile
    {
        QJsonObject configuration;
        QString peerHost;
        QString domainStrategy;
    };

    bool verifiesXrayDns(const QNetworkProxy &proxy, const QHostAddress &resolver)
    {
        if (!resolver.isGlobal() || !usablePeerAddress(resolver)) {
            return false;
        }
        QTcpSocket socket;
        socket.setProxy(proxy);
        socket.setReadBufferSize(65537);
        const QDeadlineTimer deadline(4000);
        socket.connectToHost(resolver, 53);
        if (!socket.waitForConnected(static_cast<int>(deadline.remainingTime()))) {
            return false;
        }

        auto rootSoa = QByteArray::fromHex("0011 0000 0000 0001 0000 0000 0000 00 0006 0001");
        qToBigEndian(static_cast<quint16>(QRandomGenerator::system()->generate()), rootSoa.data() + 2);
        if (socket.write(rootSoa) != rootSoa.size()) {
            return false;
        }
        const auto receive = [&socket, &deadline](int size) {
            while (socket.bytesAvailable() < size) {
                const auto remaining = deadline.remainingTime();
                if (remaining <= 0 || !socket.waitForReadyRead(static_cast<int>(remaining))) {
                    return false;
                }
            }
            return true;
        };
        if (!receive(2)) {
            return false;
        }
        const auto size = qFromBigEndian<quint16>(socket.peek(2).constData());
        if (size < rootSoa.size() - 2 || !receive(2 + size)) {
            return false;
        }
        const auto reply = socket.read(2 + size);
        return reply.size() == 2 + size && reply.sliced(2, 2) == rootSoa.sliced(2, 2) && (reply.at(4) & 0xf8) == 0x80
                && reply.sliced(6, 2) == rootSoa.sliced(6, 2) && reply.sliced(14, 5) == rootSoa.sliced(14);
    }

    QList<QHostAddress> xrayAddresses(QList<QHostAddress> addresses, const QString &strategy)
    {
        if (strategy.endsWith("ipv4"_L1) || strategy.endsWith("ipv6"_L1)) {
            const auto family =
                    strategy.endsWith("ipv4"_L1) ? QAbstractSocket::IPv4Protocol : QAbstractSocket::IPv6Protocol;
            addresses.removeIf([family](const QHostAddress &address) { return address.protocol() != family; });
        } else if (strategy.endsWith("v4v6"_L1) || strategy.endsWith("v6v4"_L1)) {
            const auto first =
                    strategy.endsWith("v4v6"_L1) ? QAbstractSocket::IPv4Protocol : QAbstractSocket::IPv6Protocol;
            std::stable_partition(addresses.begin(), addresses.end(),
                                  [first](const QHostAddress &address) { return address.protocol() == first; });
        }
        return addresses;
    }

    std::optional<XrayProfile> xrayProfile(const QJsonObject &connectionConfiguration)
    {
        if (connectionConfiguration.value(configKey::vpnProto).toString() != configKey::xray) {
            return std::nullopt;
        }
        const auto wrapper = connectionConfiguration.value(configKey::xray + "_config_data"_L1).toObject();
        const auto text = wrapper.value(configKey::config).toString();
        if (text.isEmpty() || text.size() > maxXrayProfileSize || text.toUtf8().size() > maxXrayProfileSize) {
            return std::nullopt;
        }
        auto configuration = QJsonDocument::fromJson(sanitizeNativeConfig(text).toUtf8()).object();
        if (!hasOnlyFields(configuration, { "inbounds"_L1, "outbounds"_L1, "routing"_L1, "log"_L1, "policy"_L1 })) {
            return std::nullopt;
        }
        if (configuration.contains("log"_L1)) {
            const auto log = configuration.value("log"_L1);
            if (!log.isObject() || !hasOnlyFields(log.toObject(), { "loglevel"_L1, "maskAddress"_L1 })) {
                return std::nullopt;
            }
        }

        const auto inbounds = configuration.value("inbounds"_L1).toArray();
        const auto outbounds = configuration.value("outbounds"_L1).toArray();
        if (inbounds.size() != 1 || outbounds.size() != 1) {
            return std::nullopt;
        }
        auto inbound = inbounds.first().toObject();
        const auto inboundSettings = inbound.value("settings"_L1);
        const QHostAddress listen(inbound.value("listen"_L1).toString());
        if (inbound.value("protocol"_L1).toString() != "socks"_L1 || !listen.isLoopback()
            || !hasOnlyFields(inbound, { "protocol"_L1, "listen"_L1, "port"_L1, "settings"_L1, "tag"_L1, "sniffing"_L1 })
            || (!inboundSettings.isUndefined() && !inboundSettings.isObject())) {
            return std::nullopt;
        }

        const auto outbound = outbounds.first().toObject();
        const auto stream = outbound.value("streamSettings"_L1).toObject();
        const auto options = stream.value("sockopt"_L1).toObject();
        static const QRegularExpression strategy(QStringLiteral(R"(\A(?:asis|(?:use|force)ip(?:v4|v6|v4v6|v6v4)?)?\z)"));
        const auto domainStrategy = options.value("domainStrategy"_L1).toString().toLower();
        const auto addressStrategy = options.value("addressPortStrategy"_L1).toString().toLower();
        if (outbound.value("protocol"_L1).toString() != "vless"_L1 || outbound.contains("proxySettings"_L1)
            || outbound.contains("sendThrough"_L1) || usesExternalTlsFiles(stream)
            || (outbound.contains("streamSettings"_L1) && !outbound.value("streamSettings"_L1).isObject())
            || (stream.contains("sockopt"_L1) && !stream.value("sockopt"_L1).isObject())
            || options.contains("dialerProxy"_L1) || options.contains("customSockopt"_L1)
            || (options.contains("interface"_L1) && options.value("interface"_L1) != ""_L1)
            || (!addressStrategy.isEmpty() && addressStrategy != "none"_L1)
            || (options.contains("domainStrategy"_L1)
                && (!options.value("domainStrategy"_L1).isString() || !strategy.match(domainStrategy).hasMatch()))
            || !usesOnlyVless(configuration.value("routing"_L1), outbound.value("tag"_L1).toString())) {
            return std::nullopt;
        }
        const auto peers = outbound.value("settings"_L1).toObject().value("vnext"_L1).toArray();
        if (peers.size() != 1) {
            return std::nullopt;
        }
        const auto peer = peers.first().toObject();
        const auto port = peer.value("port"_L1).toInt();
        const auto host = peer.value("address"_L1).toString();
        if (host.isEmpty() || port < 1 || port > std::numeric_limits<quint16>::max()) {
            return std::nullopt;
        }
        const QHostAddress ip(host);
        const QString domain = QString::fromLatin1(QUrl::toAce(host));
        static const QRegularExpression hostname(QStringLiteral(R"(\A[A-Za-z0-9][A-Za-z0-9.\-]*\z)"));
        if (ip.isNull() ? !hostname.match(domain).hasMatch() : !usablePeerAddress(ip)) {
            return std::nullopt;
        }

        auto settings = inboundSettings.toObject();
        if (!hasOnlyFields(settings, { "auth"_L1, "accounts"_L1, "udp"_L1, "ip"_L1, "userLevel"_L1 })) {
            return std::nullopt;
        }
        settings.remove("accounts"_L1);
        settings.insert("udp"_L1, true);
        settings.insert("ip"_L1, "127.0.0.1"_L1);
        inbound.insert("settings"_L1, settings);
        inbound.insert("listen"_L1, "127.0.0.1"_L1);
        configuration.insert("inbounds"_L1, QJsonArray { inbound });
        return XrayProfile { configuration, ip.isNull() ? domain : ip.toString(), domainStrategy };
    }
}

struct WindowsAppIncludePreparation::Channel
{
    std::unique_ptr<ServicePipe<WindowsAppIncludeInterfaceReplica>> pipe;
    DWORD servicePid = 0;
    const QString stateDirectory = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    QLockFile credentialLock { QDir(stateDirectory).filePath(QStringLiteral("windows-app-include-preparation.lock")) };

    bool lockCredential()
    {
        credentialLock.setStaleLockTime(0);
        return credentialLock.isLocked()
                || (!stateDirectory.isEmpty() && QDir().mkpath(stateDirectory) && credentialLock.tryLock(0));
    }

    bool releaseOwner(const QByteArray &owner, Operation operation)
    {
        if (auto *service = connect(connectionTimeout)) {
            if (operation == Operation::PendingStop) {
                auto session = service->currentSession(owner);
                if (!session.waitForFinished(connectionTimeout) || session.error() != QRemoteObjectPendingCall::NoError) {
                    return false;
                }
                if (!session.returnValue().verified()) {
                    return false;
                }
                if (!session.returnValue().guarded()) {
                    return true;
                }
            }
            auto request = operation == Operation::PendingStop ? service->stop(owner) : service->cancelPreparation(owner);
            return request.waitForFinished(connectionTimeout) && request.error() == QRemoteObjectPendingCall::NoError
                    && request.returnValue();
        }
        return false;
    }

    bool openPipe(bool waitForConnection)
    {
        const auto pid = runningServicePid();
        if (pid == 0) {
            pipe.reset();
            return false;
        }
        if (!pipe || servicePid != pid || pipe->socket.state() != QLocalSocket::ConnectedState) {
            pipe = std::make_unique<ServicePipe<WindowsAppIncludeInterfaceReplica>>();
            if (!pipe->attach(windowsinclude::pipeName, pid, waitForConnection)) {
                pipe.reset();
                return false;
            }
            servicePid = pid;
        }
        return true;
    }

    WindowsAppIncludeInterfaceReplica *connect(int sourceTimeout)
    {
        if (!openPipe(true) || !pipe->waitForSource(QDeadlineTimer(sourceTimeout, Qt::PreciseTimer))) {
            pipe.reset();
            return nullptr;
        }
        return pipe->replica.get();
    }
};

WindowsAppIncludePreparation::WindowsAppIncludePreparation(QObject *parent)
    : QObject(parent), m_channel(std::make_unique<Channel>())
{
    m_retry.setInterval(reconnectInterval);
    m_retry.setSingleShot(true);
    connect(&m_retry, &QTimer::timeout, this, &WindowsAppIncludePreparation::cancel);
    checkSession();
}

bool WindowsAppIncludePreparation::checkSession()
{
    const auto owner = pendingStop.read();
    const auto session = activeSession.read();
    if ((owner && !owner->isEmpty()) || (session && !session->isEmpty())) {
        m_operation = Operation::PendingStop;
        QTimer::singleShot(0, this, &WindowsAppIncludePreparation::restoreSession);
        return true;
    }
    return !owner || !session;
}

bool WindowsAppIncludePreparation::lockPreparation()
{
    if (m_channel->credentialLock.isLocked()) {
        return true;
    }
    if (!m_channel->lockCredential()) {
        return false;
    }
    if (checkSession()) {
        m_channel->credentialLock.unlock();
        return false;
    }
    return true;
}

WindowsAppIncludePreparation::~WindowsAppIncludePreparation()
{
    cancel();
    clearStandby();
}

void WindowsAppIncludePreparation::restoreSession()
{
    if (m_channel->lockCredential()) {
        auto unlock = qScopeGuard([this] { m_channel->credentialLock.unlock(); });
        const auto owner = pendingStop.read();
        if (owner
            && (owner->isEmpty() || (m_channel->releaseOwner(*owner, Operation::PendingStop) && forgetSession(*owner)))) {
            const auto record = activeSession.read();
            if (record) {
                if (record->isEmpty()) {
                    m_operation = Operation::Idle;
                } else {
                    unlock.dismiss();
                    m_operation = Operation::Session;
                    m_owner = record->left(ownerSize);
                    m_intent = record->sliced(ownerSize);
                    emit sessionFound();
                }
                return;
            }
        }
    }
    QTimer::singleShot(reconnectInterval, this, &WindowsAppIncludePreparation::restoreSession);
}

void WindowsAppIncludePreparation::clearStandby()
{
    if (!m_standbyOwner.isEmpty()) {
        preparation.forget(std::exchange(m_standbyOwner, {}));
        m_channel->credentialLock.unlock();
    }
}

void WindowsAppIncludePreparation::warmUp(const QString &server, const QStringList &applications)
{
    if (m_operation != Operation::Idle || !m_owner.isEmpty()) {
        return;
    }
    if (server.isEmpty() || applications.isEmpty()) {
        clearStandby();
        return;
    }
    if (!m_channel->openPipe(false) || !lockPreparation()) {
        return;
    }
    const auto releaseUnclaimed = qScopeGuard([this] {
        if (m_standbyOwner.isEmpty()) {
            m_channel->credentialLock.unlock();
        }
    });
    const auto saved = preparation.read();
    if (!saved) {
        return;
    }
    const auto intent = preparationIntent(server, applications);
    if (!saved->isEmpty()) {
        const bool sameIntent = saved->sliced(ownerSize) == intent;
        const bool ownStandby = !m_standbyOwner.isEmpty() && saved->startsWith(m_standbyOwner);
        if (sameIntent || !ownStandby) {
            return;
        }
    }
    const auto owner = QUuid::createUuid().toRfc4122();
    if (!preparation.write(owner + intent)) {
        return;
    }
    m_standbyOwner = owner;
}

ErrorCode WindowsAppIncludePreparation::reserve(const QString &server, const QStringList &applications)
{
    if (m_operation != Operation::Idle) {
        return ErrorCode::AppSplitIncludeUnavailable;
    }
    if (!m_owner.isEmpty()) {
        return matches(server, applications) ? ErrorCode::NoError : ErrorCode::AppSplitIncludeUnavailable;
    }
    if (!lockPreparation()) {
        return ErrorCode::AppSplitIncludeUnavailable;
    }
    m_operation = Operation::Reserve;
    const auto finishReserve = qScopeGuard([this] {
        m_operation = Operation::Idle;
        if (std::exchange(m_cancelAfterReserve, false)) {
            cancel();
        }
    });
    const auto releaseUnclaimed = qScopeGuard([this] {
        if (m_owner.isEmpty() && m_standbyOwner.isEmpty() && m_channel->credentialLock.isLocked()) {
            m_channel->credentialLock.unlock();
        }
    });
    const auto saved = preparation.read();
    if (!saved) {
        return ErrorCode::AppSplitIncludeUnavailable;
    }
    const auto intent = preparationIntent(server, applications);
    const auto previous = saved->left(ownerSize);
    const bool ownStandby = !m_standbyOwner.isEmpty() && previous == m_standbyOwner;
    const bool resuming = !saved->isEmpty() && saved->sliced(ownerSize) == intent;
    if (!resuming && !saved->isEmpty() && !ownStandby) {
        if (!m_channel->releaseOwner(previous, Operation::Cancel) || !preparation.forget(previous)) {
            return ErrorCode::AppSplitIncludeUnavailable;
        }
    }
    auto *service = m_channel->connect(WindowsAppIncludeProtocol::sourceTimeout);
    if (!service || m_cancelAfterReserve) {
        return ErrorCode::AppSplitIncludeUnavailable;
    }
    const auto owner = resuming ? previous : QUuid::createUuid().toRfc4122();
    if (!resuming && !preparation.write(owner + intent)) {
        return ErrorCode::AppSplitIncludeUnavailable;
    }
    m_standbyOwner.clear();
    m_owner = owner;
    auto request = service->guardApplications(applications, owner);
    if (!request.waitForFinished(requestTimeout) || request.error() != QRemoteObjectPendingCall::NoError) {
        m_cancelAfterReserve = true;
        return ErrorCode::AmneziaServiceConnectionFailed;
    }
    const auto result = request.returnValue();
    if (result.generation() == 0 || result.error() != ErrorCode::NoError) {
        if (!resuming || ownStandby) {
            preparation.forget(owner);
        }
        m_owner.clear();
        return result.error() == ErrorCode::NoError ? ErrorCode::AppSplitIncludeUnavailable
                                                    : static_cast<ErrorCode>(result.error());
    }
    if (m_cancelAfterReserve) {
        return ErrorCode::AppSplitIncludeUnavailable;
    }
    m_intent = intent;
    return ErrorCode::NoError;
}

bool WindowsAppIncludePreparation::matches(const QString &server, const QStringList &applications) const
{
    return m_operation == Operation::Idle && !m_owner.isEmpty() && !m_retry.isActive()
            && m_intent == preparationIntent(server, applications);
}

bool WindowsAppIncludePreparation::beginSession(const QJsonObject &configuration)
{
    if (m_operation != Operation::Idle || m_owner.isEmpty() || m_retry.isActive()) {
        return false;
    }
    const auto intent = sessionIntent(m_intent, configuration);
    if (!activeSession.write(m_owner + intent)) {
        return false;
    }
    m_intent = intent;
    m_operation = Operation::Session;
    return true;
}

bool WindowsAppIncludePreparation::matchesSession(const QString &server, const QStringList &applications,
                                                  const QJsonObject &configuration) const
{
    return m_operation == Operation::Session
            && m_intent == sessionIntent(preparationIntent(server, applications), configuration);
}

void WindowsAppIncludePreparation::finishSession(const QByteArray &owner)
{
    if (owner.isEmpty() || m_owner != owner || m_operation != Operation::Session) {
        return;
    }
    m_operation = Operation::Idle;
    const auto record = activeSession.read();
    if (record && record->isEmpty()) {
        m_intent.clear();
        m_owner.clear();
        m_channel->credentialLock.unlock();
    } else {
        cancel();
    }
}

bool WindowsAppIncludePreparation::busy() const
{
    return m_operation != Operation::Idle || !m_owner.isEmpty();
}

const QByteArray &WindowsAppIncludePreparation::owner() const
{
    return m_owner;
}

void WindowsAppIncludePreparation::cancel()
{
    if (m_operation == Operation::Reserve) {
        m_cancelAfterReserve = true;
        return;
    }
    if (m_operation != Operation::Idle || m_owner.isEmpty()) {
        return;
    }
    const QScopedValueRollback operation(m_operation, Operation::Cancel);
    m_intent.clear();
    if (m_channel->releaseOwner(m_owner, Operation::Cancel) && forgetSession(m_owner)) {
        m_retry.stop();
        m_owner.clear();
        m_channel->credentialLock.unlock();
    } else {
        m_retry.start();
    }
}

struct WindowsAppIncludeProtocol::Session
{
    enum RemoteState {
        Idle,
        Guarded,
        Starting,
        Active,
        Recovering,
        DriverFailed
    };

    struct Transport
    {
        const DWORD pid = runningServicePid();
        ServicePipe<WindowsAppIncludeInterfaceReplica> include;
        ServicePipe<IpcInterfaceReplica> xray;
        QObject replies;

        bool attach(bool usesXray)
        {
            return include.attach(windowsinclude::pipeName, pid, true)
                    && (!usesXray || xray.attach(getIpcServiceUrl(), pid, true));
        }

        bool ready(bool usesXray) const
        {
            return include.ready() && (!usesXray || xray.ready()) && pid == runningServicePid();
        }
    };

    explicit Session(WindowsAppIncludeProtocol &protocol) : protocol(protocol)
    {
        reconnectTimer.setInterval(reconnectInterval);
        reconnectTimer.setSingleShot(true);
        QObject::connect(&reconnectTimer, &QTimer::timeout, &callbacks, [this] { restoreTransport(); });
        xrayRetry.setInterval(reconnectInterval);
        xrayRetry.setSingleShot(true);
        QObject::connect(&xrayRetry, &QTimer::timeout, &callbacks, [this] {
            if (stopConfirmation.requested() || transportLost || generation == 0) {
                return;
            }
            if (pending || opening || hostLookup >= 0) {
                xrayRetry.start();
                return;
            }
            auto profile = xrayProfile(this->protocol.m_rawConfig);
            if (!profile) {
                guardError(ErrorCode::AppSplitIncludeUnsupportedProfile);
                return;
            }
            recovering = true;
            prepareXray(this->protocol.m_applications, std::move(*profile));
        });
    }

    ~Session()
    {
        cancelHostLookup();
    }

    WindowsAppIncludeProtocol &protocol;
    std::unique_ptr<Transport> transport;
    QTimer reconnectTimer;
    QTimer xrayRetry;
    QByteArray owner;
    QJsonObject xrayConfiguration;
    InboundCredentials socks {};
    QHostAddress peerAddress;
    quint64 generation = 0;
    bool resuming = false;
    quint64 stateRevision = 0;
    int hostLookup = -1;
    bool opening = false;
    bool pending = false;
    bool transportLost = false;
    bool recovering = false;
    WindowsAppIncludeStop stopConfirmation { requestTimeout,
                                             [this] { guardError(ErrorCode::AmneziaServiceConnectionFailed); } };
    ErrorCode reportedError = ErrorCode::NoError;
    QObject callbacks;

    enum class Request {
        Normal,
        Stop
    };

    template<typename Result, typename Callback>
    void watch(QRemoteObjectPendingReply<Result> reply, Callback completed, Request request = Request::Normal)
    {
        Q_ASSERT(!pending);
        pending = true;
        auto *watcher = new QRemoteObjectPendingCallWatcher(reply, &transport->replies);
        QObject::connect(watcher, &QRemoteObjectPendingCallWatcher::finished, &transport->replies,
                         [this, completed](auto *finished) {
                             pending = false;
                             std::optional<Result> result;
                             if (finished->error() == QRemoteObjectPendingCall::NoError) {
                                 result = QRemoteObjectPendingReply<Result>(*finished).returnValue();
                             }
                             finished->deleteLater();
                             if (!transportLost) {
                                 completed(result);
                             }
                         });
        QTimer::singleShot(requestTimeout, watcher, [this, watcher, request] {
            if (!transportLost && !watcher->isFinished()) {
                if (request == Request::Stop && transport->ready(false)) {
                    verifyStop(watcher);
                    return;
                }
                if (!stopConfirmation.requested()) {
                    guardError(ErrorCode::AmneziaServiceConnectionFailed);
                }
                loseTransport();
            }
        });
    }

    void finish(bool released = false)
    {
        xrayRetry.stop();
        reconnectTimer.stop();
        stopConfirmation.confirmed();
        generation = 0;
        if (released && !forgetSession(owner)) {
            qWarning("Application include could not clear a completed session");
        }
        owner.clear();
        xrayConfiguration = {};
        socks = {};
        protocol.setConnectionState(Vpn::Disconnected);
    }

    void reject(ErrorCode error)
    {
        if (!stopConfirmation.requested()) {
            protocol.setLastError(error);
            emit protocol.protocolError(error);
        }
        finish();
    }

    void guardError(ErrorCode error)
    {
        protocol.setConnectionState(stopConfirmation.requested() ? Vpn::Disconnecting : Vpn::Reconnecting);
        if (!stopConfirmation.requested() && !transportLost && generation != 0
            && protocol.m_container == DockerContainer::Xray
            && (error == ErrorCode::AppSplitIncludeUnavailable || error == ErrorCode::AppSplitIncludePeerUnavailable
                || error == ErrorCode::AppSplitIncludeXrayUnverified || error == ErrorCode::XrayExecutableCrashed)) {
            xrayRetry.start();
        }
        if (reportedError != error) {
            reportedError = error;
            emit protocol.protocolError(error);
        }
    }

    void updateState(quint64 remoteGeneration, int state)
    {
        if (generation == 0 || remoteGeneration != generation || stopConfirmation.requested() || transportLost) {
            return;
        }
        ++stateRevision;
        switch (state) {
        case Active:
            xrayRetry.stop();
            reportedError = ErrorCode::NoError;
            protocol.setConnectionState(Vpn::Connected);
            break;
        case Guarded:
        case Recovering:
            if (protocol.m_container == DockerContainer::Xray) {
                xrayRetry.start();
            }
            if (state == Recovering) {
                protocol.setConnectionState(Vpn::Reconnecting);
            }
            break;
        case Starting: xrayRetry.stop(); break;
        case DriverFailed:
            xrayRetry.stop();
            guardError(ErrorCode::AppSplitIncludeDriverFailed);
            break;
        case Idle:
        default: guardError(ErrorCode::AppSplitIncludeUnavailable); break;
        }
    }

    quint64 openTransport(bool usesXray)
    {
        opening = true;
        transport = std::make_unique<Transport>();
        quint64 connectedInstance = 0;
        const QDeadlineTimer deadline(sourceTimeout, Qt::PreciseTimer);
        if (transport->attach(usesXray) && transport->include.waitForSource(deadline)
            && (!usesXray || stopConfirmation.requested() || transport->xray.waitForSource(deadline))) {
            auto answer = transport->include.replica->instanceId();
            const auto remaining = std::min<qint64>(deadline.remainingTime(), connectionTimeout);
            if (remaining > 0 && answer.waitForFinished(static_cast<int>(remaining)) && !deadline.hasExpired()
                && answer.error() == QRemoteObjectPendingCall::NoError
                && transport->ready(usesXray && !stopConfirmation.requested())) {
                connectedInstance = answer.returnValue();
            }
        }
        opening = false;
        if (connectedInstance == 0) {
            transport.reset();
            return 0;
        }
        transportLost = false;
        observeTransport();
        return connectedInstance;
    }

    void observeTransport()
    {
        auto &replies = transport->replies;
        QObject::connect(transport->include.replica.get(), &WindowsAppIncludeInterfaceReplica::stateChanged, &replies,
                         [this](quint64 remoteGeneration, int state) { updateState(remoteGeneration, state); });
        QObject::connect(&transport->include.socket, &QLocalSocket::disconnected, &replies, [this] { loseTransport(); });
        QObject::connect(&transport->xray.socket, &QLocalSocket::disconnected, &replies, [this] { loseTransport(); });
    }

    void loseTransport()
    {
        if (owner.isEmpty()) {
            return;
        }
        opening = false;
        transportLost = true;
        xrayRetry.stop();
        cancelHostLookup();
        protocol.setConnectionState(stopConfirmation.requested() ? Vpn::Disconnecting : Vpn::Reconnecting);
        reconnectTimer.start();
    }

    void restoreTransport()
    {
        if (owner.isEmpty()) {
            return;
        }
        pending = false;
        transportLost = true;
        xrayRetry.stop();
        cancelHostLookup();
        const bool usesXray = protocol.m_container == DockerContainer::Xray && !stopConfirmation.requested();
        transport = std::make_unique<Transport>();
        if (!transport->attach(usesXray)) {
            transport.reset();
            reconnectTimer.start();
            return;
        }
        opening = true;
        observeTransport();
        auto &replies = transport->replies;
        const auto resume = [this, usesXray] {
            if (!opening || !transport->ready(usesXray && !stopConfirmation.requested())) {
                return;
            }
            opening = false;
            transportLost = false;
            watch(transport->include.replica->currentSession(owner), [this, usesXray](auto session) {
                if (!session || !session->verified() || !transport->ready(usesXray && !stopConfirmation.requested())) {
                    loseTransport();
                    return;
                }
                resumeSession(*session);
            });
        };
        QObject::connect(transport->include.replica.get(), &QRemoteObjectReplica::initialized, &replies, resume, Qt::QueuedConnection);
        if (usesXray) {
            QObject::connect(transport->xray.replica.get(), &QRemoteObjectReplica::initialized, &replies, resume, Qt::QueuedConnection);
        }
        QTimer::singleShot(requestTimeout, &replies, [this] {
            if (opening) {
                qWarning("Application include timed out reconnecting to the service");
                loseTransport();
            }
        });
        resume();
    }

    void resumeSession(const WindowsAppIncludeSession &session)
    {
        if (!session.guarded() && (stopConfirmation.requested() || resuming)) {
            protocol.setConnectionState(Vpn::Disconnecting);
            finish(true);
            return;
        }
        resuming = false;
        if (stopConfirmation.requested()) {
            stopOwned();
            return;
        }
        if (protocol.m_container == DockerContainer::None) {
            guardError(ErrorCode::AppSplitIncludePreviousSession);
            return;
        }
        generation = session.generation();
        recovering = generation == 0;
        if (!recovering) {
            checkStatus();
        } else if (protocol.m_container == DockerContainer::Xray) {
            auto profile = xrayProfile(protocol.m_rawConfig);
            if (!profile) {
                guardError(ErrorCode::AppSplitIncludeUnsupportedProfile);
                return;
            }
            prepareXray(protocol.m_applications, std::move(*profile));
        } else {
            const auto profile = windowsinclude::encodeAwgProfile(protocol.m_rawConfig);
            if (!profile) {
                guardError(ErrorCode::AppSplitIncludeUnsupportedProfile);
                return;
            }
            startAwg(protocol.m_applications, *profile);
        }
    }

    void cancelHostLookup()
    {
        if (hostLookup >= 0) {
            QHostInfo::abortHostLookup(std::exchange(hostLookup, -1));
        }
    }

    void startRejected(ErrorCode error)
    {
        if (stopConfirmation.requested()) {
            stopOwned();
        } else if (!recovering) {
            reject(error);
        } else if (generation != 0 && protocol.m_container == DockerContainer::Xray) {
            recovering = false;
            if (error == ErrorCode::AppSplitIncludeProxyInUse) {
                checkStatus();
            } else {
                guardError(error);
            }
        } else {
            guardError(error);
            if (error == ErrorCode::AppSplitIncludeUnavailable) {
                reconnectTimer.start();
            }
        }
    }

    void startFailed()
    {
        if (!transport->include.ready()) {
            loseTransport();
        } else if (stopConfirmation.requested()) {
            stopOwned();
        } else {
            recovering = false;
            guardError(ErrorCode::AmneziaServiceConnectionFailed);
        }
    }

    bool receiveGeneration(const std::optional<WindowsAppIncludeStart> &result)
    {
        if (!result) {
            startFailed();
            return false;
        }
        if (result->generation() == 0) {
            startRejected(static_cast<ErrorCode>(result->error()));
            return false;
        }
        generation = result->generation();
        xrayRetry.stop();
        recovering = false;
        if (stopConfirmation.requested()) {
            stopOwned();
            return false;
        }
        return true;
    }

    void checkStatus()
    {
        if (!transport->include.ready()) {
            loseTransport();
            return;
        }
        const auto revision = stateRevision;
        watch(transport->include.replica->status(generation), [this, revision](auto state) {
            if (stopConfirmation.requested()) {
                stopOwned();
            } else if (revision == stateRevision) {
                if (state) {
                    updateState(generation, *state);
                } else {
                    guardError(ErrorCode::AmneziaServiceConnectionFailed);
                }
            }
        });
    }

    void startAwg(const QStringList &applications, const QByteArray &profile)
    {
        auto reply = transport->include.replica->startAwg(applications, profile, owner, recovering);
        watch(reply, [this](auto result) {
            if (receiveGeneration(result)) {
                checkStatus();
            }
        });
    }

    void prepareXray(const QStringList &applications, XrayProfile profile)
    {
        if (!transport->include.ready() || !transport->xray.ready()) {
            loseTransport();
            return;
        }
        try {
            socks = EnsureInboundAuth(profile.configuration);
        } catch (const std::exception &) {
            startRejected(ErrorCode::XrayExecutableCrashed);
            return;
        }
        if (socks.port < 1 || socks.port > std::numeric_limits<quint16>::max() || socks.username.isEmpty()
            || socks.password.isEmpty()) {
            startRejected(ErrorCode::AppSplitIncludeUnsupportedProfile);
            return;
        }
        xrayConfiguration = std::move(profile.configuration);
        auto reply = transport->include.replica->prepareXray(applications, static_cast<quint16>(socks.port),
                                                             socks.username, socks.password, owner, recovering);
        watch(reply,
              [this, host = std::move(profile.peerHost), strategy = std::move(profile.domainStrategy)](auto result) {
                  if (receiveGeneration(result)) {
                      resolveXrayPeer(host, strategy);
                  }
              });
    }

    void resolveXrayPeer(const QString &host, const QString &strategy)
    {
        const QHostAddress address(host);
        if (!address.isNull()) {
            startXrayLease(host, { address });
            return;
        }
        hostLookup = QHostInfo::lookupHost(host, &callbacks, [this, host, strategy](const QHostInfo &result) {
            if (hostLookup != result.lookupId()) {
                return;
            }
            hostLookup = -1;
            const auto addresses = result.error() == QHostInfo::NoError ? result.addresses() : QList<QHostAddress> {};
            startXrayLease(host, xrayAddresses(addresses, strategy));
        });
        QTimer::singleShot(requestTimeout, &callbacks, [this, id = hostLookup] {
            if (id >= 0 && hostLookup == id) {
                cancelHostLookup();
                guardError(ErrorCode::AppSplitIncludePeerUnavailable);
            }
        });
    }

    void startXrayLease(const QString &host, const QList<QHostAddress> &addresses)
    {
        if (!transport->xray.ready()) {
            loseTransport();
            return;
        }
        QString uplink;
        for (const auto &address : addresses) {
            if (!usablePeerAddress(address)) {
                continue;
            }
            const auto adapter = windowsinclude::uplinkName(address);
            if (!adapter.isEmpty() && adapter != QStringLiteral("AmneziaAppInclude")) {
                peerAddress = address;
                uplink = adapter;
                break;
            }
        }
        if (uplink.isEmpty()) {
            guardError(ErrorCode::AppSplitIncludePeerUnavailable);
            return;
        }
        const auto config =
                WindowsXrayPeer::bindXrayPeer(std::exchange(xrayConfiguration, {}), host, peerAddress, uplink);
        if (config.size() > maxXrayProfileSize) {
            guardError(ErrorCode::AppSplitIncludeUnsupportedProfile);
            return;
        }
        auto reply = transport->xray.replica->xrayStartOwned(QString::fromUtf8(config));
        watch(reply, [this](auto token) {
            if (stopConfirmation.requested()) {
                stopOwned();
            } else if (!transport->include.ready()) {
                loseTransport();
            } else if (token && *token != 0) {
                verifyXray(*token);
            } else {
                guardError(ErrorCode::XrayExecutableCrashed);
            }
        });
    }

    void verifyXray(qint64 token)
    {
        const auto primary = protocol.m_rawConfig.value(configKey::dns1).toString();
        QList<QHostAddress> servers { QHostAddress(primary) };
        if (primary != amnezia::protocols::dns::amneziaDnsIp) {
            const QHostAddress secondary(protocol.m_rawConfig.value(configKey::dns2).toString());
            if (!servers.contains(secondary)) {
                servers.append(secondary);
            }
        }
        const QNetworkProxy proxy(QNetworkProxy::Socks5Proxy, QStringLiteral("127.0.0.1"),
                                  static_cast<quint16>(socks.port), socks.username, socks.password);
        xrayRetry.stop();
        pending = true;
        auto *check = new QFutureWatcher<bool>(&transport->replies);
        QObject::connect(check, &QFutureWatcher<bool>::finished, &transport->replies,
                         [this, check, token, expected = generation] {
                             pending = false;
                             check->deleteLater();
                             if (transportLost || generation != expected) {
                                 return;
                             }
                             if (stopConfirmation.requested()) {
                                 stopOwned();
                             } else if (!transport->include.ready() || !transport->xray.ready()) {
                                 loseTransport();
                             } else if (check->result()) {
                                 attachXray(token);
                             } else {
                                 socks = {};
                                 guardError(ErrorCode::AppSplitIncludeXrayUnverified);
                             }
                         });
        check->setFuture(QtConcurrent::run([proxy, servers] {
            return std::any_of(servers.cbegin(), servers.cend(),
                               [&proxy](const QHostAddress &server) { return verifiesXrayDns(proxy, server); });
        }));
    }

    void attachXray(qint64 token)
    {
        auto reply = transport->include.replica->attachXray(generation, token, static_cast<quint16>(socks.port),
                                                            socks.username, socks.password, peerAddress);
        socks = {};
        watch(reply, [this](auto attached) {
            if (stopConfirmation.requested()) {
                stopOwned();
            } else if (attached && *attached) {
                checkStatus();
            } else {
                guardError(ErrorCode::AppSplitIncludeUnavailable);
            }
        });
    }

    void verifyStop(QRemoteObjectPendingCallWatcher *stop)
    {
        auto *query = new QRemoteObjectPendingCallWatcher(transport->include.replica->currentSession(owner), stop);
        stopConfirmation.watchVerification(
                stop, query,
                [this](auto *answer) {
                    if (transportLost) {
                        return;
                    }
                    if (answer->error() == QRemoteObjectPendingCall::NoError && transport->ready(false)) {
                        const auto session = QRemoteObjectPendingReply<WindowsAppIncludeSession>(*answer).returnValue();
                        if (session.verified() && !session.guarded()) {
                            pending = false;
                            finish(true);
                            return;
                        }
                    }
                    loseTransport();
                },
                [this] {
                    if (!transportLost) {
                        loseTransport();
                    }
                });
    }

    void stopOwned()
    {
        xrayRetry.stop();
        if (pending || opening) {
            return;
        }
        cancelHostLookup();
        if (owner.isEmpty()) {
            finish();
            return;
        }
        if (!transport || transportLost || !transport->include.ready()) {
            loseTransport();
            return;
        }
        reconnectTimer.stop();
        watch(
                transport->include.replica->stop(owner),
                [this](auto stopped) {
                    if (owner.isEmpty()) {
                        return;
                    }
                    if (stopped && *stopped) {
                        finish(true);
                    } else if (!transport->include.ready()) {
                        loseTransport();
                    } else {
                        if (stopConfirmation.repeatedFailure()) {
                            guardError(ErrorCode::AmneziaServiceConnectionFailed);
                        }
                        reconnectTimer.start();
                    }
                },
                Request::Stop);
    }
};

WindowsAppIncludeProtocol::WindowsAppIncludeProtocol(const QJsonObject &configuration, DockerContainer container,
                                                     const QStringList &applications, const QByteArray &preparedOwner)
    : VpnProtocol(configuration),
      m_container(container),
      m_applications(applications),
      m_session(std::make_unique<Session>(*this))
{
    m_session->owner = preparedOwner;
}

WindowsAppIncludeProtocol::~WindowsAppIncludeProtocol()
{
    if (m_session->stopConfirmation.requested() && m_session->owner.size() == ownerSize
        && !pendingStop.write(m_session->owner)) {
        qWarning("Application include could not save the pending stop request");
    }
}

QStringList WindowsAppIncludeProtocol::applicationPaths(const QVector<amnezia::InstalledAppInfo> &applications)
{
    QStringList paths;
    paths.reserve(applications.size());
    for (const auto &application : applications) {
        paths.append(application.appPath);
    }
    return paths;
}

bool WindowsAppIncludeProtocol::isAvailable()
{
    ServicePipe<WindowsAppIncludeInterfaceReplica> session;
    if (!session.attach(windowsinclude::pipeName, runningServicePid(), true)) {
        qWarning("Application include capability channel unavailable");
        return false;
    }
    QElapsedTimer timer;
    timer.start();
    if (!waitForServiceSource(*session.replica) || !session.ready()) {
        qWarning("Application include capability source unavailable after %lld ms", timer.elapsed());
        return false;
    }
    if (const auto elapsed = timer.elapsed(); elapsed >= connectionTimeout) {
        qInfo("Application include capability source ready after %lld ms", elapsed);
    }
    const auto deadline = std::min<qint64>(timer.elapsed() + requestTimeout, capabilityTimeout);
    auto answer = session.replica->isAvailable();
    const auto remaining = deadline - timer.elapsed();
    if (remaining <= 0 || !answer.waitForFinished(static_cast<int>(remaining)) || timer.hasExpired(deadline)
        || answer.error() != QRemoteObjectPendingCall::NoError) {
        qWarning("Application include service capability check did not complete");
        return false;
    }
    if (!answer.returnValue()) {
        qWarning("Application include capability rejected by service");
        return false;
    }
    return true;
}

bool WindowsAppIncludeProtocol::supports(DockerContainer container)
{
    return container == DockerContainer::Awg || container == DockerContainer::Awg2 || container == DockerContainer::Xray;
}

ErrorCode WindowsAppIncludeProtocol::start()
{
    if (!supports(m_container)) {
        return ErrorCode::AppSplitIncludeUnsupportedProfile;
    }
    if (m_applications.isEmpty()) {
        return ErrorCode::AppSplitIncludeEmpty;
    }
    const bool usesXray = m_container == DockerContainer::Xray;
    auto xray = usesXray ? xrayProfile(m_rawConfig) : std::nullopt;
    const auto awg = usesXray ? std::nullopt : windowsinclude::encodeAwgProfile(m_rawConfig);
    if (!xray && !awg) {
        return ErrorCode::AppSplitIncludeUnsupportedProfile;
    }

    const auto instance = m_session->openTransport(usesXray);
    if (m_session->stopConfirmation.requested()) {
        m_session->stopOwned();
        return ErrorCode::NoError;
    }
    if (instance == 0) {
        return ErrorCode::AmneziaServiceConnectionFailed;
    }

    setConnectionState(Vpn::Connecting);
    if (m_session->stopConfirmation.requested()) {
        return ErrorCode::NoError;
    }
    if (xray) {
        m_session->prepareXray(m_applications, std::move(*xray));
    } else {
        m_session->startAwg(m_applications, *awg);
    }
    return ErrorCode::NoError;
}

void WindowsAppIncludeProtocol::resume()
{
    m_session->resuming = true;
    setConnectionState(Vpn::Reconnecting);
    m_session->restoreTransport();
}

void WindowsAppIncludeProtocol::stop()
{
    if (isDisconnected()) {
        return;
    }
    if (m_session->stopConfirmation.request() && !pendingStop.write(m_session->owner)) {
        qWarning("Application include could not record the stop request");
    }
    setConnectionState(Vpn::Disconnecting);
    m_session->stopOwned();
}
