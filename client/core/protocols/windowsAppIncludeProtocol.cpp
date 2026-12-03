#include "windowsAppIncludeProtocol.h"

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
#include <QDir>
#include <QHostInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLocalSocket>
#include <QLockFile>
#include <QRegularExpression>
#include <QScopeGuard>
#include <QScopedValueRollback>
#include <QStandardPaths>
#include <QTimer>
#include <QUrl>
#include <QUuid>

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

    constexpr int connectionTimeout = 1500;
    constexpr int reconnectInterval = 2000;
    constexpr int stopRetryLimit = 5;
    constexpr int requestTimeout = 15000;
    constexpr int maxXrayProfileSize = 1024 * 1024;

    wchar_t preparationCredentialName[] = L"AmneziaVPN/WindowsAppInclude/Preparation.v1";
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

    std::optional<QByteArray> readPreparation()
    {
        PCREDENTIALW credential = nullptr;
        if (!CredReadW(preparationCredentialName, CRED_TYPE_GENERIC, 0, &credential)) {
            return GetLastError() == ERROR_NOT_FOUND ? std::optional<QByteArray>(QByteArray {}) : std::nullopt;
        }
        const auto free = qScopeGuard([&] { CredFree(credential); });
        if (!credential->CredentialBlob || credential->CredentialBlobSize != preparationSize) {
            return std::nullopt;
        }
        return QByteArray(reinterpret_cast<const char *>(credential->CredentialBlob), preparationSize);
    }

    bool writePreparation(QByteArray record)
    {
        CREDENTIALW credential {};
        credential.Type = CRED_TYPE_GENERIC;
        credential.TargetName = preparationCredentialName;
        credential.CredentialBlobSize = static_cast<DWORD>(record.size());
        credential.CredentialBlob = reinterpret_cast<LPBYTE>(record.data());
        credential.Persist = CRED_PERSIST_LOCAL_MACHINE;
        return CredWriteW(&credential, 0);
    }

    bool forgetPreparation(const QByteArray &owner)
    {
        const auto saved = readPreparation();
        if (!saved) {
            return false;
        }
        if (!saved->startsWith(owner)) {
            return true;
        }
        return CredDeleteW(preparationCredentialName, CRED_TYPE_GENERIC, 0) || GetLastError() == ERROR_NOT_FOUND;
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

        bool open(const QString &name, DWORD expectedPid)
        {
            return attach(name, expectedPid, true) && waitForSource();
        }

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

        bool waitForSource()
        {
            return ready() || (replica && replica->waitForSource(connectionTimeout) && ready());
        }

        bool ready() const
        {
            return socket.state() == QLocalSocket::ConnectedState && replica && replica->isReplicaValid();
        }
    };

    bool hasOnlyFields(const QJsonObject &object, std::initializer_list<QLatin1String> fields)
    {
        const auto names = object.keys();
        return std::all_of(names.cbegin(), names.cend(), [fields](const QString &name) {
            return std::find(fields.begin(), fields.end(), name) != fields.end();
        });
    }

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

    bool usablePeerAddress(const QHostAddress &address)
    {
        return !address.isNull() && address != QHostAddress::AnyIPv4 && address != QHostAddress::AnyIPv6
                && !address.isBroadcast() && !address.isMulticast() && address.scopeId().isEmpty();
    }

    struct XrayProfile
    {
        QJsonObject configuration;
        QString peerHost;
    };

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
        if (outbound.value("protocol"_L1).toString() != "vless"_L1 || outbound.contains("proxySettings"_L1)
            || outbound.contains("sendThrough"_L1) || usesExternalTlsFiles(stream)
            || stream.value("sockopt"_L1).toObject().contains("dialerProxy"_L1)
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
        return XrayProfile { configuration, ip.isNull() ? domain : ip.toString() };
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

    bool cancelOwner(const QByteArray &owner)
    {
        if (auto *service = connect()) {
            auto request = service->cancelPreparation(owner);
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

    WindowsAppIncludeInterfaceReplica *connect()
    {
        if (!openPipe(true) || !pipe->waitForSource()) {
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
}

WindowsAppIncludePreparation::~WindowsAppIncludePreparation()
{
    cancel();
    clearStandby();
}

void WindowsAppIncludePreparation::clearStandby()
{
    if (!m_standbyOwner.isEmpty()) {
        forgetPreparation(std::exchange(m_standbyOwner, {}));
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
    if (!m_channel->openPipe(false) || !m_channel->lockCredential()) {
        return;
    }
    const auto releaseUnclaimed = qScopeGuard([this] {
        if (m_standbyOwner.isEmpty()) {
            m_channel->credentialLock.unlock();
        }
    });
    const auto saved = readPreparation();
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
    if (!writePreparation(owner + intent)) {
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
    m_operation = Operation::Reserve;
    const auto finishReserve = qScopeGuard([this] {
        m_operation = Operation::Idle;
        if (std::exchange(m_cancelAfterReserve, false)) {
            cancel();
        }
    });
    if (!m_channel->lockCredential()) {
        return ErrorCode::AppSplitIncludeUnavailable;
    }
    const auto releaseUnclaimed = qScopeGuard([this] {
        if (m_owner.isEmpty() && m_standbyOwner.isEmpty() && m_channel->credentialLock.isLocked()) {
            m_channel->credentialLock.unlock();
        }
    });
    const auto saved = readPreparation();
    if (!saved) {
        return ErrorCode::AppSplitIncludeUnavailable;
    }
    const auto intent = preparationIntent(server, applications);
    const auto previous = saved->left(ownerSize);
    const bool ownStandby = !m_standbyOwner.isEmpty() && previous == m_standbyOwner;
    const bool resuming = !saved->isEmpty() && saved->sliced(ownerSize) == intent;
    if (!resuming && !saved->isEmpty() && !ownStandby) {
        if (!m_channel->cancelOwner(previous) || !forgetPreparation(previous)) {
            return ErrorCode::AppSplitIncludeUnavailable;
        }
    }
    auto *service = m_channel->connect();
    if (!service || m_cancelAfterReserve) {
        return ErrorCode::AppSplitIncludeUnavailable;
    }
    const auto owner = resuming ? previous : QUuid::createUuid().toRfc4122();
    if (!resuming && !writePreparation(owner + intent)) {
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
            forgetPreparation(owner);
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
    return !m_owner.isEmpty() && !m_retry.isActive() && m_intent == preparationIntent(server, applications);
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
    if (m_channel->cancelOwner(m_owner) && forgetPreparation(m_owner)) {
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
        Recovering
    };

    struct Transport
    {
        ServicePipe<WindowsAppIncludeInterfaceReplica> include;
        ServicePipe<IpcInterfaceReplica> xray;
        QObject replies;
    };

    explicit Session(WindowsAppIncludeProtocol &protocol) : protocol(protocol)
    {
        reconnectTimer.setInterval(reconnectInterval);
        reconnectTimer.setSingleShot(true);
        QObject::connect(&reconnectTimer, &QTimer::timeout, &callbacks, [this] { restoreTransport(); });
    }

    ~Session()
    {
        cancelHostLookup();
    }

    WindowsAppIncludeProtocol &protocol;
    std::unique_ptr<Transport> transport;
    QTimer reconnectTimer;
    QByteArray owner;
    QByteArray xrayConfiguration;
    InboundCredentials socks {};
    QHostAddress peerAddress;
    quint64 generation = 0;
    quint64 instanceId = 0;
    quint64 stateRevision = 0;
    int hostLookup = -1;
    int stopRetries = 0;
    bool opening = false;
    bool pending = false;
    bool transportLost = false;
    bool recovering = false;
    bool stopRequested = false;
    ErrorCode reportedError = ErrorCode::NoError;
    QObject callbacks;

    template<typename Result, typename Callback> void watch(QRemoteObjectPendingReply<Result> reply, Callback completed)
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
        QTimer::singleShot(requestTimeout, watcher, [this, watcher] {
            if (!transportLost && !watcher->isFinished()) {
                guardError(ErrorCode::AmneziaServiceConnectionFailed);
            }
        });
    }

    void finish()
    {
        reconnectTimer.stop();
        generation = 0;
        owner.clear();
        xrayConfiguration.clear();
        socks = {};
        protocol.setConnectionState(Vpn::Disconnected);
    }

    void reject(ErrorCode error)
    {
        if (!stopRequested) {
            protocol.setLastError(error);
            emit protocol.protocolError(error);
        }
        finish();
    }

    void guardError(ErrorCode error)
    {
        protocol.setConnectionState(stopRequested ? Vpn::Disconnecting : Vpn::Reconnecting);
        if (reportedError != error) {
            reportedError = error;
            emit protocol.protocolError(error);
        }
    }

    void updateState(quint64 remoteGeneration, int state)
    {
        if (generation == 0 || remoteGeneration != generation || stopRequested || transportLost) {
            return;
        }
        ++stateRevision;
        switch (state) {
        case Active:
            reportedError = ErrorCode::NoError;
            protocol.setConnectionState(Vpn::Connected);
            break;
        case Guarded:
        case Starting: break;
        case Recovering: protocol.setConnectionState(Vpn::Reconnecting); break;
        case Idle:
        default: guardError(ErrorCode::AppSplitIncludeUnavailable); break;
        }
    }

    quint64 openTransport(bool usesXray)
    {
        opening = true;
        transport = std::make_unique<Transport>();
        const auto pid = runningServicePid();
        quint64 connectedInstance = 0;
        if (transport->include.open(windowsinclude::pipeName, pid)
            && (!usesXray || stopRequested || transport->xray.open(getIpcServiceUrl(), pid))) {
            auto answer = transport->include.replica->instanceId();
            if (answer.waitForFinished(connectionTimeout) && answer.error() == QRemoteObjectPendingCall::NoError
                && transport->include.ready() && (!usesXray || stopRequested || transport->xray.ready())) {
                connectedInstance = answer.returnValue();
            }
        }
        opening = false;
        if (connectedInstance == 0) {
            transport.reset();
            return 0;
        }
        transportLost = false;
        auto &replies = transport->replies;
        QObject::connect(transport->include.replica.get(), &WindowsAppIncludeInterfaceReplica::stateChanged, &replies,
                         [this](quint64 remoteGeneration, int state) { updateState(remoteGeneration, state); });
        QObject::connect(&transport->include.socket, &QLocalSocket::disconnected, &replies, [this] { loseTransport(); });
        QObject::connect(&transport->xray.socket, &QLocalSocket::disconnected, &replies, [this] { loseTransport(); });
        return connectedInstance;
    }

    void loseTransport()
    {
        if (owner.isEmpty()) {
            return;
        }
        transportLost = true;
        cancelHostLookup();
        protocol.setConnectionState(stopRequested ? Vpn::Disconnecting : Vpn::Reconnecting);
        reconnectTimer.start();
    }

    void restoreTransport()
    {
        pending = false;
        const bool usesXray = protocol.m_container == DockerContainer::Xray;
        const auto connectedInstance = openTransport(usesXray && !stopRequested);
        if (connectedInstance == 0) {
            reconnectTimer.start();
            return;
        }
        if (stopRequested) {
            stopOwned();
            return;
        }
        if (connectedInstance != instanceId) {
            generation = 0;
            recovering = true;
            instanceId = connectedInstance;
        }
        if (recovering) {
            if (usesXray) {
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
        } else if (generation != 0) {
            checkStatus();
        } else {
            guardError(ErrorCode::AmneziaServiceConnectionFailed);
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
        if (!recovering) {
            reject(error);
        } else if (stopRequested) {
            stopOwned();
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
        } else if (stopRequested) {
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
        recovering = false;
        if (stopRequested) {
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
            if (stopRequested) {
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
        xrayConfiguration = QJsonDocument(profile.configuration).toJson(QJsonDocument::Compact);
        if (socks.port < 1 || socks.port > std::numeric_limits<quint16>::max() || socks.username.isEmpty()
            || socks.password.isEmpty() || xrayConfiguration.size() > maxXrayProfileSize) {
            startRejected(ErrorCode::AppSplitIncludeUnsupportedProfile);
            return;
        }
        auto reply = transport->include.replica->prepareXray(applications, static_cast<quint16>(socks.port),
                                                             socks.username, socks.password, owner, recovering);
        watch(reply, [this, host = std::move(profile.peerHost)](auto result) {
            if (receiveGeneration(result)) {
                resolveXrayPeer(host);
            }
        });
    }

    void resolveXrayPeer(const QString &host)
    {
        peerAddress = QHostAddress(host);
        if (!peerAddress.isNull()) {
            startXrayLease();
            return;
        }
        hostLookup = QHostInfo::lookupHost(host, &callbacks, [this](const QHostInfo &result) {
            if (hostLookup != result.lookupId()) {
                return;
            }
            hostLookup = -1;
            const auto addresses = result.addresses();
            const auto address = std::find_if(addresses.cbegin(), addresses.cend(), usablePeerAddress);
            if (address == addresses.cend()) {
                guardError(ErrorCode::AppSplitIncludeUnsupportedProfile);
                return;
            }
            peerAddress = *address;
            startXrayLease();
        });
    }

    void startXrayLease()
    {
        if (!transport->xray.ready()) {
            loseTransport();
            return;
        }
        auto reply = transport->xray.replica->xrayStartOwned(QString::fromUtf8(std::exchange(xrayConfiguration, {})));
        watch(reply, [this](auto token) {
            if (stopRequested) {
                stopOwned();
            } else if (!transport->include.ready()) {
                loseTransport();
            } else if (token && *token != 0) {
                attachXray(*token);
            } else {
                guardError(ErrorCode::XrayExecutableCrashed);
            }
        });
    }

    void attachXray(qint64 token)
    {
        auto reply = transport->include.replica->attachXray(generation, token, static_cast<quint16>(socks.port),
                                                            socks.username, socks.password, peerAddress);
        socks = {};
        watch(reply, [this](auto attached) {
            if (stopRequested) {
                stopOwned();
            } else if (attached && *attached) {
                checkStatus();
            } else {
                guardError(ErrorCode::AppSplitIncludeUnavailable);
            }
        });
    }

    void stopOwned()
    {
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
        watch(transport->include.replica->stop(owner), [this](auto stopped) {
            if (stopped && *stopped) {
                finish();
            } else if (!transport->include.ready()) {
                loseTransport();
            } else if (stopRetries < stopRetryLimit) {
                ++stopRetries;
                reconnectTimer.start();
            } else {
                guardError(ErrorCode::AmneziaServiceConnectionFailed);
            }
        });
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

WindowsAppIncludeProtocol::~WindowsAppIncludeProtocol() = default;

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
    if (!session.open(windowsinclude::pipeName, runningServicePid())) {
        return false;
    }
    auto answer = session.replica->isAvailable();
    return answer.waitForFinished(connectionTimeout) && answer.error() == QRemoteObjectPendingCall::NoError
            && answer.returnValue();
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

    m_session->instanceId = m_session->openTransport(usesXray);
    if (m_session->stopRequested) {
        m_session->stopOwned();
        return ErrorCode::NoError;
    }
    if (m_session->instanceId == 0) {
        return ErrorCode::AmneziaServiceConnectionFailed;
    }

    setConnectionState(Vpn::Connecting);
    if (m_session->stopRequested) {
        return ErrorCode::NoError;
    }
    if (m_session->owner.isEmpty()) {
        m_session->owner = QUuid::createUuid().toRfc4122();
    }
    if (xray) {
        m_session->prepareXray(m_applications, std::move(*xray));
    } else {
        m_session->startAwg(m_applications, *awg);
    }
    return ErrorCode::NoError;
}

void WindowsAppIncludeProtocol::stop()
{
    if (isDisconnected()) {
        return;
    }
    m_session->stopRequested = true;
    m_session->stopRetries = 0;
    setConnectionState(Vpn::Disconnecting);
    m_session->stopOwned();
}
