#include "windowsAppIncludeProtocol.h"

#include "core/models/protocols/xrayProtocolConfig.h"
#include "core/utils/constants/configKeys.h"
#include "core/utils/constants/protocolConstants.h"
#include "core/utils/serialization/serialization.h"
#include "ipc.h"
#include "rep_ipc_interface_replica.h"
#include "rep_windows_app_include_interface_replica.h"

#include <QHostInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLocalSocket>
#include <QRegularExpression>
#include <QTimer>
#include <QUrl>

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
    constexpr int requestTimeout = 15000;
    constexpr int maxXrayProfileSize = 1024 * 1024;
    constexpr auto includePipe = "amnezia-windows-app-include-v1"_L1;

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
            if (expectedPid == 0) {
                return false;
            }
            socket.connectToServer(name);
            if (socket.state() != QLocalSocket::ConnectedState && !socket.waitForConnected(connectionTimeout)) {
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
            return replica && replica->waitForSource(connectionTimeout) && ready();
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

struct WindowsAppIncludeProtocol::Session
{
    enum RemoteState {
        Idle,
        Guarded,
        Starting,
        Active,
        Recovering
    };

    explicit Session(WindowsAppIncludeProtocol &protocol) : protocol(protocol)
    {
    }

    ~Session()
    {
        if (hostLookup >= 0) {
            QHostInfo::abortHostLookup(hostLookup);
        }
    }

    WindowsAppIncludeProtocol &protocol;
    ServicePipe<WindowsAppIncludeInterfaceReplica> include;
    ServicePipe<IpcInterfaceReplica> xray;
    QByteArray xrayConfiguration;
    InboundCredentials socks {};
    QHostAddress peerAddress;
    quint64 generation = 0;
    int hostLookup = -1;
    bool opening = false;
    bool pending = false;
    bool startMayHaveReachedService = false;
    bool stopRequested = false;
    ErrorCode reportedError = ErrorCode::NoError;
    QObject callbacks;

    template<typename Result, typename Callback> void watch(QRemoteObjectPendingReply<Result> reply, Callback completed)
    {
        Q_ASSERT(!pending);
        pending = true;
        auto *watcher = new QRemoteObjectPendingCallWatcher(reply, &callbacks);
        QObject::connect(watcher, &QRemoteObjectPendingCallWatcher::finished, &callbacks,
                         [this, completed](auto *finished) {
                             pending = false;
                             std::optional<Result> result;
                             if (finished->error() == QRemoteObjectPendingCall::NoError) {
                                 result = QRemoteObjectPendingReply<Result>(*finished).returnValue();
                             }
                             finished->deleteLater();
                             completed(result);
                         });
        QTimer::singleShot(requestTimeout, watcher, [this, watcher] {
            if (!watcher->isFinished()) {
                guardError(ErrorCode::AmneziaServiceConnectionFailed);
            }
        });
    }

    void finish()
    {
        generation = 0;
        startMayHaveReachedService = false;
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

    void updateState(quint64 owner, int state)
    {
        if (generation == 0 || owner != generation || stopRequested) {
            return;
        }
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

    void observe()
    {
        QObject::connect(include.replica.get(), &WindowsAppIncludeInterfaceReplica::stateChanged, &callbacks,
                         [this](quint64 owner, int state) { updateState(owner, state); });
        QObject::connect(&include.socket, &QLocalSocket::disconnected, &callbacks, [this] {
            if (startMayHaveReachedService || generation != 0) {
                guardError(ErrorCode::AmneziaServiceConnectionFailed);
            }
        });
    }

    bool receiveGeneration(std::optional<quint64> result, ErrorCode rejected)
    {
        if (!result) {
            guardError(ErrorCode::AmneziaServiceConnectionFailed);
            return false;
        }
        generation = *result;
        startMayHaveReachedService = false;
        if (generation == 0) {
            reject(rejected);
            return false;
        }
        if (stopRequested) {
            stopOwned();
            return false;
        }
        return true;
    }

    void checkStatus()
    {
        if (!include.ready()) {
            guardError(ErrorCode::AmneziaServiceConnectionFailed);
            return;
        }
        watch(include.replica->status(generation), [this](auto state) {
            if (stopRequested) {
                stopOwned();
            } else if (state) {
                updateState(generation, *state);
            } else {
                guardError(ErrorCode::AmneziaServiceConnectionFailed);
            }
        });
    }

    void startAwg(const QStringList &applications, const QJsonObject &configuration)
    {
        startMayHaveReachedService = true;
        watch(include.replica->startAwg(applications, configuration), [this](auto result) {
            if (!result) {
                guardError(ErrorCode::AmneziaServiceConnectionFailed);
                return;
            }
            if (receiveGeneration(result->generation(), static_cast<ErrorCode>(result->error()))) {
                checkStatus();
            }
        });
    }

    void prepareXray(const QStringList &applications, XrayProfile profile)
    {
        if (!include.ready() || !xray.ready()) {
            reject(ErrorCode::AmneziaServiceConnectionFailed);
            return;
        }
        try {
            socks = EnsureInboundAuth(profile.configuration);
        } catch (const std::exception &) {
            reject(ErrorCode::XrayExecutableCrashed);
            return;
        }
        xrayConfiguration = QJsonDocument(profile.configuration).toJson(QJsonDocument::Compact);
        if (socks.port < 1 || socks.port > std::numeric_limits<quint16>::max() || socks.username.isEmpty()
            || socks.password.isEmpty() || xrayConfiguration.size() > maxXrayProfileSize) {
            reject(ErrorCode::AppSplitIncludeUnsupportedProfile);
            return;
        }
        startMayHaveReachedService = true;
        auto reply = include.replica->prepareXray(applications, static_cast<quint16>(socks.port), socks.username,
                                                  socks.password);
        watch(reply, [this, host = std::move(profile.peerHost)](auto result) {
            if (!result) {
                guardError(ErrorCode::AmneziaServiceConnectionFailed);
            } else if (receiveGeneration(result->generation(), static_cast<ErrorCode>(result->error()))) {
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
            if (hostLookup < 0) {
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
        if (!xray.ready()) {
            guardError(ErrorCode::AmneziaServiceConnectionFailed);
            return;
        }
        watch(xray.replica->xrayStartOwned(QString::fromUtf8(std::exchange(xrayConfiguration, {}))), [this](auto token) {
            if (stopRequested) {
                stopOwned();
            } else if (token && *token != 0 && include.ready()) {
                attachXray(*token);
            } else {
                guardError(ErrorCode::XrayExecutableCrashed);
            }
        });
    }

    void attachXray(qint64 token)
    {
        auto reply = include.replica->attachXray(generation, token, static_cast<quint16>(socks.port), socks.username,
                                                 socks.password, peerAddress);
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
        if (hostLookup >= 0) {
            QHostInfo::abortHostLookup(std::exchange(hostLookup, -1));
        }
        if (generation == 0 && !startMayHaveReachedService) {
            finish();
            return;
        }
        if (generation == 0 || !include.ready()) {
            guardError(ErrorCode::AmneziaServiceConnectionFailed);
            return;
        }
        watch(include.replica->stop(generation), [this](auto stopped) {
            if (stopped && *stopped) {
                finish();
            } else {
                guardError(ErrorCode::AmneziaServiceConnectionFailed);
            }
        });
    }
};

WindowsAppIncludeProtocol::WindowsAppIncludeProtocol(const QJsonObject &configuration, DockerContainer container,
                                                     const QStringList &applications)
    : VpnProtocol(configuration),
      m_container(container),
      m_applications(applications),
      m_session(std::make_unique<Session>(*this))
{
}

WindowsAppIncludeProtocol::~WindowsAppIncludeProtocol() = default;

bool WindowsAppIncludeProtocol::isAvailable()
{
    ServicePipe<WindowsAppIncludeInterfaceReplica> session;
    if (!session.open(includePipe, runningServicePid())) {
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
    auto profile = usesXray ? xrayProfile(m_rawConfig) : std::nullopt;
    if (usesXray && !profile) {
        return ErrorCode::AppSplitIncludeUnsupportedProfile;
    }

    m_session->opening = true;
    const auto pid = runningServicePid();
    const bool ready =
            m_session->include.open(includePipe, pid) && (!usesXray || m_session->xray.open(getIpcServiceUrl(), pid));
    m_session->opening = false;
    if (m_session->stopRequested) {
        m_session->stopOwned();
        return ErrorCode::NoError;
    }
    if (!ready) {
        return ErrorCode::AmneziaServiceConnectionFailed;
    }

    m_session->observe();
    setConnectionState(Vpn::Connecting);
    if (m_session->stopRequested) {
        return ErrorCode::NoError;
    }
    if (usesXray) {
        m_session->prepareXray(m_applications, std::move(*profile));
    } else {
        m_session->startAwg(m_applications, m_rawConfig);
    }
    return ErrorCode::NoError;
}

void WindowsAppIncludeProtocol::stop()
{
    if (isDisconnected()) {
        return;
    }
    m_session->stopRequested = true;
    setConnectionState(Vpn::Disconnecting);
    m_session->stopOwned();
}
