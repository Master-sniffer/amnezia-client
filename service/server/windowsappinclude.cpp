#include "platforms/windows/windowsAppIncludeRoute.h"
#include <windows.h>

#include "windows_app_include_ipc.h"
#include "windowsappinclude.h"
#include "xray.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDeadlineTimer>
#include <QDir>
#include <QHostInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QNetworkInterface>
#include <QRandomGenerator>
#include <QTcpSocket>
#include <QtConcurrentRun>
#include <array>
#include <utility>
#include <vector>

#ifndef AMNEZIA_INCLUDE_BOX_SHA256
    #define AMNEZIA_INCLUDE_BOX_SHA256 ""
#endif

namespace
{
    using windowsinclude::socketAddress;
    using windowsinclude::uplinkName;

    const QString adapterName = QStringLiteral("AmneziaAppInclude");
    const QHostAddress primaryIpv4(QStringLiteral("198.18.12.1"));
    const QHostAddress primaryIpv6(QStringLiteral("fd79:11e9:6ada::2"));
    const QHostAddress reservedIpv4(QStringLiteral("198.18.0.1"));
    const QHostAddress reservedIpv6(QStringLiteral("fd79:11e9:6ada::1"));
    constexpr int startupIntervalMs = 200;
    constexpr int startupCheckCount = 90000 / startupIntervalMs;
    constexpr int recoveryIntervalMs = 4000;
    constexpr int driverInstallTimeoutMs = 90000;
    constexpr int awgLookupTimeoutMs = 15000;
    constexpr int peerCheckIntervalMs = 75000;
    constexpr QByteArrayView boxReadyNotice("amnezia-include-ready-v3\n");
    constexpr auto wintunHash = AMNEZIA_INCLUDE_WINTUN_SHA256;
    constexpr auto driverHash = AMNEZIA_INCLUDE_DRIVER_SHA256;
    constexpr auto driverInfHash = AMNEZIA_INCLUDE_DRIVER_INF_SHA256;
    constexpr auto driverCatalogHash = AMNEZIA_INCLUDE_DRIVER_CATALOG_SHA256;

    struct FileHandle
    {
        HANDLE value = INVALID_HANDLE_VALUE;

        FileHandle() = default;
        FileHandle(const FileHandle &) = delete;
        FileHandle &operator=(const FileHandle &) = delete;
        ~FileHandle()
        {
            reset();
        }

        void reset()
        {
            if (value != INVALID_HANDLE_VALUE) {
                CloseHandle(value);
                value = INVALID_HANDLE_VALUE;
            }
        }

        bool openVerified(const QString &path, QByteArrayView digest)
        {
            reset();
            if (digest.size() != 64) {
                return false;
            }
            const auto nativePath = QDir::toNativeSeparators(path);
            value = CreateFileW(reinterpret_cast<LPCWSTR>(nativePath.utf16()), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
            if (value == INVALID_HANDLE_VALUE) {
                return false;
            }
            BY_HANDLE_FILE_INFORMATION info {};
            if (!GetFileInformationByHandle(value, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
                || info.nFileSizeHigh || info.nFileSizeLow > 128 * 1024 * 1024) {
                reset();
                return false;
            }
            QCryptographicHash hash(QCryptographicHash::Sha256);
            QByteArray chunk(64 * 1024, Qt::Uninitialized);
            DWORD size = 0;
            do {
                if (!ReadFile(value, chunk.data(), static_cast<DWORD>(chunk.size()), &size, nullptr)) {
                    reset();
                    return false;
                }
                hash.addData(QByteArrayView(chunk.constData(), size));
            } while (size != 0);
            if (hash.result().toHex() != digest) {
                reset();
                return false;
            }
            return true;
        }
    };

    QString boxPath()
    {
        return QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral("amnezia-include-box.exe"));
    }

    QString wintunPath()
    {
        return QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral("wintun.dll"));
    }

    bool openRuntimeFiles(FileHandle &box, FileHandle &wintun)
    {
        return box.openVerified(boxPath(), AMNEZIA_INCLUDE_BOX_SHA256) && wintun.openVerified(wintunPath(), wintunHash);
    }

    bool bundledDriverAvailable(const QDir &systemDirectory, bool install)
    {
        const QDir bundle(QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral("proton-wfp-callout")));
        const auto infPath = bundle.filePath(QStringLiteral("ProtonVPN.CalloutDriver.inf"));
        FileHandle inf;
        FileHandle catalog;
        FileHandle driver;
        if (!inf.openVerified(infPath, driverInfHash)
            || !catalog.openVerified(bundle.filePath(QStringLiteral("protonvpn.calloutdriver.cat")), driverCatalogHash)
            || !driver.openVerified(bundle.filePath(QStringLiteral("ProtonVPN.CalloutDriver.sys")), driverHash)) {
            return false;
        }
        if (!install) {
            return true;
        }
        QProcess pnputil;
        pnputil.setStandardOutputFile(QProcess::nullDevice());
        pnputil.setStandardErrorFile(QProcess::nullDevice());
        pnputil.start(systemDirectory.filePath(QStringLiteral("pnputil.exe")),
                      { QStringLiteral("/add-driver"), QDir::toNativeSeparators(infPath), QStringLiteral("/install") });
        if (!pnputil.waitForFinished(driverInstallTimeoutMs)) {
            qWarning() << "Application include driver installation did not complete" << pnputil.error();
            pnputil.kill();
            pnputil.waitForFinished(1000);
            return false;
        }
        if (pnputil.exitStatus() != QProcess::NormalExit || pnputil.exitCode() != 0) {
            qWarning() << "Application include driver installation failed" << pnputil.exitCode();
            return false;
        }
        return true;
    }

    bool driverAvailable(bool start)
    {
        wchar_t systemPath[MAX_PATH] {};
        const auto size = GetSystemDirectoryW(systemPath, MAX_PATH);
        if (size == 0 || size >= MAX_PATH) {
            return false;
        }
        const QDir systemDirectory(QString::fromWCharArray(systemPath, size));
        const SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (!manager) {
            return false;
        }
        const auto access = SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG | (start ? SERVICE_START : 0);
        SC_HANDLE service = OpenServiceW(manager, L"ProtonVPNCallout", access);
        if (!service && GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST) {
            const bool available = bundledDriverAvailable(systemDirectory, start);
            if (!start || !available) {
                CloseServiceHandle(manager);
                return available;
            }
            service = OpenServiceW(manager, L"ProtonVPNCallout", access);
        }
        bool available = false;
        if (service) {
            SERVICE_STATUS status {};
            alignas(QUERY_SERVICE_CONFIGW) std::array<char, 8192> configuration {};
            auto *query = reinterpret_cast<QUERY_SERVICE_CONFIGW *>(configuration.data());
            DWORD required = 0;
            const auto path = systemDirectory.filePath(QStringLiteral("drivers/ProtonVPN.CalloutDriver.sys"));
            const bool configured =
                    QueryServiceConfigW(service, query, static_cast<DWORD>(configuration.size()), &required);
            const auto image = configured ? QDir::fromNativeSeparators(QString::fromWCharArray(query->lpBinaryPathName))
                                          : QString();
            const bool systemDriver = image.compare(path, Qt::CaseInsensitive) == 0
                    || image.compare(QStringLiteral("/SystemRoot/System32/drivers/ProtonVPN.CalloutDriver.sys"),
                                     Qt::CaseInsensitive)
                            == 0
                    || image.compare(QStringLiteral("System32/drivers/ProtonVPN.CalloutDriver.sys"), Qt::CaseInsensitive)
                            == 0;
            FileHandle driver;
            available = systemDriver && driver.openVerified(path, driverHash) && QueryServiceStatus(service, &status)
                    && status.dwServiceType == SERVICE_KERNEL_DRIVER;
            if (!available && start) {
                qWarning("Application include driver validation failed");
            } else if (start && status.dwCurrentState == SERVICE_STOPPED) {
                const auto error = StartServiceW(service, 0, nullptr) ? ERROR_SUCCESS : GetLastError();
                available = error == ERROR_SUCCESS || error == ERROR_SERVICE_ALREADY_RUNNING;
                if (!available) {
                    qWarning() << "Application include driver start failed" << error;
                }
            }
            if (available && start) {
                available = QueryServiceStatus(service, &status) && status.dwCurrentState == SERVICE_RUNNING;
            }
            CloseServiceHandle(service);
        } else if (start) {
            const auto error = GetLastError();
            qWarning() << "Application include could not open the driver service" << error;
        }
        CloseServiceHandle(manager);
        return available;
    }

    bool adapterAddressesAvailable()
    {
        for (const auto &adapter : QNetworkInterface::allInterfaces()) {
            if (adapter.humanReadableName() == adapterName) {
                return false;
            }
            for (const auto &address : adapter.addressEntries()) {
                if (address.ip() == primaryIpv4 || address.ip() == primaryIpv6 || address.ip() == reservedIpv4
                    || address.ip() == reservedIpv6) {
                    return false;
                }
            }
        }
        return true;
    }

    enum class AddressMode {
        Prepare,
        Check
    };

    bool tunnelAddressesReady(NET_LUID luid, bool ipv6, AddressMode mode)
    {
        const auto check = [luid, mode](const QHostAddress &address, bool reserved) {
            MIB_UNICASTIPADDRESS_ROW row {};
            InitializeUnicastIpAddressEntry(&row);
            row.InterfaceLuid = luid;
            row.Address = socketAddress(address);
            if (GetUnicastIpAddressEntry(&row) != NO_ERROR || row.DadState != IpDadStatePreferred) {
                return false;
            }
            if (row.SkipAsSource == reserved) {
                return true;
            }
            if (mode == AddressMode::Check) {
                return false;
            }
            row.SkipAsSource = reserved;
            return SetUnicastIpAddressEntry(&row) == NO_ERROR;
        };
        return check(reservedIpv4, true) && check(primaryIpv4, false)
                && (!ipv6 || (check(reservedIpv6, true) && check(primaryIpv6, false)));
    }

    QJsonObject withApplicationOwners(QJsonObject config, const QStringList &applications, bool tunnelIpv6)
    {
        QJsonArray sources { primaryIpv4.toString() };
        if (tunnelIpv6) {
            sources.append(primaryIpv6.toString());
        }
        auto tunnel = config.value(QStringLiteral("inbounds")).toArray().first().toObject();
        tunnel.insert(QStringLiteral("windows_owner_sources"), sources);
        config.insert(QStringLiteral("inbounds"), QJsonArray { tunnel });

        auto route = config.value(QStringLiteral("route")).toObject();
        auto rules = route.value(QStringLiteral("rules")).toArray();
        rules.append(QJsonObject { { "inbound", QJsonArray { tunnel.value(QStringLiteral("tag")) } },
                                   { "process_path", QJsonArray::fromStringList(applications) },
                                   { "action", "route" },
                                   { "outbound", "vpn" } });
        rules.append(QJsonObject { { "inbound", QJsonArray { tunnel.value(QStringLiteral("tag")) } },
                                   { "process_path_regex", QJsonArray { QStringLiteral(R"(^\\device\\.+)") } },
                                   { "action", "route" },
                                   { "outbound", "direct" } });
        route.insert(QStringLiteral("rules"), rules);
        route.insert(QStringLiteral("final"), QStringLiteral("vpn"));
        config.insert(QStringLiteral("route"), route);
        return config;
    }

    bool authenticatesLocally(const WindowsAppInclude::XrayProxy &proxy)
    {
        QTcpSocket socket;
        socket.connectToHost(QHostAddress::LocalHost, proxy.port);
        if (!socket.waitForConnected(500)) {
            return false;
        }
        const auto exchange = [&socket](QByteArrayView request, QByteArrayView expected) {
            if (socket.write(request.data(), request.size()) != request.size() || !socket.waitForBytesWritten(500)) {
                return false;
            }
            const QDeadlineTimer deadline(500);
            while (socket.bytesAvailable() < expected.size()) {
                const auto remaining = deadline.remainingTime();
                if (remaining <= 0 || !socket.waitForReadyRead(static_cast<int>(remaining))) {
                    return false;
                }
            }
            return socket.read(expected.size()) == expected;
        };
        if (!exchange(QByteArrayView("\x05\x01\x02", 3), QByteArrayView("\x05\x02", 2))) {
            return false;
        }
        const auto user = proxy.username.toUtf8();
        const auto password = proxy.password.toUtf8();
        QByteArray auth(1, '\x01');
        auth.append(static_cast<char>(user.size()));
        auth.append(user);
        auth.append(static_cast<char>(password.size()));
        auth.append(password);
        return exchange(auth, QByteArrayView("\x01\x00", 2));
    }

    QJsonObject boxConfig(const QString &uplink, bool tunnelIpv6)
    {
        constexpr int captureMtu = 1376;
        QJsonArray addresses { QStringLiteral("198.18.12.1/30"), QStringLiteral("198.18.0.1/32") };
        QJsonArray selectedSources { QStringLiteral("198.18.0.1/32") };
        if (tunnelIpv6) {
            addresses.append(QStringLiteral("fd79:11e9:6ada::2/126"));
            addresses.append(QStringLiteral("fd79:11e9:6ada::1/128"));
            selectedSources.append(QStringLiteral("fd79:11e9:6ada::1/128"));
        }
        const QJsonObject tunnel {
            { "type", "tun" },       { "tag", "include-capture" },   { "interface_name", adapterName },
            { "mtu", captureMtu },   { "stack", "gvisor" },          { "address", addresses },
            { "auto_route", false }, { "disable_dns_hijack", true }, { "endpoint_dependent_udp", true }
        };
        const QJsonObject direct { { "type", "direct" }, { "tag", "direct" }, { "bind_interface", uplink } };
        const QJsonObject selected { { "inbound", QJsonArray { QStringLiteral("include-capture") } },
                                     { "source_ip_cidr", selectedSources },
                                     { "action", "route" },
                                     { "outbound", "vpn" } };
        return { { "log", QJsonObject { { "disabled", true } } },
                 { "inbounds", QJsonArray { tunnel } },
                 { "outbounds", QJsonArray { direct } },
                 { "route", QJsonObject { { "rules", QJsonArray { selected } }, { "final", "direct" } } } };
    }
}

struct WindowsAppInclude::NetworkState
{
    FileHandle box;
    FileHandle wintun;
    std::vector<MIB_IPFORWARD_ROW2> routes;
    HANDLE boxJob = nullptr;

    ~NetworkState()
    {
        closeBoxJob();
    }

    void closeBoxJob()
    {
        if (boxJob) {
            CloseHandle(boxJob);
            boxJob = nullptr;
        }
    }

    bool ownBox(DWORD processId)
    {
        closeBoxJob();
        boxJob = CreateJobObjectW(nullptr, nullptr);
        if (!boxJob) {
            return false;
        }
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits {};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (!SetInformationJobObject(boxJob, JobObjectExtendedLimitInformation, &limits, sizeof(limits))) {
            closeBoxJob();
            return false;
        }
        const HANDLE process = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, false, processId);
        const bool assigned = process && AssignProcessToJobObject(boxJob, process);
        if (process) {
            CloseHandle(process);
        }
        if (!assigned) {
            closeBoxJob();
        }
        return assigned;
    }

    bool addRoute(NET_LUID adapter, const QHostAddress &destination, UINT8 prefix, const QHostAddress &nextHop,
                  ULONG metric)
    {
        MIB_IPFORWARD_ROW2 route {};
        InitializeIpForwardEntry(&route);
        route.InterfaceLuid = adapter;
        route.DestinationPrefix.Prefix = socketAddress(destination);
        route.DestinationPrefix.PrefixLength = prefix;
        route.NextHop = socketAddress(nextHop);
        route.Protocol = static_cast<NL_ROUTE_PROTOCOL>(MIB_IPPROTO_NETMGMT);
        route.Metric = metric;
        if (CreateIpForwardEntry2(&route) != NO_ERROR) {
            return false;
        }
        routes.push_back(route);
        return true;
    }

    bool ensureTunnelRoutes(bool ipv6) const
    {
        if (routes.size() != (ipv6 ? 4u : 2u)) {
            return false;
        }
        const auto luid = routes.front().InterfaceLuid;
        MIB_IF_ROW2 adapter {};
        adapter.InterfaceLuid = luid;
        if (GetIfEntry2(&adapter) != NO_ERROR || adapter.OperStatus != IfOperStatusUp
            || QString::fromWCharArray(adapter.Alias) != adapterName
            || !tunnelAddressesReady(luid, ipv6, AddressMode::Check)) {
            return false;
        }
        for (const auto &owned : routes) {
            MIB_IPFORWARD_ROW2 current = owned;
            if (owned.InterfaceLuid.Value != luid.Value) {
                return false;
            }
            auto status = GetIpForwardEntry2(&current);
            if (status == ERROR_NOT_FOUND || status == ERROR_FILE_NOT_FOUND) {
                if (CreateIpForwardEntry2(&owned) != NO_ERROR) {
                    return false;
                }
                current = owned;
                status = GetIpForwardEntry2(&current);
            }
            if (status != NO_ERROR || current.Metric != owned.Metric || current.Protocol != owned.Protocol) {
                return false;
            }
        }
        return true;
    }

    bool removeRoutes()
    {
        std::erase_if(routes, [](const auto &owned) {
            MIB_IPFORWARD_ROW2 current = owned;
            const auto status = GetIpForwardEntry2(&current);
            if (status == ERROR_NOT_FOUND || status == ERROR_FILE_NOT_FOUND) {
                return true;
            }
            if (status != NO_ERROR) {
                return false;
            }
            if (current.Metric != owned.Metric || current.Protocol != owned.Protocol) {
                return true;
            }
            const auto removed = DeleteIpForwardEntry2(&current);
            return removed == NO_ERROR || removed == ERROR_NOT_FOUND;
        });
        return routes.empty();
    }
};

WindowsAppInclude::WindowsAppInclude(QObject *parent)
    : QObject(parent),
      m_generation(QRandomGenerator::system()->generate64() | 1),
      m_filters(std::make_unique<WindowsAppIncludeFilters>()),
      m_network(std::make_unique<NetworkState>())
{
    m_box.setStandardErrorFile(QProcess::nullDevice());
    m_startupTimer.setInterval(startupIntervalMs);
    m_recoveryTimer.setInterval(recoveryIntervalMs);
    m_recoveryTimer.setSingleShot(true);
    connect(&m_peerCheckTimer, &QTimer::timeout, this, &WindowsAppInclude::checkPeerDomain);
    m_awgLookupTimer.setInterval(awgLookupTimeoutMs);
    m_awgLookupTimer.setSingleShot(true);
    connect(&m_startupTimer, &QTimer::timeout, this, &WindowsAppInclude::checkStartup);
    connect(&m_recoveryTimer, &QTimer::timeout, this, [this] {
        if (m_stopping) {
            stop(m_owner);
        } else {
            retryBox();
        }
    });
    connect(&m_awgLookupTimer, &QTimer::timeout, this, [this] { applyAwgPeer({}); });
    connect(&m_driverCheck, &QFutureWatcher<bool>::finished, this, &WindowsAppInclude::driverCheckFinished);
    connect(&m_box, &QProcess::started, this, &WindowsAppInclude::startBoxInput);
    connect(&m_box, &QProcess::readyReadStandardOutput, this, [this] {
        const auto output = m_box.readAllStandardOutput();
        if (m_state == State::Starting) {
            m_boxNotice.append(output);
            if (!boxReadyNotice.startsWith(m_boxNotice)) {
                enterRecovery();
            }
        }
    });
    connect(&m_box, &QProcess::finished, this, [this] { enterRecovery(); });
    connect(&m_box, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) {
            enterRecovery();
        }
    });
}

WindowsAppInclude::~WindowsAppInclude()
{
    m_state = State::Recovering;
    clearDataplane();
}

bool WindowsAppInclude::verifyInstallation()
{
    FileHandle box;
    FileHandle wintun;
    return openRuntimeFiles(box, wintun) && bundledDriverAvailable(QDir(), false);
}

bool WindowsAppInclude::isAvailable()
{
    FileHandle box;
    FileHandle wintun;
    return openRuntimeFiles(box, wintun) && driverAvailable(false) && m_filters->prepareEngine();
}

std::optional<bool> WindowsAppInclude::ownsSession(const QByteArray &owner, quint64 &generation) const
{
    generation = 0;
    if (owner.size() != 16) {
        return false;
    }
    if (m_state == State::Idle) {
        return WindowsAppIncludeFilters::ownsCatalog(owner);
    }
    if (m_owner != owner) {
        return false;
    }
    if (!m_preparing && !m_stopping) {
        generation = m_generation;
    }
    return true;
}

bool WindowsAppInclude::canPrepare(const QByteArray &owner) const
{
    return owner.size() == 16
            && (m_state == State::Idle || (m_state == State::Guarded && m_preparing && m_owner == owner));
}

void WindowsAppInclude::claimGuard(const QByteArray &owner)
{
    if (m_state == State::Idle) {
        m_generation += 2;
        m_owner = owner;
        setState(State::Guarded);
    }
}

quint64 WindowsAppInclude::guardApplications(const QStringList &absoluteExePaths, const QByteArray &owner)
{
    if (!canPrepare(owner)
        || !m_filters->arm(absoluteExePaths, reservedIpv4, reservedIpv6, owner, WindowsAppIncludeFilters::Claim::Prepare)) {
        qWarning("Application include could not prepare the application guard");
        return 0;
    }
    m_preparing = true;
    claimGuard(owner);
    return m_generation;
}

bool WindowsAppInclude::cancelPreparation(const QByteArray &owner)
{
    if (owner.size() != 16) {
        return false;
    }
    if (m_state == State::Idle) {
        return WindowsAppIncludeFilters::removeOwnedCatalog(owner, true);
    }
    return owner == m_owner && (!m_preparing || stop(owner));
}

quint64 WindowsAppInclude::begin(const QStringList &absoluteExePaths, const QByteArray &owner, bool recovering)
{
    if (!canPrepare(owner) || absoluteExePaths.isEmpty()
        || absoluteExePaths.size() > windowsinclude::maxApplicationCount) {
        qWarning("Application include could not start a new session");
        return 0;
    }
    if (!adapterAddressesAvailable()) {
        qWarning("Application include tunnel adapter or addresses are in use");
        return 0;
    }
    auto network = std::make_unique<NetworkState>();
    if (!openRuntimeFiles(network->box, network->wintun) || !driverAvailable(false)) {
        qWarning("Application include could not load its networking components");
        return 0;
    }
    if (!m_filters->arm(absoluteExePaths, reservedIpv4, reservedIpv6, owner,
                        recovering ? WindowsAppIncludeFilters::Claim::Recover : WindowsAppIncludeFilters::Claim::Start)) {
        qWarning("Application include could not arm the application guard");
        return 0;
    }
    m_network = std::move(network);
    m_preparing = false;
    claimGuard(owner);
    return m_generation;
}

bool WindowsAppInclude::canRenewXray(const QStringList &absoluteExePaths, const QByteArray &owner) const
{
    return !m_stopping && m_xrayReserved && owner == m_owner && absoluteExePaths == m_xrayApplications
            && (m_state == State::Recovering || m_state == State::Guarded);
}

quint64 WindowsAppInclude::prepareXray(const QStringList &absoluteExePaths, quint16 port, const QString &username,
                                       const QString &password, const QByteArray &owner, bool recovering)
{
    auto &xray = Xray::getInstance();
    if (recovering && canRenewXray(absoluteExePaths, owner)) {
        if (!clearBox() || !xray.reserveForAppInclude(port, username, password, true)) {
            return 0;
        }
        m_recoveryTimer.stop();
        m_boxConfiguration = {};
        m_xrayOwnerToken = 0;
        m_generation += 2;
        setState(State::Guarded);
        return m_generation;
    }
    if (!canPrepare(owner) || !xray.reserveForAppInclude(port, username, password)) {
        return 0;
    }
    const auto generation = begin(absoluteExePaths, owner, recovering);
    if (generation == 0) {
        xray.releaseAppInclude();
    } else {
        m_xrayReserved = true;
        m_xrayApplications = absoluteExePaths;
    }
    return generation;
}

bool WindowsAppInclude::startAwg(quint64 generation, windowsinclude::AwgProfile profile)
{
    if (generation == 0 || generation != m_generation || m_state != State::Guarded || m_awgProfile) {
        return false;
    }
    m_awgProfile = std::move(profile);
    resolveAwgPeer();
    return true;
}

void WindowsAppInclude::resolveAwgPeer()
{
    const QHostAddress address(m_awgProfile->serverHost);
    if (!address.isNull()) {
        applyAwgPeer({ address });
        return;
    }
    m_awgLookupId = QHostInfo::lookupHost(
            m_awgProfile->serverHost, this, [this, generation = m_generation](const QHostInfo &result) {
                if (generation == m_generation && result.lookupId() == m_awgLookupId) {
                    m_awgLookupId = -1;
                    applyAwgPeer(result.error() == QHostInfo::NoError ? result.addresses() : QList<QHostAddress> {});
                }
            });
    m_awgLookupTimer.start();
}

void WindowsAppInclude::cancelAwgLookup()
{
    m_awgLookupTimer.stop();
    if (m_awgLookupId >= 0) {
        QHostInfo::abortHostLookup(std::exchange(m_awgLookupId, -1));
    }
}

void WindowsAppInclude::applyAwgPeer(const QList<QHostAddress> &addresses)
{
    cancelAwgLookup();
    if (!m_awgProfile || (m_state != State::Guarded && m_state != State::Recovering)) {
        return;
    }
    QHostAddress serverAddress;
    QString uplink;
    for (const auto &candidate : addresses) {
        const auto usable = windowsinclude::selectAwgPeerAddress({ candidate });
        if (usable.isNull()) {
            continue;
        }
        auto physical = uplinkName(usable);
        if (!physical.isEmpty() && physical != adapterName) {
            serverAddress = usable;
            uplink = std::move(physical);
            break;
        }
    }
    if (serverAddress.isNull()) {
        if (m_state == State::Guarded) {
            qWarning("Application include has no routable AWG peer address");
        }
        setState(State::Recovering);
        m_recoveryTimer.start();
        return;
    }
    auto profile = *m_awgProfile;
    profile.peer.insert(QStringLiteral("address"), serverAddress.toString());
    profile.endpoint.insert(QStringLiteral("peers"), QJsonArray { profile.peer });
    profile.endpoint.insert(QStringLiteral("bind_interface"), uplink);
    auto config = boxConfig(uplink, profile.usesTunnelIpv6);
    config.insert(QStringLiteral("endpoints"), QJsonArray { profile.endpoint });
    setState(State::Guarded);
    if (!startBox(m_generation, std::move(config), serverAddress, uplink, profile.usesTunnelIpv6)) {
        enterRecovery();
    }
}

bool WindowsAppInclude::startXray(quint64 generation, const XrayProxy &proxy)
{
    if (generation == 0 || generation != m_generation || m_state != State::Guarded || !m_xrayReserved) {
        return false;
    }
    const auto uplink = uplinkName(proxy.serverAddress);
    if (uplink.isEmpty() || uplink == adapterName
        || !Xray::getInstance().ownsAppInclude(proxy.ownerToken, proxy.port, proxy.username, proxy.password,
                                               proxy.serverAddress, uplink)
        || !authenticatesLocally(proxy)) {
        return false;
    }
    auto config = boxConfig(uplink, true);
    auto outbounds = config.value(QStringLiteral("outbounds")).toArray();
    outbounds.append(QJsonObject { { "type", "socks" },
                                   { "tag", "vpn" },
                                   { "server", "127.0.0.1" },
                                   { "server_port", proxy.port },
                                   { "version", "5" },
                                   { "username", proxy.username },
                                   { "password", proxy.password } });
    config.insert(QStringLiteral("outbounds"), outbounds);
    m_xrayOwnerToken = proxy.ownerToken;
    if (!startBox(generation, std::move(config), proxy.serverAddress, uplink, true)) {
        enterRecovery();
        return false;
    }
    return true;
}

bool WindowsAppInclude::startBox(quint64 generation, QJsonObject configuration, const QHostAddress &serverAddress,
                                 const QString &uplink, bool tunnelIpv6)
{
    if (generation == 0 || generation != m_generation || m_state != State::Guarded
        || m_box.state() != QProcess::NotRunning) {
        return false;
    }
    m_boxConfiguration = std::move(configuration);
    m_serverAddress = serverAddress;
    m_uplink = uplink;
    m_tunnelIpv6 = tunnelIpv6;
    if (uplink.isEmpty()) {
        enterRecovery();
    } else {
        launchBox();
    }
    return true;
}

void WindowsAppInclude::launchBox()
{
    setState(State::Starting);
    if (!m_driverCheck.isRunning()) {
        m_driverCheck.setFuture(QtConcurrent::run([] { return driverAvailable(true); }));
    }
}

void WindowsAppInclude::driverCheckFinished()
{
    if (m_state != State::Starting || m_driverCheck.isRunning() || m_box.state() != QProcess::NotRunning) {
        return;
    }
    if (!m_driverCheck.result()) {
        setState(State::DriverFailed);
        return;
    }
    if (uplinkName(m_serverAddress, m_uplink) != m_uplink || !adapterAddressesAvailable()) {
        enterRecovery();
        return;
    }
    const auto applications = m_filters->applicationIds();
    if (applications.isEmpty()) {
        setState(State::DriverFailed);
        return;
    }
    m_startupChecks = 0;
    m_filterStartup = {};
    m_boxNotice.clear();
    const auto config = withApplicationOwners(m_boxConfiguration, applications, m_tunnelIpv6);
    m_boxInput = QJsonDocument(config).toJson(QJsonDocument::Compact);
    m_box.start(
            boxPath(),
            { QStringLiteral("run"), QStringLiteral("-c"), QStringLiteral("stdin"), QStringLiteral("--ready-notify") });
    if (m_state == State::Starting) {
        m_startupTimer.start();
    }
}

void WindowsAppInclude::startBoxInput()
{
    if (m_state != State::Starting) {
        return;
    }
    const auto input = std::exchange(m_boxInput, {});
    if (!m_network->ownBox(static_cast<DWORD>(m_box.processId())) || m_box.write(input) != input.size()) {
        enterRecovery();
        return;
    }
    m_box.closeWriteChannel();
}

void WindowsAppInclude::checkStartup()
{
    if (m_xrayOwnerToken != 0
        && (m_xrayOwnerToken != Xray::getInstance().currentToken() || Xray::getInstance().appIncludeSocketFailed())) {
        enterRecovery();
        return;
    }
    if (m_state == State::Active) {
        if (++m_startupChecks >= recoveryIntervalMs / startupIntervalMs) {
            m_startupChecks = 0;
            if (uplinkName(m_serverAddress, m_uplink) != m_uplink || !m_network->ensureTunnelRoutes(m_tunnelIpv6)) {
                enterRecovery();
            }
        }
        return;
    }
    if (m_state != State::Starting) {
        return;
    }
    if (++m_startupChecks >= startupCheckCount) {
        qWarning("Application include timed out waiting for the tunnel adapter");
        enterRecovery();
        return;
    }
    if (m_box.state() != QProcess::Running || m_boxNotice != boxReadyNotice) {
        return;
    }
    NET_LUID luid {};
    if (ConvertInterfaceAliasToLuid(reinterpret_cast<LPCWSTR>(adapterName.utf16()), &luid) != NO_ERROR) {
        return;
    }
    if (!tunnelAddressesReady(luid, m_tunnelIpv6, AddressMode::Prepare)) {
        return;
    }
    const auto permit = m_filters->activate(luid.Value, { reservedIpv4, m_tunnelIpv6 ? reservedIpv6 : QHostAddress() },
                                            { primaryIpv4, m_tunnelIpv6 ? primaryIpv6 : QHostAddress() });
    const auto activation = m_filterStartup.finish(permit, [this, luid] {
        const QHostAddress gateway(QStringLiteral("198.18.12.2"));
        return m_network->addRoute(luid, QHostAddress::AnyIPv4, 1, gateway, 0)
                && m_network->addRoute(luid, QHostAddress(QStringLiteral("128.0.0.0")), 1, gateway, 0)
                && (!m_tunnelIpv6
                    || (m_network->addRoute(luid, QHostAddress::AnyIPv6, 1, QHostAddress::AnyIPv6, 0)
                        && m_network->addRoute(luid, QHostAddress(QStringLiteral("8000::")), 1, QHostAddress::AnyIPv6,
                                               0)));
    });
    if (activation == WindowsAppIncludeFilters::Activation::TransactionBusy) {
        return;
    }
    if (activation != WindowsAppIncludeFilters::Activation::Active) {
        enterRecovery();
        return;
    }
    m_startupChecks = 0;
    m_peerDomain = m_awgProfile ? m_awgProfile->serverHost : Xray::getInstance().appIncludeDomain(m_serverAddress);
    if (!m_peerDomain.isEmpty() && QHostAddress(m_peerDomain).isNull()) {
        m_peerCheckTimer.start(peerCheckIntervalMs);
    }
    setState(State::Active);
}

void WindowsAppInclude::checkPeerDomain()
{
    if (m_state != State::Active || m_stopping || !m_peerCheckTimer.isActive()) {
        return;
    }
    m_peerCheckTimer.start(peerCheckIntervalMs);
    auto *lookup = new QFutureWatcher<QHostInfo>(this);
    m_peerLookup = lookup;
    const bool confirming = std::exchange(m_peerMissing, false);
    connect(lookup, &QFutureWatcher<QHostInfo>::finished, this, [this, lookup, confirming, generation = m_generation] {
        lookup->deleteLater();
        if (lookup != m_peerLookup) {
            return;
        }
        m_peerLookup = nullptr;
        if (generation != m_generation || m_state != State::Active || m_stopping) {
            return;
        }
        const auto result = lookup->result();
        const auto addresses = result.addresses();
        if (result.error() != QHostInfo::NoError || addresses.contains(m_serverAddress)) {
            return;
        }
        for (const auto &candidate : addresses) {
            if (candidate.isLoopback() || candidate.isLinkLocal()
                || windowsinclude::selectAwgPeerAddress({ candidate }).isNull()
                || uplinkName(candidate, m_uplink) != m_uplink) {
                continue;
            }
            if (!confirming) {
                m_peerMissing = true;
                m_peerCheckTimer.start(recoveryIntervalMs);
                return;
            }
            if (!m_awgProfile) {
                m_boxConfiguration = {};
            }
            enterRecovery();
            return;
        }
    });
    lookup->setFuture(QtConcurrent::run([domain = m_peerDomain] { return QHostInfo::fromName(domain); }));
}

void WindowsAppInclude::enterRecovery()
{
    if (m_state != State::Starting && m_state != State::Active && m_state != State::Guarded) {
        return;
    }
    setState(State::Recovering);
    clearBox();
    if (m_awgProfile || !m_boxConfiguration.isEmpty()) {
        m_recoveryTimer.start();
    }
}

void WindowsAppInclude::retryBox()
{
    if (m_state != State::Recovering) {
        return;
    }
    if (m_awgProfile) {
        if (!m_boxConfiguration.isEmpty() && !clearBox()) {
            m_recoveryTimer.start();
            return;
        }
        resolveAwgPeer();
        return;
    }
    if (m_boxConfiguration.isEmpty() || m_xrayOwnerToken == 0 || m_xrayOwnerToken != Xray::getInstance().currentToken()) {
        return;
    }
    if (!clearBox()) {
        m_recoveryTimer.start();
        return;
    }
    const auto uplink = uplinkName(m_serverAddress);
    if (uplink.isEmpty() || uplink == adapterName || uplink != m_uplink) {
        m_recoveryTimer.start();
        return;
    }
    launchBox();
}

bool WindowsAppInclude::clearBox()
{
    m_startupTimer.stop();
    m_peerCheckTimer.stop();
    m_peerLookup = nullptr;
    m_peerMissing = false;
    m_peerDomain.clear();
    m_boxInput.clear();
    m_boxNotice.clear();
    m_filters->suspend();
    m_network->removeRoutes();
    m_network->closeBoxJob();
    if (m_box.state() != QProcess::NotRunning) {
        m_box.kill();
        if (!m_box.waitForFinished(2000)) {
            return false;
        }
    }
    return m_network->removeRoutes();
}

bool WindowsAppInclude::clearDataplane()
{
    m_recoveryTimer.stop();
    cancelAwgLookup();
    m_awgProfile.reset();
    m_boxConfiguration = {};
    if (!clearBox() || (m_xrayReserved && !Xray::getInstance().releaseAppInclude())) {
        return false;
    }
    m_xrayOwnerToken = 0;
    m_xrayReserved = false;
    m_network->box.reset();
    m_network->wintun.reset();
    return true;
}

bool WindowsAppInclude::stop(const QByteArray &owner)
{
    if (owner.size() != 16) {
        return false;
    }
    if (m_state == State::Idle) {
        return adapterAddressesAvailable() ? WindowsAppIncludeFilters::removeOwnedCatalog(owner)
                                           : WindowsAppIncludeFilters::isDisarmed();
    }
    if (owner != m_owner) {
        return false;
    }
    m_stopping = true;
    setState(State::Recovering);
    if (!clearDataplane() || !m_filters->disarm()) {
        m_recoveryTimer.start();
        return false;
    }
    m_stopping = false;
    m_preparing = false;
    m_xrayApplications.clear();
    m_owner.clear();
    setState(State::Idle);
    return true;
}

WindowsAppInclude::State WindowsAppInclude::state(quint64 generation) const
{
    return generation != 0 && generation == m_generation ? m_state : State::Idle;
}

void WindowsAppInclude::setState(State state)
{
    if (m_state != state) {
        m_state = state;
        emit stateChanged(m_generation, state);
    }
}
