#include <winsock2.h>

#include "windowsappincludefilters.h"
#include "windows_app_include_ipc.h"

#include <fwpmu.h>
#include <netioapi.h>
#include <sddl.h>

#include <QCryptographicHash>
#include <QDebug>
#include <QDir>
#include <QMutex>
#include <QScopeGuard>
#include <QUuid>
#include <QtEndian>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

namespace
{
    constexpr GUID providerKey { 0x481e6ee9, 0xaab8, 0x4647, { 0xb0, 0x1a, 0xdf, 0x44, 0x8f, 0x44, 0x01, 0x4b } };
    constexpr GUID guardKey { 0x63da4a90, 0xd9ff, 0x49ac, { 0xb8, 0x01, 0x80, 0x96, 0xe8, 0xb9, 0x29, 0xc1 } };
    constexpr GUID reservationKey { 0xdf270c51, 0x4af9, 0x4e43, { 0x89, 0xc8, 0x35, 0xec, 0x44, 0x23, 0x85, 0x25 } };
    constexpr GUID ownershipKey { 0x50badca7, 0xea78, 0x406e, { 0x81, 0x4b, 0xca, 0x21, 0x6f, 0xba, 0x81, 0x12 } };
    constexpr GUID redirectKey { 0xfe58adfc, 0x1804, 0x4736, { 0xbe, 0x75, 0xf0, 0xd3, 0x70, 0x35, 0x2d, 0x3c } };
    constexpr UINT16 guardWeight = 0x4a37;
    constexpr UINT16 reservationWeight = 0xbf00;
    constexpr UINT16 ownershipWeight = 0x4a36;
    constexpr qsizetype ownerSize = 16;
    constexpr UINT32 dynamicSessionFlag = 0x00000001;
    constexpr UINT32 filterHasProviderContext = 0x00000004;
    constexpr UINT32 filterIndexed = 0x00000040;
    constexpr UINT32 calloutUsesProviderContext = 0x00020000;
    constexpr UINT32 calloutRegistered = 0x00040000;
    constexpr qsizetype maxApplicationCount = windowsinclude::maxApplicationCount;
    constexpr DWORD maxPathSize = windowsinclude::maxApplicationPathSize;
    constexpr QByteArrayView catalogMarkerPrefix("AmneziaVPN.AppInclude.v1:");
    wchar_t displayName[] = L"AmneziaVPN application include";

    constexpr GUID connectV4 { 0xc38d57d1, 0x05a7, 0x4c33, { 0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82 } };
    constexpr GUID connectV6 { 0x4a72393b, 0x319f, 0x44bc, { 0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4 } };
    constexpr GUID acceptV4 { 0xe1cd9fe7, 0xf4b5, 0x4273, { 0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50 } };
    constexpr GUID acceptV6 { 0xa3b42c97, 0x9f04, 0x4672, { 0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f } };
    constexpr GUID appIdKey { 0xd78e1e87, 0x8644, 0x4ea5, { 0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71 } };
    constexpr GUID protocolKey { 0x3971ef2b, 0x623e, 0x4f9a, { 0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7 } };
    constexpr GUID localAddressKey { 0xd9ee00de, 0xc1ef, 0x4617, { 0xbf, 0xe3, 0xff, 0xd8, 0xf5, 0xa0, 0x89, 0x57 } };
    constexpr GUID localInterfaceKey { 0x4cd62a49, 0x59c3, 0x4969, { 0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4 } };
    constexpr GUID nextHopKey { 0x93ae8f5b, 0x7f6f, 0x4719, { 0x98, 0xc8, 0x14, 0xe9, 0x74, 0x29, 0xef, 0x04 } };
    constexpr GUID arrivalKey { 0x618a9b6d, 0x386b, 0x4136, { 0xad, 0x6e, 0xb5, 0x15, 0x87, 0xcf, 0xb1, 0xcd } };
    constexpr GUID flagsKey { 0x632ce23b, 0x5167, 0x435c, { 0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c } };

    using Claim = WindowsAppIncludeFilters::Claim;

    QByteArray preparationProof(const QByteArray &ownerDigest)
    {
        return 'P' + ownerDigest;
    }

    struct AuthorizationLayer
    {
        GUID key;
        bool ipv6;
        bool outgoing;
    };

    constexpr std::array authorizationLayers {
        AuthorizationLayer { connectV4, false, true },
        AuthorizationLayer { acceptV4, false, false },
        AuthorizationLayer { connectV6, true, true },
        AuthorizationLayer { acceptV6, true, false },
    };

    struct RedirectLayer
    {
        GUID layer;
        GUID callout;
        bool ipv6;
        bool bind;
    };

    constexpr std::array protonRedirectLayers {
        RedirectLayer { { 0xc6e63c8c, 0xb784, 0x4562, { 0xaa, 0x7d, 0x0a, 0x67, 0xcf, 0xca, 0xf9, 0xa3 } },
                        { 0x3c5a284f, 0xaf01, 0x51fa, { 0x43, 0x61, 0x6c, 0x6c, 0x50, 0x42, 0x41, 0x44 } },
                        false,
                        false },
        RedirectLayer { { 0x66978cad, 0xc704, 0x42ac, { 0x86, 0xac, 0x7c, 0x1a, 0x23, 0x1b, 0xd2, 0x53 } },
                        { 0x10636af3, 0x50d6, 0x4f53, { 0xac, 0xb7, 0xd5, 0xaf, 0x33, 0x21, 0x7f, 0xca } },
                        false,
                        true },
        RedirectLayer { { 0x587e54a7, 0x8046, 0x42ba, { 0xa0, 0xaa, 0xb7, 0x16, 0x25, 0x0f, 0xc7, 0xfd } },
                        { 0x3c5a284f, 0xaf01, 0x51fa, { 0x43, 0x61, 0x6c, 0x6c, 0x50, 0x42, 0x41, 0x45 } },
                        true,
                        false },
    };

    constexpr std::array<UINT8, 2> protocols { IPPROTO_TCP, IPPROTO_UDP };

    bool success(DWORD code, const char *operation)
    {
        if (code == ERROR_SUCCESS) {
            return true;
        }
        qWarning() << "Windows application include:" << operation << Qt::hex << code;
        return false;
    }

    bool catalogMatches(bool matches, const char *field)
    {
        if (!matches) {
            qWarning() << "Windows application include: WFP catalog mismatch in" << field;
        }
        return matches;
    }

    struct CloseHandleDeleter
    {
        void operator()(void *handle) const
        {
            CloseHandle(handle);
        }
    };

    struct CloseEngineDeleter
    {
        void operator()(void *handle) const
        {
            success(FwpmEngineClose0(handle), "close WFP session");
        }
    };

    struct FreeWfpDeleter
    {
        template<typename T> void operator()(T *value) const
        {
            void *memory = value;
            FwpmFreeMemory0(&memory);
        }
    };

    using NativeHandle = std::unique_ptr<void, CloseHandleDeleter>;
    using Engine = std::unique_ptr<void, CloseEngineDeleter>;
    template<typename T> using WfpMemory = std::unique_ptr<T, FreeWfpDeleter>;

    Engine openEngine(bool dynamic)
    {
        FWPM_SESSION0 session {};
        session.displayData.name = displayName;
        session.txnWaitTimeoutInMSec = 4000;
        session.flags = dynamic ? dynamicSessionFlag : 0;
        HANDLE engine = nullptr;
        if (!success(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine), "open WFP session")) {
            return {};
        }
        return Engine(engine);
    }

    NativeHandle acquireOwnership()
    {
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1,
                                                                  &descriptor, nullptr)) {
            success(GetLastError(), "create WFP owner permissions");
            return {};
        }
        const auto freeDescriptor = qScopeGuard([&] { LocalFree(descriptor); });
        SECURITY_ATTRIBUTES attributes { sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE };
        SetLastError(ERROR_SUCCESS);
        NativeHandle owner(CreateMutexW(&attributes, FALSE, L"Global\\AmneziaVPN.AppIncludePolicy.v1"));
        const DWORD status = GetLastError();
        if (!owner || status == ERROR_ALREADY_EXISTS) {
            success(status, "acquire WFP ownership");
            return {};
        }
        return owner;
    }

    class Transaction
    {
    public:
        explicit Transaction(HANDLE handle) : m_engine(handle)
        {
            const auto status = FwpmTransactionBegin0(handle, 0);
            if (!success(status, "begin WFP transaction")) {
                m_beginTimedOut = status == static_cast<DWORD>(FWP_E_TIMEOUT);
                m_engine = nullptr;
            }
        }
        ~Transaction()
        {
            if (m_engine) {
                success(FwpmTransactionAbort0(m_engine), "abort WFP transaction");
            }
        }
        Transaction(const Transaction &) = delete;
        Transaction &operator=(const Transaction &) = delete;

        explicit operator bool() const
        {
            return m_engine != nullptr;
        }
        bool beginTimedOut() const
        {
            return m_beginTimedOut;
        }

        bool commit()
        {
            if (!success(FwpmTransactionCommit0(m_engine), "commit WFP transaction")) {
                return false;
            }
            m_engine = nullptr;
            return true;
        }

    private:
        HANDLE m_engine;
        bool m_beginTimedOut = false;
    };

    bool drivePath(QStringView path)
    {
        return path.size() >= 3 && path[0].toLower() >= QLatin1Char('a') && path[0].toLower() <= QLatin1Char('z')
                && path[1] == QLatin1Char(':') && path[2] == QLatin1Char('\\');
    }

    bool localDrive(QStringView path)
    {
        const wchar_t root[] { static_cast<wchar_t>(path[0].unicode()), L':', L'\\', L'\0' };
        const auto type = GetDriveTypeW(root);
        return type == DRIVE_FIXED || type == DRIVE_REMOVABLE || type == DRIVE_CDROM || type == DRIVE_RAMDISK;
    }

    std::optional<QByteArray> selectedAppId(const QString &path)
    {
        QString native = QDir::toNativeSeparators(path);
        if (native.contains(QChar::Null) || native.size() >= maxPathSize
            || !native.endsWith(QStringLiteral(".exe"), Qt::CaseInsensitive)) {
            return std::nullopt;
        }
        const QString extendedPrefix = QStringLiteral("\\\\?\\");
        const auto devicePrefix = QStringLiteral("\\Device\\HarddiskVolume");
        if (native.startsWith(devicePrefix, Qt::CaseInsensitive)) {
            const auto separator = native.indexOf(QLatin1Char('\\'), devicePrefix.size());
            const auto volume = QStringView(native).mid(devicePrefix.size(), separator - devicePrefix.size());
            if (separator <= devicePrefix.size() || !std::all_of(volume.begin(), volume.end(), [](QChar digit) {
                    return digit >= QLatin1Char('0') && digit <= QLatin1Char('9');
                })) {
                return std::nullopt;
            }
            native.prepend(QStringLiteral("\\\\?\\GLOBALROOT"));
        } else if (native.startsWith(extendedPrefix) && drivePath(QStringView(native).sliced(extendedPrefix.size()))) {
            native.remove(0, extendedPrefix.size());
        } else if (!drivePath(native)) {
            return std::nullopt;
        }
        if (drivePath(native) && !localDrive(native)) {
            return std::nullopt;
        }
        auto filePath = native.toStdWString();
        HANDLE file =
                CreateFileW(filePath.c_str(), FILE_READ_ATTRIBUTES,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (file == INVALID_HANDLE_VALUE && drivePath(native)) {
            filePath = (extendedPrefix + QDir::toNativeSeparators(QDir::cleanPath(native))).toStdWString();
            file = CreateFileW(filePath.c_str(), FILE_READ_ATTRIBUTES,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0,
                               nullptr);
        }
        if (file == INVALID_HANDLE_VALUE) {
            success(GetLastError(), "open selected executable");
            return std::nullopt;
        }
        NativeHandle fileHandle(file);
        if (GetFileType(file) != FILE_TYPE_DISK) {
            return std::nullopt;
        }
        std::wstring finalPath(maxPathSize, L'\0');
        const DWORD size =
                GetFinalPathNameByHandleW(file, finalPath.data(), maxPathSize, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (size == 0 || size >= maxPathSize) {
            success(GetLastError(), "normalize selected executable");
            return std::nullopt;
        }
        finalPath.resize(size);
        const auto resolved = QString::fromStdWString(finalPath);
        if (!resolved.startsWith(extendedPrefix) || !drivePath(QStringView(resolved).sliced(extendedPrefix.size()))
            || !localDrive(QStringView(resolved).sliced(extendedPrefix.size()))
            || !resolved.endsWith(QStringLiteral(".exe"), Qt::CaseInsensitive)) {
            return std::nullopt;
        }
        FWP_BYTE_BLOB *raw = nullptr;
        const auto barePath = resolved.mid(extendedPrefix.size()).toStdWString();
        DWORD status = FwpmGetAppIdFromFileName0(barePath.c_str(), &raw);
        if (status != ERROR_SUCCESS && barePath.size() >= MAX_PATH) {
            if (raw) {
                FreeWfpDeleter {}(raw);
                raw = nullptr;
            }
            status = FwpmGetAppIdFromFileName0(finalPath.c_str(), &raw);
        }
        const WfpMemory<FWP_BYTE_BLOB> app(raw);
        if (!success(status, "resolve selected executable AppID") || !app || !app->data || app->size <= sizeof(wchar_t)
            || app->size > sizeof(wchar_t) * maxPathSize || app->size % sizeof(wchar_t) != 0) {
            return std::nullopt;
        }
        const auto *appName = reinterpret_cast<const wchar_t *>(app->data);
        const auto appLength = static_cast<int>(app->size / sizeof(wchar_t));
        if (appName[appLength - 1] != L'\0') {
            return std::nullopt;
        }
        std::wstring mapped(appLength, L'\0');
        const int mappedLength = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, appName, appLength,
                                               mapped.data(), appLength, nullptr, nullptr, 0);
        if (mappedLength == 0) {
            success(GetLastError(), "normalize selected executable AppID case");
            return std::nullopt;
        }
        if (mappedLength != appLength) {
            return std::nullopt;
        }
        return QByteArray(reinterpret_cast<const char *>(mapped.data()), app->size);
    }

    struct Policy
    {
        std::vector<QByteArray> apps;
        QHostAddress ipv4;
        QHostAddress ipv6;
        QByteArray marker;
    };

    bool usableAddress(const QHostAddress &address, QAbstractSocket::NetworkLayerProtocol family)
    {
        return address.protocol() == family && !address.isNull() && address != QHostAddress::AnyIPv4
                && address != QHostAddress::AnyIPv6 && !address.isLoopback() && !address.isMulticast()
                && !address.isLinkLocal() && !address.isBroadcast() && address.scopeId().isEmpty();
    }

    std::optional<Policy> preparePolicy(const QStringList &paths, const QHostAddress &ipv4, const QHostAddress &ipv6)
    {
        if (paths.isEmpty() || paths.size() > maxApplicationCount || !usableAddress(ipv4, QAbstractSocket::IPv4Protocol)
            || (!ipv6.isNull() && !usableAddress(ipv6, QAbstractSocket::IPv6Protocol))) {
            return std::nullopt;
        }
        Policy policy { {}, ipv4, ipv6, {} };
        for (const auto &path : paths) {
            auto app = selectedAppId(path);
            if (!app) {
                return std::nullopt;
            }
            policy.apps.push_back(std::move(*app));
        }
        std::sort(policy.apps.begin(), policy.apps.end());
        policy.apps.erase(std::unique(policy.apps.begin(), policy.apps.end()), policy.apps.end());

        QCryptographicHash digest(QCryptographicHash::Sha256);
        digest.addData(ipv4.toString().toLatin1() + '/' + ipv6.toString().toLatin1() + '/');
        for (const auto &app : policy.apps) {
            digest.addData(QCryptographicHash::hash(app, QCryptographicHash::Sha256));
        }
        policy.marker = catalogMarkerPrefix.toByteArray() + digest.result();
        return policy;
    }

    FWP_BYTE_BLOB blob(const QByteArray &data)
    {
        return { static_cast<UINT32>(data.size()), reinterpret_cast<UINT8 *>(const_cast<char *>(data.constData())) };
    }

    bool sameBlob(const FWP_BYTE_BLOB &a, const FWP_BYTE_BLOB &b)
    {
        return a.size == b.size && a.size != 0 && a.data && b.data && std::memcmp(a.data, b.data, a.size) == 0;
    }

    struct Conditions
    {
        std::array<FWPM_FILTER_CONDITION0, 7> entries {};
        UINT32 count = 0;
        FWP_BYTE_BLOB appValue {};
        FWP_BYTE_ARRAY16 v6Value {};
        UINT64 interfaceValue = 0;

        FWP_CONDITION_VALUE0 &add(const GUID &key, FWP_MATCH_TYPE match = FWP_MATCH_EQUAL)
        {
            Q_ASSERT(count < entries.size());
            auto &entry = entries[count++];
            entry.fieldKey = key;
            entry.matchType = match;
            return entry.conditionValue;
        }

        void application(const QByteArray &app)
        {
            appValue = blob(app);
            auto &condition = add(appIdKey);
            condition.type = FWP_BYTE_BLOB_TYPE;
            condition.byteBlob = &appValue;
        }

        void protocol(UINT8 protocol)
        {
            auto &condition = add(protocolKey);
            condition.type = FWP_UINT8;
            condition.uint8 = protocol;
        }

        void flags(FWP_MATCH_TYPE match, UINT32 value)
        {
            auto &condition = add(flagsKey, match);
            condition.type = FWP_UINT32;
            condition.uint32 = value;
        }

        void localAddress(const QHostAddress &address)
        {
            auto &condition = add(localAddressKey);
            if (address.protocol() == QAbstractSocket::IPv4Protocol) {
                condition.type = FWP_UINT32;
                condition.uint32 = address.toIPv4Address();
            } else {
                const auto bytes = address.toIPv6Address();
                std::memcpy(v6Value.byteArray16, bytes.c, sizeof(v6Value.byteArray16));
                condition.type = FWP_BYTE_ARRAY16_TYPE;
                condition.byteArray16 = &v6Value;
            }
        }

        void matchInterface(const GUID &key, UINT64 luid)
        {
            Q_ASSERT(!interfaceValue || interfaceValue == luid);
            interfaceValue = luid;
            auto &condition = add(key);
            condition.type = FWP_UINT64;
            condition.uint64 = &interfaceValue;
        }
    };

    FWPM_FILTER0 filter(const GUID &layer, const GUID &sublayer, Conditions &conditions, FWP_ACTION_TYPE action,
                        UINT8 weight)
    {
        FWPM_FILTER0 item {};
        item.displayData.name = displayName;
        item.layerKey = layer;
        item.subLayerKey = sublayer;
        item.weight.type = FWP_UINT8;
        item.weight.uint8 = weight;
        item.numFilterConditions = conditions.count;
        item.filterCondition = conditions.entries.data();
        item.action.type = action;
        return item;
    }

    bool addSublayer(HANDLE engine, const GUID &key, UINT16 weight, const QByteArray *marker = nullptr)
    {
        FWPM_SUBLAYER0 sublayer {};
        sublayer.subLayerKey = key;
        sublayer.displayData.name = displayName;
        sublayer.weight = weight;
        if (marker) {
            sublayer.providerKey = const_cast<GUID *>(&providerKey);
            sublayer.providerData = blob(*marker);
        }
        return success(FwpmSubLayerAdd0(engine, &sublayer, nullptr), "add WFP sublayer");
    }

    bool checkSublayerIdentity(const FWPM_SUBLAYER0 *layer, const GUID &key, UINT16 weight)
    {
        return catalogMatches(layer != nullptr, "sublayer object")
                && catalogMatches(layer->subLayerKey == key, "sublayer identity")
                && catalogMatches(layer->flags == 0, "sublayer flags")
                && catalogMatches(layer->providerKey && *layer->providerKey == providerKey, "sublayer provider identity")
                && catalogMatches(layer->weight == weight, "sublayer weight");
    }

    bool checkSublayer(HANDLE engine, const GUID &key, UINT16 weight, const QByteArray &marker)
    {
        FWPM_SUBLAYER0 *raw = nullptr;
        const DWORD status = FwpmSubLayerGetByKey0(engine, &key, &raw);
        const WfpMemory<FWPM_SUBLAYER0> layer(raw);
        return success(status, "read WFP sublayer") && checkSublayerIdentity(layer.get(), key, weight)
                && catalogMatches(sameBlob(layer->providerData, blob(marker)), "sublayer provider data");
    }

    std::optional<QByteArray> readCatalogOwnerDigest(HANDLE engine)
    {
        FWPM_SUBLAYER0 *raw = nullptr;
        const DWORD status = FwpmSubLayerGetByKey0(engine, &ownershipKey, &raw);
        const WfpMemory<FWPM_SUBLAYER0> layer(raw);
        if (status == static_cast<DWORD>(FWP_E_SUBLAYER_NOT_FOUND)) {
            return QByteArray {};
        }
        const auto size = static_cast<UINT32>(QCryptographicHash::hashLength(QCryptographicHash::Sha256));
        if (!success(status, "read WFP ownership sublayer")
            || !checkSublayerIdentity(layer.get(), ownershipKey, ownershipWeight)
            || !catalogMatches(
                    layer->providerData.data
                            && (layer->providerData.size == size
                                || (layer->providerData.size == size + 1 && layer->providerData.data[0] == 'P')),
                    "owner digest length")) {
            return std::nullopt;
        }
        return QByteArray(reinterpret_cast<const char *>(layer->providerData.data), layer->providerData.size);
    }

    bool removeOwnershipSublayer(HANDLE engine)
    {
        return success(FwpmSubLayerDeleteByKey0(engine, &ownershipKey), "remove owned WFP ownership sublayer");
    }

    bool addProvider(HANDLE engine, const QByteArray &marker)
    {
        FWPM_PROVIDER0 provider {};
        provider.providerKey = providerKey;
        provider.displayData.name = displayName;
        provider.providerData = blob(marker);
        return success(FwpmProviderAdd0(engine, &provider, nullptr), "add WFP policy provider");
    }

    bool sameStaticCondition(const FWPM_FILTER_CONDITION0 &a, const FWPM_FILTER_CONDITION0 &b)
    {
        const auto &left = a.conditionValue;
        const auto &right = b.conditionValue;
        if (a.fieldKey != b.fieldKey || a.matchType != b.matchType || left.type != right.type) {
            return false;
        }
        switch (left.type) {
        case FWP_UINT8: return left.uint8 == right.uint8;
        case FWP_UINT32: return left.uint32 == right.uint32;
        case FWP_BYTE_BLOB_TYPE: return left.byteBlob && right.byteBlob && sameBlob(*left.byteBlob, *right.byteBlob);
        case FWP_BYTE_ARRAY16_TYPE:
            return left.byteArray16 && right.byteArray16
                    && std::memcmp(left.byteArray16->byteArray16, right.byteArray16->byteArray16, 16) == 0;
        default: return false;
        }
    }

    const char *staticConditionName(const GUID &key)
    {
        if (key == appIdKey) {
            return "application identity";
        }
        if (key == protocolKey) {
            return "IP protocol";
        }
        if (key == localAddressKey) {
            return "local address";
        }
        return "classification flags";
    }

    bool checkStaticConditions(const FWPM_FILTER0 &actual, const FWPM_FILTER0 &expected)
    {
        if (!catalogMatches(actual.numFilterConditions == expected.numFilterConditions, "filter condition count")
            || !catalogMatches(actual.filterCondition != nullptr, "filter conditions")) {
            return false;
        }
        const auto *actualBegin = actual.filterCondition;
        const auto *actualEnd = actualBegin + actual.numFilterConditions;
        for (UINT32 i = 0; i < expected.numFilterConditions; ++i) {
            const auto &wanted = expected.filterCondition[i];
            const auto *found = std::find_if(actualBegin, actualEnd, [&](const auto &condition) {
                return condition.fieldKey == wanted.fieldKey;
            });
            const auto *label = staticConditionName(wanted.fieldKey);
            if (found == actualEnd) {
                qWarning() << "Windows application include: missing WFP filter condition" << label;
                return false;
            }
            if (!sameStaticCondition(*found, wanted)) {
                qWarning() << "Windows application include: WFP condition mismatch in" << label << "type"
                           << found->conditionValue.type << wanted.conditionValue.type << "match" << found->matchType
                           << wanted.matchType;
                return false;
            }
        }
        return true;
    }

    bool checkFilter(HANDLE engine, const FWPM_FILTER0 &expected)
    {
        FWPM_FILTER0 *raw = nullptr;
        const DWORD status = FwpmFilterGetByKey0(engine, &expected.filterKey, &raw);
        const WfpMemory<FWPM_FILTER0> actual(raw);
        if (!success(status, "read WFP filter") || !catalogMatches(actual != nullptr, "filter object")
            || !catalogMatches(actual->layerKey == expected.layerKey, "filter layer identity")
            || !catalogMatches(actual->subLayerKey == expected.subLayerKey, "filter sublayer identity")) {
            return false;
        }
        if ((actual->flags & ~filterIndexed) != expected.flags) {
            qWarning() << "Windows application include: WFP filter flags mismatch" << Qt::hex << actual->flags
                       << expected.flags;
            return false;
        }
        if (actual->weight.type != FWP_UINT8 || actual->weight.uint8 != expected.weight.uint8) {
            qWarning() << "Windows application include: WFP weight mismatch. Type and effective type"
                       << actual->weight.type << actual->effectiveWeight.type << "expected range"
                       << expected.weight.uint8;
            return false;
        }
        return catalogMatches(actual->providerKey && *actual->providerKey == providerKey, "filter provider identity")
                && catalogMatches(sameBlob(actual->providerData, expected.providerData), "filter provider data")
                && catalogMatches(actual->action.type == expected.action.type, "filter action")
                && checkStaticConditions(*actual, expected);
    }

    enum class CatalogAction {
        add,
        verify,
        remove
    };

    enum class StaticRule : char {
        guard,
        reserveAddress,
        reserveApp
    };

    bool manageStaticFilter(HANDLE engine, const Policy &policy, std::size_t layer, StaticRule rule, UINT8 protocol,
                            const QByteArray &app, Conditions &conditions, CatalogAction operation)
    {
        const std::array id { static_cast<char>(layer), static_cast<char>(rule), static_cast<char>(protocol) };
        const auto &sublayer = rule == StaticRule::guard ? guardKey : reservationKey;
        const auto action = rule == StaticRule::reserveApp ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK;
        const UINT8 weight = rule == StaticRule::guard ? 0 : (action == FWP_ACTION_PERMIT ? 15 : 14);
        auto item = filter(authorizationLayers[layer].key, sublayer, conditions, action, weight);
        item.filterKey = QUuid::createUuidV5(QUuid(providerKey), QByteArray(id.data(), id.size()) + app);
        item.providerKey = const_cast<GUID *>(&providerKey);
        item.providerData = blob(policy.marker);
        switch (operation) {
        case CatalogAction::add:
            return success(FwpmFilterAdd0(engine, &item, nullptr, nullptr), "add WFP static filter");
        case CatalogAction::verify: return checkFilter(engine, item);
        case CatalogAction::remove:
            return success(FwpmFilterDeleteByKey0(engine, &item.filterKey), "remove owned WFP static filter");
        }
        return false;
    }

    bool manageStaticFilters(HANDLE engine, const Policy &policy, CatalogAction operation)
    {
        for (std::size_t layer = 0; layer < authorizationLayers.size(); ++layer) {
            const auto &address = authorizationLayers[layer].ipv6 ? policy.ipv6 : policy.ipv4;
            if (!address.isNull()) {
                Conditions reserved;
                reserved.localAddress(address);
                if (!manageStaticFilter(engine, policy, layer, StaticRule::reserveAddress, 0, {}, reserved, operation)) {
                    return false;
                }
            }
            for (const auto &app : policy.apps) {
                for (const auto protocol : protocols) {
                    Conditions guarded;
                    guarded.application(app);
                    guarded.protocol(protocol);
                    guarded.flags(FWP_MATCH_FLAGS_NONE_SET, FWP_CONDITION_FLAG_IS_LOOPBACK);
                    if (!manageStaticFilter(engine, policy, layer, StaticRule::guard, protocol, app, guarded, operation)) {
                        return false;
                    }
                    if (!address.isNull()) {
                        Conditions permitted;
                        permitted.application(app);
                        permitted.protocol(protocol);
                        permitted.localAddress(address);
                        if (!manageStaticFilter(engine, policy, layer, StaticRule::reserveApp, protocol, app, permitted,
                                                operation)) {
                            return false;
                        }
                    }
                }
            }
        }
        return true;
    }

    bool checkCatalogProvider(const FWPM_PROVIDER0 *provider)
    {
        return catalogMatches(provider != nullptr, "provider object")
                && catalogMatches(provider->providerKey == providerKey, "provider identity")
                && catalogMatches(provider->flags == 0, "provider flags")
                && catalogMatches(!provider->serviceName || !*provider->serviceName, "provider service");
    }

    bool verifyStaticCatalog(HANDLE engine, const Policy &policy)
    {
        FWPM_PROVIDER0 *raw = nullptr;
        const DWORD status = FwpmProviderGetByKey0(engine, &providerKey, &raw);
        const WfpMemory<FWPM_PROVIDER0> provider(raw);
        return success(status, "read WFP policy provider") && checkCatalogProvider(provider.get())
                && catalogMatches(sameBlob(provider->providerData, blob(policy.marker)), "provider data")
                && checkSublayer(engine, guardKey, guardWeight, policy.marker)
                && checkSublayer(engine, reservationKey, reservationWeight, policy.marker)
                && manageStaticFilters(engine, policy, CatalogAction::verify);
    }

    bool verifyOwnedCatalog(HANDLE engine, const Policy &policy, const QByteArray &ownerDigest)
    {
        return verifyStaticCatalog(engine, policy) && checkSublayer(engine, ownershipKey, ownershipWeight, ownerDigest);
    }

    bool claimCatalogOwner(HANDLE engine, const QByteArray &previous, const QByteArray &ownerDigest, Claim claim,
                           bool creating)
    {
        const auto preparation = preparationProof(ownerDigest);
        const auto &wanted = claim == Claim::Prepare ? preparation : ownerDigest;
        if (previous == wanted) {
            return true;
        }
        if (!creating && (claim == Claim::Prepare || !catalogMatches(previous == preparation, "owner proof"))) {
            return false;
        }
        return (previous.isEmpty() || removeOwnershipSublayer(engine))
                && addSublayer(engine, ownershipKey, ownershipWeight, &wanted)
                && checkSublayer(engine, ownershipKey, ownershipWeight, wanted);
    }

    bool armStaticCatalog(HANDLE engine, const Policy &policy, const QByteArray &ownerDigest, Claim claim)
    {
        Transaction transaction(engine);
        if (!transaction) {
            return false;
        }
        const auto previousOwner = readCatalogOwnerDigest(engine);
        if (!previousOwner) {
            return false;
        }
        FWPM_PROVIDER0 *raw = nullptr;
        const DWORD status = FwpmProviderGetByKey0(engine, &providerKey, &raw);
        const WfpMemory<FWPM_PROVIDER0> existing(raw);
        const bool creating = status == static_cast<DWORD>(FWP_E_PROVIDER_NOT_FOUND);
        if (creating) {
            if (!catalogMatches(previousOwner->isEmpty(), "owner without provider")
                || !addProvider(engine, policy.marker) || !addSublayer(engine, guardKey, guardWeight, &policy.marker)
                || !addSublayer(engine, reservationKey, reservationWeight, &policy.marker)
                || !manageStaticFilters(engine, policy, CatalogAction::add)) {
                return false;
            }
        } else if (!success(status, "find WFP policy provider") || !verifyStaticCatalog(engine, policy)) {
            return false;
        }
        return claimCatalogOwner(engine, *previousOwner, ownerDigest, claim, creating) && transaction.commit();
    }

    bool checkCatalogFilterForRemoval(const FWPM_FILTER0 &filter, const QByteArray &marker)
    {
        const bool guard = filter.subLayerKey == guardKey;
        const bool reservation = filter.subLayerKey == reservationKey;
        const bool block = filter.action.type == FWP_ACTION_BLOCK;
        const bool permit = filter.action.type == FWP_ACTION_PERMIT;
        if (!catalogMatches(filter.providerKey && *filter.providerKey == providerKey, "filter provider identity")
            || !catalogMatches(sameBlob(filter.providerData, blob(marker)), "filter provider data")
            || !catalogMatches(guard || reservation, "filter sublayer identity")
            || !catalogMatches((guard && block) || (reservation && (block || permit)), "filter action")) {
            return false;
        }
        const UINT8 weight = guard ? 0 : (block ? 14 : 15);
        const UINT32 conditionCount = reservation && block ? 1 : 3;
        return catalogMatches(std::any_of(authorizationLayers.begin(), authorizationLayers.end(),
                                          [&filter](const auto &layer) { return layer.key == filter.layerKey; }),
                              "filter layer identity")
                && catalogMatches((filter.flags & ~filterIndexed) == 0, "filter flags")
                && catalogMatches(filter.weight.type == FWP_UINT8 && filter.weight.uint8 == weight, "filter weight")
                && catalogMatches(filter.numFilterConditions == conditionCount && filter.filterCondition,
                                  "filter condition count");
    }

    template<typename Item, typename NextPage, typename Visit>
    bool visitWfpPages(HANDLE engine, HANDLE enumeration, NextPage nextPage, Visit visit, const char *description)
    {
        constexpr UINT32 pageSize = 64;
        for (;;) {
            Item **raw = nullptr;
            UINT32 count = 0;
            const DWORD status = nextPage(engine, enumeration, pageSize, &raw, &count);
            const WfpMemory<Item *> entries(raw);
            if (!success(status, description)
                || !catalogMatches(count <= pageSize && (count == 0 || entries), "enumeration page")) {
                return false;
            }
            for (UINT32 i = 0; i < count; ++i) {
                const auto *entry = raw[i];
                if (!catalogMatches(entry != nullptr, "enumeration entry") || !visit(*entry)) {
                    return false;
                }
            }
            if (count < pageSize) {
                return true;
            }
        }
    }

    bool collectCatalogFiltersOnLayer(HANDLE engine, const GUID &layer, const QByteArray &marker, std::vector<GUID> &keys)
    {
        GUID provider = providerKey;
        FWPM_FILTER_ENUM_TEMPLATE0 query {};
        query.providerKey = &provider;
        query.layerKey = layer;
        query.enumType = FWP_FILTER_ENUM_FULLY_CONTAINED;
        query.flags = FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED | FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME;
        query.actionMask = 0xffffffff;
        HANDLE enumeration = nullptr;
        if (!success(FwpmFilterCreateEnumHandle0(engine, &query, &enumeration), "open WFP filter enumeration")) {
            return false;
        }
        const auto close = qScopeGuard(
                [&] { success(FwpmFilterDestroyEnumHandle0(engine, enumeration), "close WFP filter enumeration"); });
        return visitWfpPages<FWPM_FILTER0>(
                engine, enumeration, FwpmFilterEnum0,
                [&](const auto &filter) {
                    if (!catalogMatches(filter.layerKey == layer, "enumerated filter layer")
                        || !checkCatalogFilterForRemoval(filter, marker)) {
                        return false;
                    }
                    keys.push_back(filter.filterKey);
                    return true;
                },
                "enumerate owned WFP filters");
    }

    bool collectCatalogFilters(HANDLE engine, const QByteArray &marker, std::vector<GUID> &keys)
    {
        HANDLE enumeration = nullptr;
        if (!success(FwpmLayerCreateEnumHandle0(engine, nullptr, &enumeration), "open WFP layer enumeration")) {
            return false;
        }
        const auto close = qScopeGuard(
                [&] { success(FwpmLayerDestroyEnumHandle0(engine, enumeration), "close WFP layer enumeration"); });
        return visitWfpPages<FWPM_LAYER0>(
                engine, enumeration, FwpmLayerEnum0,
                [&](const auto &layer) { return collectCatalogFiltersOnLayer(engine, layer.layerKey, marker, keys); },
                "enumerate WFP layers");
    }

    bool removeCatalogObjects(HANDLE engine, bool hasOwner)
    {
        return (!hasOwner || removeOwnershipSublayer(engine))
                && success(FwpmSubLayerDeleteByKey0(engine, &reservationKey), "remove owned WFP reservation sublayer")
                && success(FwpmSubLayerDeleteByKey0(engine, &guardKey), "remove owned WFP guard sublayer")
                && success(FwpmProviderDeleteByKey0(engine, &providerKey), "remove owned WFP provider");
    }

    struct ProtonRedirectTarget
    {
        ADDRESS_FAMILY family;
        alignas(UINT32) std::array<UINT8, 16> address;
    };

    static_assert(sizeof(ProtonRedirectTarget) == 20 && offsetof(ProtonRedirectTarget, address) == 4);

    bool addRedirectContext(HANDLE engine, const QHostAddress &address, const GUID &key)
    {
        ProtonRedirectTarget target {};
        if (address.protocol() == QAbstractSocket::IPv4Protocol) {
            target.family = AF_INET;
            const auto network = qToBigEndian(address.toIPv4Address());
            std::memcpy(target.address.data(), &network, sizeof(network));
        } else {
            target.family = AF_INET6;
            const auto bytes = address.toIPv6Address();
            std::memcpy(target.address.data(), bytes.c, target.address.size());
        }
        FWP_BYTE_BLOB data { sizeof(target), reinterpret_cast<UINT8 *>(&target) };
        FWPM_PROVIDER_CONTEXT0 context {};
        context.displayData.name = displayName;
        context.providerContextKey = key;
        context.type = FWPM_GENERAL_CONTEXT;
        context.dataBuffer = &data;
        return success(FwpmProviderContextAdd0(engine, &context, nullptr, nullptr), "add Proton redirect context");
    }

    bool addRedirectLayer(HANDLE engine, const RedirectLayer &layer, const GUID &context, const Policy &policy)
    {
        FWPM_CALLOUT0 callout {};
        callout.calloutKey = layer.callout;
        callout.displayData.name = displayName;
        callout.applicableLayer = layer.layer;
        callout.flags = calloutUsesProviderContext;
        if (!success(FwpmCalloutAdd0(engine, &callout, nullptr, nullptr), "claim Proton redirect callout")) {
            return false;
        }
        FWPM_CALLOUT0 *raw = nullptr;
        const DWORD status = FwpmCalloutGetByKey0(engine, &layer.callout, &raw);
        const WfpMemory<FWPM_CALLOUT0> registered(raw);
        constexpr UINT32 requiredFlags = calloutUsesProviderContext | calloutRegistered;
        if (!success(status, "read Proton redirect callout") || !registered
            || registered->applicableLayer != layer.layer || (registered->flags & requiredFlags) != requiredFlags) {
            return false;
        }
        for (const auto &app : policy.apps) {
            for (const auto protocol : protocols) {
                if (layer.bind && protocol != IPPROTO_UDP) {
                    continue;
                }
                Conditions conditions;
                conditions.application(app);
                conditions.protocol(protocol);
                conditions.flags(FWP_MATCH_FLAGS_NONE_SET, FWP_CONDITION_FLAG_IS_LOOPBACK);
                auto item = filter(layer.layer, redirectKey, conditions, FWP_ACTION_CALLOUT_UNKNOWN, 15);
                item.flags = filterHasProviderContext;
                item.providerContextKey = context;
                item.action.calloutKey = layer.callout;
                if (!success(FwpmFilterAdd0(engine, &item, nullptr, nullptr), "add Proton redirect filter")) {
                    return false;
                }
            }
        }
        return true;
    }

    bool addTunnelPermits(HANDLE engine, const Policy &policy, UINT64 luid,
                          const WindowsAppIncludeFilters::TunnelSources &sources)
    {
        for (const auto &layer : authorizationLayers) {
            const auto &source = layer.ipv6 ? sources.ipv6 : sources.ipv4;
            if (source.isNull()) {
                continue;
            }
            const auto &normalHop = layer.outgoing ? nextHopKey : arrivalKey;
            const auto &reverseHop = layer.outgoing ? arrivalKey : nextHopKey;
            for (const auto &app : policy.apps) {
                for (const auto protocol : protocols) {
                    for (const bool reverse : { false, true }) {
                        Conditions conditions;
                        conditions.application(app);
                        conditions.protocol(protocol);
                        conditions.localAddress(source);
                        conditions.matchInterface(localInterfaceKey, luid);
                        conditions.matchInterface(reverse ? reverseHop : normalHop, luid);
                        if (reverse) {
                            conditions.add(normalHop).type = FWP_EMPTY;
                            conditions.flags(FWP_MATCH_FLAGS_ALL_SET, FWP_CONDITION_FLAG_IS_REAUTHORIZE);
                        }
                        auto item = filter(layer.key, guardKey, conditions, FWP_ACTION_PERMIT, 14);
                        if (!success(FwpmFilterAdd0(engine, &item, nullptr, nullptr), "add Wintun tunnel permit")) {
                            return false;
                        }
                    }
                }
            }
        }
        return true;
    }

    bool addressOnInterface(const QHostAddress &address, UINT64 luid)
    {
        MIB_UNICASTIPADDRESS_ROW row {};
        InitializeUnicastIpAddressEntry(&row);
        row.InterfaceLuid.Value = luid;
        if (address.protocol() == QAbstractSocket::IPv4Protocol) {
            row.Address.Ipv4.sin_family = AF_INET;
            row.Address.Ipv4.sin_addr.s_addr = qToBigEndian(address.toIPv4Address());
        } else {
            row.Address.Ipv6.sin6_family = AF_INET6;
            const auto bytes = address.toIPv6Address();
            std::memcpy(&row.Address.Ipv6.sin6_addr, bytes.c, sizeof(row.Address.Ipv6.sin6_addr));
        }
        return success(GetUnicastIpAddressEntry(&row), "check Wintun source address")
                && row.DadState == IpDadStatePreferred;
    }

    bool endLease(Engine &engine)
    {
        if (!engine) {
            return true;
        }
        const DWORD status = FwpmEngineClose0(engine.get());
        if (status != static_cast<DWORD>(FWP_E_SESSION_ABORTED) && !success(status, "suspend WFP permit lease")) {
            return false;
        }
        engine.release();
        return true;
    }
}

struct WindowsAppIncludeFilters::State
{
    QMutex mutex;
    NativeHandle owner;
    Engine idle;
    Engine guard;
    Engine active;
    Policy policy;
    QByteArray ownerDigest;
};

WindowsAppIncludeFilters::WindowsAppIncludeFilters() : m_state(std::make_unique<State>())
{
}

WindowsAppIncludeFilters::~WindowsAppIncludeFilters()
{
    suspend();
}

bool WindowsAppIncludeFilters::prepareEngine()
{
    QMutexLocker lock(&m_state->mutex);
    if (!m_state->guard && !m_state->idle) {
        m_state->idle = openEngine(false);
    }
    return m_state->guard || m_state->idle;
}

bool WindowsAppIncludeFilters::arm(const QStringList &absoluteExePaths, const QHostAddress &reservedIpv4,
                                   const QHostAddress &reservedIpv6, const QByteArray &owner, Claim claim)
{
    QMutexLocker lock(&m_state->mutex);
    if (owner.size() != ownerSize) {
        return false;
    }
    auto policy = preparePolicy(absoluteExePaths, reservedIpv4, reservedIpv6);
    if (!policy) {
        return success(ERROR_INVALID_PARAMETER, "validate application include policy and owner");
    }
    const auto digest = QCryptographicHash::hash(owner, QCryptographicHash::Sha256);
    const auto preparation = preparationProof(digest);
    const auto &wanted = claim == Claim::Prepare ? preparation : digest;
    if (m_state->guard) {
        if (policy->marker != m_state->policy.marker
            || (m_state->ownerDigest != wanted && (claim == Claim::Prepare || m_state->ownerDigest != preparation))) {
            return success(ERROR_INVALID_STATE, "verify existing application include policy");
        }
        const auto engine = m_state->guard.get();
        Transaction transaction(engine);
        if (!transaction || !verifyOwnedCatalog(engine, *policy, m_state->ownerDigest)
            || !claimCatalogOwner(engine, m_state->ownerDigest, digest, claim, false) || !transaction.commit()) {
            return success(ERROR_INVALID_STATE, "verify existing application include policy");
        }
        m_state->ownerDigest = wanted;
        return true;
    }
    auto ownership = acquireOwnership();
    if (!ownership) {
        return false;
    }
    auto engine = m_state->idle ? std::move(m_state->idle) : openEngine(false);
    if (!engine || !armStaticCatalog(engine.get(), *policy, digest, claim)) {
        return success(ERROR_INVALID_STATE, "arm application include guard");
    }
    m_state->owner = std::move(ownership);
    m_state->guard = std::move(engine);
    m_state->policy = std::move(*policy);
    m_state->ownerDigest = wanted;
    return true;
}

QStringList WindowsAppIncludeFilters::applicationIds() const
{
    QMutexLocker lock(&m_state->mutex);
    QStringList ids;
    if (!m_state->guard) {
        return ids;
    }
    for (const auto &app : m_state->policy.apps) {
        const auto id = QString::fromWCharArray(reinterpret_cast<const wchar_t *>(app.constData()),
                                               app.size() / sizeof(wchar_t) - 1);
        if (!id.isValidUtf16() || id.isEmpty() || id.contains(QChar::Null)) {
            return {};
        }
        ids.append(id);
    }
    return ids;
}

WindowsAppIncludeFilters::Activation WindowsAppIncludeFilters::activate(quint64 tunnelLuid, const TunnelSources &reserved,
                                                                        const TunnelSources &primary)
{
    QMutexLocker lock(&m_state->mutex);
    const auto &policy = m_state->policy;
    if (!m_state->guard || m_state->active || tunnelLuid == 0 || reserved.ipv4 != policy.ipv4
        || !usableAddress(primary.ipv4, QAbstractSocket::IPv4Protocol) || primary.ipv4 == reserved.ipv4
        || primary.ipv6.isNull() != reserved.ipv6.isNull()
        || (!reserved.ipv6.isNull() && (reserved.ipv6 != policy.ipv6 || reserved.ipv6 == primary.ipv6
                                        || !usableAddress(primary.ipv6, QAbstractSocket::IPv6Protocol)))) {
        success(ERROR_INVALID_STATE, "validate WFP permit lease");
        return Activation::Failed;
    }
    for (const auto &sources : { reserved, primary }) {
        if (!addressOnInterface(sources.ipv4, tunnelLuid)
            || (!sources.ipv6.isNull() && !addressOnInterface(sources.ipv6, tunnelLuid))) {
            return Activation::Failed;
        }
    }
    auto engine = openEngine(true);
    if (!engine) {
        return Activation::Failed;
    }
    Transaction transaction(engine.get());
    if (!transaction) {
        return transaction.beginTimedOut() ? Activation::TransactionBusy : Activation::Failed;
    }
    if (!verifyOwnedCatalog(engine.get(), policy, m_state->ownerDigest)) {
        success(ERROR_INVALID_STATE, "verify static guard for WFP permit lease");
        return Activation::Failed;
    }
    if (!addSublayer(engine.get(), redirectKey, reservationWeight)) {
        return Activation::Failed;
    }
    const GUID contextV4 = QUuid::createUuid();
    const GUID contextV6 = QUuid::createUuid();
    if (!addRedirectContext(engine.get(), reserved.ipv4, contextV4)
        || (!reserved.ipv6.isNull() && !addRedirectContext(engine.get(), reserved.ipv6, contextV6))) {
        return Activation::Failed;
    }
    for (const auto &layer : protonRedirectLayers) {
        if (layer.ipv6 && reserved.ipv6.isNull()) {
            continue;
        }
        if (!addRedirectLayer(engine.get(), layer, layer.ipv6 ? contextV6 : contextV4, policy)) {
            return Activation::Failed;
        }
    }
    if (!addTunnelPermits(engine.get(), policy, tunnelLuid, reserved)
        || !addTunnelPermits(engine.get(), policy, tunnelLuid, primary) || !transaction.commit()) {
        return Activation::Failed;
    }
    m_state->active = std::move(engine);
    return Activation::Active;
}

void WindowsAppIncludeFilters::suspend()
{
    QMutexLocker lock(&m_state->mutex);
    endLease(m_state->active);
}

bool WindowsAppIncludeFilters::disarm()
{
    QMutexLocker lock(&m_state->mutex);
    if (!m_state->guard || !m_state->owner || !endLease(m_state->active)) {
        return success(ERROR_INVALID_STATE, "disarm an owned WFP application include policy");
    }
    const auto engine = m_state->guard.get();
    Transaction transaction(engine);
    if (!transaction || !verifyOwnedCatalog(engine, m_state->policy, m_state->ownerDigest)
        || !manageStaticFilters(engine, m_state->policy, CatalogAction::remove) || !removeCatalogObjects(engine, true)
        || !transaction.commit()) {
        return false;
    }
    m_state->idle = std::move(m_state->guard);
    m_state->owner.reset();
    m_state->policy = {};
    m_state->ownerDigest.clear();
    return true;
}

bool WindowsAppIncludeFilters::isDisarmed()
{
    const auto engine = openEngine(false);
    if (!engine) {
        return false;
    }
    FWPM_PROVIDER0 *raw = nullptr;
    const auto status = FwpmProviderGetByKey0(engine.get(), &providerKey, &raw);
    const WfpMemory<FWPM_PROVIDER0> provider(raw);
    return status == static_cast<DWORD>(FWP_E_PROVIDER_NOT_FOUND);
}

std::optional<bool> WindowsAppIncludeFilters::ownsCatalog(const QByteArray &owner)
{
    const auto engine = openEngine(false);
    if (!engine || owner.size() != ownerSize) {
        return std::nullopt;
    }
    const auto digest = readCatalogOwnerDigest(engine.get());
    if (!digest || (digest->isEmpty() && !isDisarmed())) {
        return std::nullopt;
    }
    const auto proof = QCryptographicHash::hash(owner, QCryptographicHash::Sha256);
    return *digest == proof || *digest == preparationProof(proof);
}

bool WindowsAppIncludeFilters::removeOwnedCatalog(const QByteArray &owner, bool preparationOnly)
{
    if ((preparationOnly || !owner.isEmpty()) && owner.size() != ownerSize) {
        return success(ERROR_INVALID_PARAMETER, "validate application include owner");
    }
    const auto ownership = acquireOwnership();
    const auto engine = ownership ? openEngine(false) : Engine {};
    if (!engine) {
        return false;
    }
    Transaction transaction(engine.get());
    if (!transaction) {
        return false;
    }
    FWPM_PROVIDER0 *raw = nullptr;
    const auto status = FwpmProviderGetByKey0(engine.get(), &providerKey, &raw);
    const WfpMemory<FWPM_PROVIDER0> provider(raw);
    if (status == static_cast<DWORD>(FWP_E_PROVIDER_NOT_FOUND)) {
        return true;
    }
    if (!success(status, "read WFP policy provider") || !checkCatalogProvider(provider.get())) {
        return false;
    }
    const auto &data = provider->providerData;
    const auto size = catalogMarkerPrefix.size() + QCryptographicHash::hashLength(QCryptographicHash::Sha256);
    if (!catalogMatches(data.data && data.size == size, "provider marker length")) {
        return false;
    }
    const auto marker = QByteArray::fromRawData(reinterpret_cast<const char *>(data.data), data.size);
    if (!catalogMatches(marker.startsWith(catalogMarkerPrefix), "provider marker version")
        || !checkSublayer(engine.get(), guardKey, guardWeight, marker)
        || !checkSublayer(engine.get(), reservationKey, reservationWeight, marker)) {
        return false;
    }
    const auto ownerDigest = readCatalogOwnerDigest(engine.get());
    if (!ownerDigest) {
        return false;
    }
    if (!owner.isEmpty()) {
        const auto proof = QCryptographicHash::hash(owner, QCryptographicHash::Sha256);
        if (preparationOnly && *ownerDigest == proof) {
            return true;
        }
        if (!catalogMatches(*ownerDigest == proof || *ownerDigest == preparationProof(proof), "owner proof")) {
            return false;
        }
    }
    std::vector<GUID> filters;
    if (!collectCatalogFilters(engine.get(), marker, filters)) {
        return false;
    }
    for (const auto &key : filters) {
        if (!success(FwpmFilterDeleteByKey0(engine.get(), &key), "remove owned WFP static filter")) {
            return false;
        }
    }
    return removeCatalogObjects(engine.get(), !ownerDigest->isEmpty()) && transaction.commit();
}
