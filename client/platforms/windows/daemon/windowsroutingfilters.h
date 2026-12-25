#ifndef WINDOWSROUTINGFILTERS_H
#define WINDOWSROUTINGFILTERS_H

#include <winsock2.h>

#include <windows.h>

#include <cstdint>
#include <fwpmu.h>
#include <initializer_list>
#include <iterator>
#include <sddl.h>

#include <QScopeGuard>
#include <QString>

namespace WindowsRoutingFilters
{
    inline constexpr GUID transitionKey { 0x82d38b53, 0xecdb, 0x43ac, { 0xb3, 0x8c, 0xaa, 0x9b, 0x85, 0x11, 0xae, 0x5c } };

    inline DWORD installTransition(HANDLE engine)
    {
        wchar_t name[] = L"AmneziaVPN Xray transition";
        FWPM_SUBLAYER0 sublayer {};
        sublayer.subLayerKey = transitionKey;
        sublayer.displayData.name = name;
        sublayer.weight = UINT16_MAX;
        if (const auto result = FwpmSubLayerAdd0(engine, &sublayer, nullptr); result != ERROR_SUCCESS) {
            return result;
        }
        FWPM_FILTER_CONDITION0 external {};
        external.fieldKey = FWPM_CONDITION_FLAGS;
        external.matchType = FWP_MATCH_FLAGS_NONE_SET;
        external.conditionValue.type = FWP_UINT32;
        external.conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
        FWPM_FILTER0 filter {};
        filter.displayData.name = name;
        filter.subLayerKey = sublayer.subLayerKey;
        filter.action.type = FWP_ACTION_BLOCK;
        filter.flags = FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
        filter.weight.type = FWP_EMPTY;
        filter.numFilterConditions = 1;
        filter.filterCondition = &external;
        for (const auto &layer : { FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6 }) {
            filter.layerKey = layer;
            if (const auto result = FwpmFilterAdd0(engine, &filter, nullptr, nullptr); result != ERROR_SUCCESS) {
                return result;
            }
        }
        return ERROR_SUCCESS;
    }

    template<typename Install> bool withSystemUplink(const QString &program, quint64 uplink, Install install)
    {
        FWP_BYTE_BLOB *app = nullptr;
        if (FwpmGetAppIdFromFileName0(reinterpret_cast<LPCWSTR>(program.utf16()), &app) != ERROR_SUCCESS) {
            return false;
        }
        const auto freeApp = qScopeGuard([&] { FwpmFreeMemory0(reinterpret_cast<void **>(&app)); });
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        ULONG size = 0;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;0x1;;;SY)", SDDL_REVISION_1, &descriptor,
                                                                  &size)) {
            return false;
        }
        const auto freeDescriptor = qScopeGuard([&] { LocalFree(descriptor); });
        FWP_BYTE_BLOB system { size, static_cast<UINT8 *>(descriptor) };
        FWPM_FILTER_CONDITION0 conditions[4] {};
        conditions[0].fieldKey = FWPM_CONDITION_ALE_APP_ID;
        conditions[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
        conditions[0].conditionValue.byteBlob = app;
        conditions[1].fieldKey = FWPM_CONDITION_ALE_USER_ID;
        conditions[1].conditionValue.type = FWP_SECURITY_DESCRIPTOR_TYPE;
        conditions[1].conditionValue.sd = &system;
        conditions[2].fieldKey = FWPM_CONDITION_IP_NEXTHOP_INTERFACE;
        conditions[2].conditionValue.type = FWP_UINT64;
        conditions[2].conditionValue.uint64 = &uplink;
        return install(conditions);
    }

    inline bool installDirectRelay(HANDLE engine, const GUID &sublayer, const QString &program, quint64 uplink,
                                   uint8_t weight)
    {
        return withSystemUplink(program, uplink, [&](auto &conditions) {
            conditions[3].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
            conditions[3].conditionValue.type = FWP_UINT8;
            wchar_t name[] = L"AmneziaVPN Directly";
            FWPM_FILTER0 filter {};
            filter.displayData.name = name;
            filter.action.type = FWP_ACTION_PERMIT;
            filter.subLayerKey = sublayer;
            filter.weight.type = FWP_UINT8;
            filter.weight.uint8 = weight;
            filter.numFilterConditions = std::size(conditions);
            filter.filterCondition = conditions;
            for (const auto &layer : { FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6 }) {
                filter.layerKey = layer;
                for (const auto protocol : { IPPROTO_TCP, IPPROTO_UDP }) {
                    conditions[3].conditionValue.uint8 = static_cast<UINT8>(protocol);
                    if (FwpmFilterAdd0(engine, &filter, nullptr, nullptr) != ERROR_SUCCESS) {
                        return false;
                    }
                }
            }
            return true;
        });
    }
}

#endif
