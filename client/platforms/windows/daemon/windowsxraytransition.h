#ifndef WINDOWSXRAYTRANSITION_H
#define WINDOWSXRAYTRANSITION_H

#include <windows.h>

#include <cstdint>
#include <fwpmu.h>
#include <initializer_list>

namespace WindowsXrayTransition
{
    inline constexpr GUID key { 0x82d38b53, 0xecdb, 0x43ac, { 0xb3, 0x8c, 0xaa, 0x9b, 0x85, 0x11, 0xae, 0x5c } };

    inline DWORD install(HANDLE engine)
    {
        wchar_t name[] = L"AmneziaVPN Xray transition";
        FWPM_SUBLAYER0 sublayer {};
        sublayer.subLayerKey = key;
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
}

#endif
