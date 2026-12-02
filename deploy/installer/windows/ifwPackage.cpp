#include "ifwPackage.h"

#ifndef NOMINMAX
    #define NOMINMAX
#endif
#include <windows.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <memory>
#include <system_error>

namespace
{
    const auto packageResourceId = MAKEINTRESOURCEW(101);
    const auto packageResourceType = reinterpret_cast<LPCWSTR>(RT_RCDATA);
    constexpr auto maxPackageSize = static_cast<DWORD>(std::numeric_limits<LONG>::max());
    constexpr DWORD writeChunkSize = 1024 * 1024;

    using FileHandle = std::unique_ptr<void, decltype(&CloseHandle)>;

    struct PackageBytes
    {
        const unsigned char *data = nullptr;
        DWORD size = 0;
    };

    HRSRC packageResource(HMODULE module = nullptr)
    {
        return FindResourceW(module, packageResourceId, packageResourceType);
    }

    PackageBytes packageBytes()
    {
        const auto resource = packageResource();
        if (!resource) {
            return {};
        }
        const auto size = SizeofResource(nullptr, resource);
        const auto loaded = LoadResource(nullptr, resource);
        const auto *bytes = loaded ? static_cast<const unsigned char *>(LockResource(loaded)) : nullptr;
        return bytes && size > 0 && size <= maxPackageSize ? PackageBytes { bytes, size } : PackageBytes {};
    }

    bool canAttachPackage(const std::filesystem::path &bootstrap)
    {
        const auto module =
                LoadLibraryExW(bootstrap.c_str(), nullptr, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
        if (!module) {
            return false;
        }

        const auto error = packageResource(module) ? ERROR_SUCCESS : GetLastError();
        FreeLibrary(module);
        return error == ERROR_RESOURCE_DATA_NOT_FOUND || error == ERROR_RESOURCE_TYPE_NOT_FOUND
                || error == ERROR_RESOURCE_NAME_NOT_FOUND;
    }
}

namespace ifw
{
    bool attachPackage(const std::filesystem::path &bootstrap, const std::filesystem::path &payload)
    {
        std::error_code pathError;
        const auto bootstrapPath = std::filesystem::absolute(bootstrap, pathError);
        if (pathError || !canAttachPackage(bootstrapPath)) {
            return false;
        }

        const auto file = CreateFileW(payload.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                      FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE) {
            return false;
        }
        const FileHandle payloadFile(file, CloseHandle);

        LARGE_INTEGER size {};
        if (!GetFileSizeEx(payloadFile.get(), &size) || size.QuadPart <= 0 || size.QuadPart > maxPackageSize) {
            return false;
        }

        const FileHandle mapping(CreateFileMappingW(payloadFile.get(), nullptr, PAGE_READONLY, 0, 0, nullptr),
                                 CloseHandle);
        if (!mapping) {
            return false;
        }
        const std::unique_ptr<void, decltype(&UnmapViewOfFile)> bytes(
                MapViewOfFile(mapping.get(), FILE_MAP_READ, 0, 0, 0), UnmapViewOfFile);
        if (!bytes) {
            return false;
        }

        const auto update = BeginUpdateResourceW(bootstrapPath.c_str(), FALSE);
        if (!update) {
            return false;
        }

        const auto language = MAKELANGID(LANG_NEUTRAL, SUBLANG_NEUTRAL);
        const bool updated = UpdateResourceW(update, packageResourceType, packageResourceId, language, bytes.get(),
                                             static_cast<DWORD>(size.QuadPart));
        const auto finished = EndUpdateResourceW(update, updated ? FALSE : TRUE);
        return updated && finished;
    }

    bool extractPackage(const std::filesystem::path &path)
    {
        const auto [bytes, size] = packageBytes();
        if (!bytes) {
            return false;
        }

        const auto file = CreateFileW(path.c_str(), GENERIC_WRITE | DELETE, 0, nullptr, CREATE_NEW,
                                      FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE) {
            return false;
        }
        const FileHandle extractedFile(file, CloseHandle);

        DWORD offset = 0;
        while (offset < size) {
            DWORD written = 0;
            const auto chunk = std::min(size - offset, writeChunkSize);
            if (!WriteFile(extractedFile.get(), bytes + offset, chunk, &written, nullptr) || written == 0) {
                break;
            }
            offset += written;
        }
        if (offset == size && FlushFileBuffers(extractedFile.get())) {
            return true;
        }

        FILE_DISPOSITION_INFO discard { TRUE };
        SetFileInformationByHandle(extractedFile.get(), FileDispositionInfo, &discard, sizeof(discard));
        return false;
    }

    bool matchesPackage(const std::filesystem::path &path)
    {
        const auto [bytes, size] = packageBytes();
        const auto file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                      FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        const FileHandle input(file == INVALID_HANDLE_VALUE ? nullptr : file, CloseHandle);
        LARGE_INTEGER length {};
        if (!bytes || !input || !GetFileSizeEx(input.get(), &length) || length.QuadPart != size) {
            return false;
        }

        std::array<unsigned char, 65536> block;
        for (DWORD offset = 0; offset < size;) {
            const auto chunk = std::min(size - offset, static_cast<DWORD>(block.size()));
            DWORD read = 0;
            if (!ReadFile(input.get(), block.data(), chunk, &read, nullptr) || read != chunk
                || std::memcmp(block.data(), bytes + offset, chunk) != 0) {
                return false;
            }
            offset += read;
        }
        return true;
    }

    bool hasPackage()
    {
        return packageResource() != nullptr;
    }
}
