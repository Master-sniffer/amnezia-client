#include "ifwPreviousRelease.h"

#include <windows.h>

#include <bcrypt.h>
#include <objbase.h>
#include <shlobj.h>
#include <softpub.h>
#include <winhttp.h>
#include <wintrust.h>

#include <array>
#include <chrono>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace
{
    namespace fs = std::filesystem;

    constexpr wchar_t PackageName[] = L"AmneziaVPN_5.1.1.10_windows_x64.exe";
    constexpr wchar_t ReleasePath[] =
            L"/amnezia-vpn/amnezia-client/releases/download/5.1.1.10/AmneziaVPN_5.1.1.10_windows_x64.exe";
    constexpr DWORD PackageSize = 116049160;
    constexpr std::string_view PackageSha256 = "58ecdebd470cf74b5db081d18f0ab310d618b17f6defb55ce07804493c129d19";
    constexpr std::string_view GuiSha256 = "7114323399037c88b2e3200a87a3ba4e89e06e0ec33f918d0e0cbc7299fe134c";
    constexpr std::string_view ServiceSha256 = "5554c81ada3029497e15730cb7ad5e5cb40c8b64fd73cf4d357cba9e8bac756f";
    constexpr DWORD BlockSize = 64 * 1024;

    using FileHandle = std::unique_ptr<void, decltype(&CloseHandle)>;
    using HttpHandle = std::unique_ptr<void, decltype(&WinHttpCloseHandle)>;

    FileHandle openForRead(const fs::path &path)
    {
        const auto handle = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                        FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        FileHandle file(handle == INVALID_HANDLE_VALUE ? nullptr : handle, CloseHandle);
        BY_HANDLE_FILE_INFORMATION info {};
        if (!file || GetFileType(file.get()) != FILE_TYPE_DISK || !GetFileInformationByHandle(file.get(), &info)
            || (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
            file.reset();
        }
        return file;
    }

    bool hasPackageSize(HANDLE file)
    {
        LARGE_INTEGER size {};
        return GetFileSizeEx(file, &size) && size.QuadPart == PackageSize;
    }

    bool hasDigest(HANDLE file, std::string_view expected)
    {
        BCRYPT_ALG_HANDLE algorithm = nullptr;
        if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) {
            return false;
        }
        const auto closeAlgorithm = [](BCRYPT_ALG_HANDLE handle) { BCryptCloseAlgorithmProvider(handle, 0); };
        const std::unique_ptr<void, decltype(closeAlgorithm)> algorithmOwner(algorithm, closeAlgorithm);

        BCRYPT_HASH_HANDLE hash = nullptr;
        if (BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0) < 0) {
            return false;
        }
        const std::unique_ptr<void, decltype(&BCryptDestroyHash)> hashOwner(hash, BCryptDestroyHash);

        std::array<BYTE, BlockSize> block;
        for (;;) {
            DWORD read = 0;
            if (!ReadFile(file, block.data(), BlockSize, &read, nullptr)) {
                return false;
            }
            if (!read) {
                break;
            }
            if (BCryptHashData(hash, block.data(), read, 0) < 0) {
                return false;
            }
        }

        std::array<BYTE, 32> digest;
        if (BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0) < 0) {
            return false;
        }
        constexpr char hex[] = "0123456789abcdef";
        std::array<char, digest.size() * 2> actual;
        for (size_t i = 0; i < digest.size(); ++i) {
            actual[2 * i] = hex[digest[i] >> 4];
            actual[2 * i + 1] = hex[digest[i] & 15];
        }
        return std::string_view(actual.data(), actual.size()) == expected;
    }

    bool hasTrustedSignature(const fs::path &path, HANDLE file)
    {
        if (!SetFilePointerEx(file, LARGE_INTEGER {}, nullptr, FILE_BEGIN)) {
            return false;
        }

        WINTRUST_FILE_INFO fileInfo {};
        fileInfo.cbStruct = sizeof(fileInfo);
        fileInfo.pcwszFilePath = path.c_str();
        fileInfo.hFile = file;

        WINTRUST_DATA data {};
        data.cbStruct = sizeof(data);
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.pFile = &fileInfo;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
        GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        const auto noWindow = reinterpret_cast<HWND>(INVALID_HANDLE_VALUE);
        const LONG result = WinVerifyTrust(noWindow, &action, &data);
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(noWindow, &action, &data);
        return result == ERROR_SUCCESS;
    }

    fs::path cachedPackagePath()
    {
        PWSTR folder = nullptr;
        const auto result = SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &folder);
        const std::unique_ptr<wchar_t, decltype(&CoTaskMemFree)> folderOwner(folder, CoTaskMemFree);
        if (FAILED(result) || !folder) {
            return {};
        }
        return fs::path(folder) / L"AmneziaVPN" / L"Installers" / PackageName;
    }

    template<typename Read> bool receivePackage(HANDLE output, Read read)
    {
        std::array<BYTE, BlockSize> block;
        DWORD received = 0;
        for (;;) {
            DWORD count = 0;
            if (!read(block.data(), BlockSize, &count) || count > PackageSize - received) {
                return false;
            }
            if (!count) {
                return received == PackageSize;
            }
            DWORD written = 0;
            if (!WriteFile(output, block.data(), count, &written, nullptr) || written != count) {
                return false;
            }
            received += count;
        }
    }

    bool downloadPackage(HANDLE output)
    {
        const HttpHandle session(WinHttpOpen(L"AmneziaVPN Setup", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                             WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0),
                                 WinHttpCloseHandle);
        if (!session || !WinHttpSetTimeouts(session.get(), 10000, 15000, 15000, 30000)) {
            return false;
        }
        const HttpHandle connection(WinHttpConnect(session.get(), L"github.com", INTERNET_DEFAULT_HTTPS_PORT, 0),
                                    WinHttpCloseHandle);
        if (!connection) {
            return false;
        }
        const HttpHandle request(WinHttpOpenRequest(connection.get(), L"GET", ReleasePath, nullptr, WINHTTP_NO_REFERER,
                                                    WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE),
                                 WinHttpCloseHandle);
        DWORD disabledFeatures = WINHTTP_DISABLE_AUTHENTICATION | WINHTTP_DISABLE_COOKIES;
        DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
        DWORD maxRedirects = 5;
        if (!request
            || !WinHttpSetOption(request.get(), WINHTTP_OPTION_DISABLE_FEATURE, &disabledFeatures,
                                 sizeof(disabledFeatures))
            || !WinHttpSetOption(request.get(), WINHTTP_OPTION_REDIRECT_POLICY, &redirectPolicy, sizeof(redirectPolicy))
            || !WinHttpSetOption(request.get(), WINHTTP_OPTION_MAX_HTTP_AUTOMATIC_REDIRECTS, &maxRedirects,
                                 sizeof(maxRedirects))
            || !WinHttpSendRequest(request.get(), WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0)
            || !WinHttpReceiveResponse(request.get(), nullptr)) {
            return false;
        }
        DWORD status = 0;
        DWORD statusSize = sizeof(status);
        if (!WinHttpQueryHeaders(request.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                 WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize, WINHTTP_NO_HEADER_INDEX)
            || status != HTTP_STATUS_OK) {
            return false;
        }
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::minutes(10);
        return receivePackage(output, [&request, deadline](BYTE *data, DWORD size, DWORD *read) {
            return std::chrono::steady_clock::now() < deadline && WinHttpReadData(request.get(), data, size, read);
        });
    }

    struct PendingPackage
    {
        fs::path path;
        FileHandle file;

        ~PendingPackage()
        {
            file.reset();
            if (!path.empty()) {
                DeleteFileW(path.c_str());
            }
        }
    };

    template<typename Write> bool stagePackage(const fs::path &destination, Write write)
    {
        GUID id {};
        std::array<wchar_t, 39> name {};
        if (FAILED(CoCreateGuid(&id)) || !StringFromGUID2(id, name.data(), static_cast<int>(name.size()))) {
            return false;
        }
        auto path = destination.parent_path() / (std::wstring(name.data()) + L".pending.exe");
        const auto handle =
                CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (handle == INVALID_HANDLE_VALUE) {
            return false;
        }
        PendingPackage pending { std::move(path), FileHandle(handle, CloseHandle) };
        const bool flushed = write(pending.file.get()) && FlushFileBuffers(pending.file.get());
        pending.file.reset();
        if (!flushed || !ifw::isKnownPreviousPackage(pending.path)
            || !MoveFileExW(pending.path.c_str(), destination.c_str(), MOVEFILE_WRITE_THROUGH)) {
            return false;
        }
        pending.path.clear();
        return true;
    }

    bool stageLocalPackage(const fs::path &source, const fs::path &destination)
    {
        const auto input = openForRead(source);
        if (!input || !hasPackageSize(input.get())) {
            return false;
        }
        return stagePackage(destination, [&input](HANDLE output) {
            return receivePackage(output, [&input](BYTE *data, DWORD size, DWORD *read) {
                return ReadFile(input.get(), data, size, read, nullptr);
            });
        });
    }
}

namespace ifw
{
    bool hasKnownPreviousRelease(const fs::path &root)
    {
        if (!root.is_absolute()) {
            return false;
        }
        const auto gui = openForRead(root / L"AmneziaVPN.exe");
        const auto service = openForRead(root / L"AmneziaVPN-service.exe");
        return gui && service && hasDigest(gui.get(), GuiSha256) && hasDigest(service.get(), ServiceSha256);
    }

    bool stagePreviousRelease(const fs::path &installerPath, const fs::path &destination)
    {
        if (!installerPath.is_absolute() || !destination.is_absolute()
            || GetFileAttributesW(destination.c_str()) != INVALID_FILE_ATTRIBUTES
            || GetLastError() != ERROR_FILE_NOT_FOUND) {
            return false;
        }
        if (stageLocalPackage(installerPath.parent_path() / PackageName, destination)) {
            return true;
        }
        const auto cachedPackage = cachedPackagePath();
        if (!cachedPackage.empty() && stageLocalPackage(cachedPackage, destination)) {
            return true;
        }
        return stagePackage(destination, downloadPackage);
    }

    bool isKnownPreviousPackage(const fs::path &package)
    {
        if (!package.is_absolute()) {
            return false;
        }
        const auto file = openForRead(package);
        return file && hasPackageSize(file.get()) && hasDigest(file.get(), PackageSha256)
                && hasTrustedSignature(package, file.get());
    }
}
