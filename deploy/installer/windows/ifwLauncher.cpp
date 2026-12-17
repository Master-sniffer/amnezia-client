#include "ifwPackage.h"
#include "ifwPreviousRelease.h"
#include "ifwServiceStart.h"

#include <windows.h>

#include <sddl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <tlhelp32.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <vector>

namespace
{
    namespace fs = std::filesystem;
    using namespace std::chrono_literals;

    constexpr wchar_t serviceName[] = L"AmneziaVPN-service";
    constexpr wchar_t maintenanceTool[] = L"maintenancetool.exe";
    constexpr wchar_t maintenanceData[] = L"maintenancetool.dat";
    constexpr wchar_t previousPackageName[] = L"AmneziaVPN-previous-ifw.exe";
    constexpr wchar_t newPackageName[] = L"AmneziaVPN-ifw.exe";
    constexpr wchar_t recoverArgument[] = L"--recover-previous-ifw";
    constexpr wchar_t watchArgument[] = L"--watch-ifw";
    constexpr wchar_t previousPurgeArgument[] = L"AmneziaPurgePrevious=true";
    constexpr wchar_t previousVersion[] = L"5.1.1.10";
    constexpr wchar_t installMutexName[] = L"Global\\AmneziaVPN-IFW";

    struct CloseHandleDeleter
    {
        void operator()(HANDLE handle) const
        {
            CloseHandle(handle);
        }
    };

    struct CloseServiceDeleter
    {
        void operator()(SC_HANDLE handle) const
        {
            CloseServiceHandle(handle);
        }
    };

    using ProcessHandle = std::unique_ptr<void, CloseHandleDeleter>;
    using ServiceHandle = std::unique_ptr<std::remove_pointer_t<SC_HANDLE>, CloseServiceDeleter>;

    struct ProcessIdentity
    {
        std::array<BYTE, SECURITY_MAX_SID_SIZE> user {};
        DWORD session = 0;
        TOKEN_ELEVATION_TYPE type = TokenElevationTypeDefault;
        TOKEN_ELEVATION elevation {};
    };

    std::optional<ProcessIdentity> processIdentity(HANDLE process)
    {
        HANDLE token = nullptr;
        if (!OpenProcessToken(process, TOKEN_QUERY, &token)) {
            return std::nullopt;
        }
        const ProcessHandle handle(token);
        ProcessIdentity identity;
        alignas(TOKEN_USER) std::array<BYTE, sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE> user;
        DWORD length = 0;
        if (!GetTokenInformation(token, TokenUser, user.data(), static_cast<DWORD>(user.size()), &length)
            || !GetTokenInformation(token, TokenSessionId, &identity.session, sizeof(identity.session), &length)
            || !GetTokenInformation(token, TokenElevationType, &identity.type, sizeof(identity.type), &length)
            || !GetTokenInformation(token, TokenElevation, &identity.elevation, sizeof(identity.elevation), &length)
            || !CopySid(static_cast<DWORD>(identity.user.size()), identity.user.data(),
                        reinterpret_cast<const TOKEN_USER *>(user.data())->User.Sid)) {
            return std::nullopt;
        }
        return identity;
    }

    bool canPreauthorizeUpgrade()
    {
        if (GetConsoleWindow()) {
            return false;
        }
        const auto identity = processIdentity(GetCurrentProcess());
        if (!identity || identity->type != TokenElevationTypeLimited || identity->elevation.TokenIsElevated) {
            return false;
        }

        const auto station = GetProcessWindowStation();
        USEROBJECTFLAGS flags {};
        DWORD length = 0;
        if (!station || !GetUserObjectInformationW(station, UOI_FLAGS, &flags, sizeof(flags), &length)
            || !(flags.dwFlags & WSF_VISIBLE)) {
            return false;
        }

        constexpr DWORD consentOnSecureDesktop = 2;
        constexpr DWORD consentOnInteractiveDesktop = 4;
        constexpr DWORD consentForNonWindowsBinaries = 5;
        DWORD behavior = 0;
        length = sizeof(behavior);
        return RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
                            L"ConsentPromptBehaviorAdmin", RRF_RT_REG_DWORD, nullptr, &behavior, &length)
                == ERROR_SUCCESS
                && (behavior == consentOnSecureDesktop || behavior == consentOnInteractiveDesktop
                    || behavior == consentForNonWindowsBinaries);
    }

    fs::path processImage(HANDLE process)
    {
        std::wstring path(32768, L'\0');
        DWORD length = static_cast<DWORD>(path.size());
        return QueryFullProcessImageNameW(process, 0, path.data(), &length) ? fs::path(path.substr(0, length))
                                                                            : fs::path();
    }

    bool wasStartedBy(DWORD process, DWORD parent)
    {
        const HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snapshot == INVALID_HANDLE_VALUE) {
            return false;
        }
        const ProcessHandle handle(snapshot);
        PROCESSENTRY32W entry {};
        entry.dwSize = sizeof(entry);
        for (BOOL more = Process32FirstW(snapshot, &entry); more; more = Process32NextW(snapshot, &entry)) {
            if (entry.th32ProcessID == process) {
                return entry.th32ParentProcessID == parent;
            }
        }
        return false;
    }

    std::uintptr_t numericArgument(std::wstring_view argument)
    {
        std::uintptr_t value = 0;
        for (const wchar_t digit : argument) {
            if (digit < L'0' || digit > L'9') {
                return 0;
            }
            const auto part = static_cast<std::uintptr_t>(digit - L'0');
            if (value > (std::numeric_limits<std::uintptr_t>::max() - part) / 10) {
                return 0;
            }
            value = value * 10 + part;
        }
        return value;
    }

    ProcessHandle duplicateHandle(HANDLE process, std::wstring_view argument, DWORD access)
    {
        const auto value = numericArgument(argument);
        HANDLE duplicate = nullptr;
        if (!value || value == std::numeric_limits<std::uintptr_t>::max()
            || !DuplicateHandle(process, reinterpret_cast<HANDLE>(value), GetCurrentProcess(), &duplicate, access,
                                FALSE, 0)) {
            return {};
        }
        return ProcessHandle(duplicate);
    }

    ProcessHandle lockInstallation()
    {
        SetLastError(ERROR_SUCCESS);
        ProcessHandle lock(CreateMutexW(nullptr, TRUE, installMutexName));
        if (GetLastError() == ERROR_ALREADY_EXISTS) {
            return {};
        }
        return lock;
    }

    fs::path applicationPath()
    {
        std::wstring path(32768, L'\0');
        const auto length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
        return length > 0 && length < path.size() ? fs::path(path.substr(0, length)) : fs::path();
    }

    fs::path programFilesRoot(REFKNOWNFOLDERID folder)
    {
        PWSTR path = nullptr;
        if (FAILED(SHGetKnownFolderPath(folder, KF_FLAG_DEFAULT_PATH, nullptr, &path))) {
            return {};
        }
        const fs::path root = fs::path(path) / L"AmneziaVPN";
        CoTaskMemFree(path);
        return root;
    }

    bool samePath(const fs::path &left, const fs::path &right)
    {
        return _wcsicmp(left.lexically_normal().make_preferred().c_str(),
                        right.lexically_normal().make_preferred().c_str())
                == 0;
    }

    bool keepsInstallRoot(const std::vector<std::wstring> &arguments, const fs::path &root)
    {
        for (size_t index = 0; index < arguments.size(); ++index) {
            const std::wstring_view argument(arguments[index]);
            if (argument == L"--root" || argument == L"-t") {
                if (++index >= arguments.size() || !samePath(arguments[index], root)) {
                    return false;
                }
                continue;
            }
            const auto equals = argument.find(L'=');
            if (equals != std::wstring_view::npos) {
                const auto option = argument.substr(0, equals);
                if ((option == L"--root" || option == L"-t" || option == L"TargetDir")
                    && !samePath(argument.substr(equals + 1), root)) {
                    return false;
                }
            }
        }
        return true;
    }

    std::wstring value(HKEY key, const std::wstring &subkey, LPCWSTR name)
    {
        std::array<wchar_t, 32768> buffer {};
        DWORD length = sizeof(buffer);
        if (RegGetValueW(key, subkey.c_str(), name, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, nullptr, buffer.data(), &length)
            != ERROR_SUCCESS) {
            return {};
        }
        return buffer.data();
    }

    std::vector<std::wstring> argumentsOf(const std::wstring &command)
    {
        int count = 0;
        LPWSTR *arguments = CommandLineToArgvW(command.c_str(), &count);
        if (!arguments) {
            return {};
        }
        std::vector<std::wstring> result(arguments, arguments + count);
        LocalFree(arguments);
        return result;
    }

    fs::path serviceImage()
    {
        const auto command =
                value(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\AmneziaVPN-service", L"ImagePath");
        if (command.empty()) {
            return {};
        }
        if (command.front() != L'\"') {
            return command;
        }
        const auto arguments = argumentsOf(command);
        return arguments.size() == 1 ? fs::path(arguments.front()) : fs::path(command);
    }

    bool registeredIfw(const fs::path &root, std::wstring_view version)
    {
        constexpr wchar_t uninstallKey[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
        HKEY key = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, uninstallKey, 0, KEY_READ | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS) {
            return false;
        }

        bool result = false;
        for (DWORD index = 0; !result; ++index) {
            wchar_t name[256];
            DWORD length = std::size(name);
            if (RegEnumKeyExW(key, index, name, &length, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
                break;
            }
            if (value(key, name, L"DisplayName") != L"AmneziaVPN" || value(key, name, L"DisplayVersion") != version
                || !samePath(value(key, name, L"InstallLocation"), root)) {
                continue;
            }
            const auto command = value(key, name, L"UninstallString");
            const auto arguments = command.empty() ? std::vector<std::wstring>() : argumentsOf(command);
            result = !arguments.empty() && samePath(arguments.front(), root / maintenanceTool);
        }
        RegCloseKey(key);
        return result;
    }

    bool serviceRunning(const fs::path &root, bool start)
    {
        if (!samePath(serviceImage(), root / L"AmneziaVPN-service.exe")) {
            return false;
        }
        const ServiceHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
        if (!manager) {
            return false;
        }
        const ServiceHandle service(
                OpenServiceW(manager.get(), serviceName, SERVICE_QUERY_STATUS | (start ? SERVICE_START : 0)));
        if (!service) {
            return false;
        }
        if (!start) {
            SERVICE_STATUS status {};
            return QueryServiceStatus(service.get(), &status) && status.dwCurrentState == SERVICE_RUNNING;
        }
        return ifw::ensurePreviousServiceRunning(
                [&](SERVICE_STATUS &status) { return QueryServiceStatus(service.get(), &status) != FALSE; },
                [&](bool retry) -> DWORD {
                    if (retry
                        && (!samePath(serviceImage(), root / L"AmneziaVPN-service.exe")
                            || !ifw::hasKnownPreviousRelease(root))) {
                        return ERROR_INSTALL_PACKAGE_REJECTED;
                    }
                    return StartServiceW(service.get(), 0, nullptr) ? ERROR_SUCCESS : GetLastError();
                },
                [] { std::this_thread::sleep_for(250ms); });
    }

    std::wstring joinArguments(const std::vector<std::wstring> &arguments)
    {
        std::wstring command;
        for (const auto &argument : arguments) {
            if (!command.empty()) {
                command += L' ';
            }
            command += L'\"';
            size_t slashes = 0;
            for (const wchar_t character : argument) {
                if (character == L'\\') {
                    ++slashes;
                } else {
                    command.append(character == L'\"' ? 2 * slashes + 1 : slashes, L'\\');
                    command += character;
                    slashes = 0;
                }
            }
            command.append(2 * slashes, L'\\');
            command += L'\"';
        }
        return command;
    }

    DWORD waitForProcess(HANDLE handle)
    {
        DWORD code = ERROR_INSTALL_FAILURE;
        if (WaitForSingleObject(handle, INFINITE) == WAIT_OBJECT_0 && GetExitCodeProcess(handle, &code)) {
            return code;
        }
        return ERROR_INSTALL_FAILURE;
    }

    struct ChildProcess
    {
        ProcessHandle process;
        ProcessHandle thread;
        DWORD error = ERROR_SUCCESS;
    };

    ChildProcess launch(const fs::path &executable, std::vector<std::wstring> arguments, DWORD flags = 0)
    {
        arguments.insert(arguments.begin(), executable.native());
        auto command = joinArguments(arguments);
        STARTUPINFOW startup {};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION process {};
        const auto workingDirectory = executable.parent_path();
        if (!CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, FALSE, flags, nullptr,
                            workingDirectory.c_str(), &startup, &process)) {
            return { {}, {}, GetLastError() };
        }
        return { ProcessHandle(process.hProcess), ProcessHandle(process.hThread) };
    }

    DWORD run(const fs::path &executable, const std::vector<std::wstring> &arguments)
    {
        const auto child = launch(executable, arguments);
        return child.process ? waitForProcess(child.process.get()) : child.error;
    }

    ProcessHandle launchElevated(const fs::path &executable, const std::vector<std::wstring> &arguments)
    {
        const auto command = joinArguments(arguments);
        SHELLEXECUTEINFOW execution {};
        execution.cbSize = sizeof(execution);
        execution.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
        execution.lpVerb = L"runas";
        execution.lpFile = executable.c_str();
        execution.lpParameters = command.c_str();
        execution.nShow = SW_SHOWNORMAL;
        if (!ShellExecuteExW(&execution)) {
            return {};
        }
        if (!execution.hProcess) {
            SetLastError(ERROR_INSTALL_FAILURE);
        }
        return ProcessHandle(execution.hProcess);
    }

    ProcessHandle lockFile(const fs::path &path)
    {
        const HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                        FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (file == INVALID_HANDLE_VALUE) {
            return {};
        }
        ProcessHandle handle(file);
        BY_HANDLE_FILE_INFORMATION info {};
        if (!GetFileInformationByHandle(handle.get(), &info)
            || (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))) {
            return {};
        }
        return handle;
    }

    bool sameFile(HANDLE left, HANDLE right)
    {
        BY_HANDLE_FILE_INFORMATION first {};
        BY_HANDLE_FILE_INFORMATION second {};
        return GetFileInformationByHandle(left, &first) && GetFileInformationByHandle(right, &second)
                && first.dwVolumeSerialNumber == second.dwVolumeSerialNumber
                && first.nFileIndexHigh == second.nFileIndexHigh && first.nFileIndexLow == second.nFileIndexLow;
    }

    ProcessHandle lockDirectory(const fs::path &directory)
    {
        const auto handle =
                CreateFileW(directory.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                            OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (handle == INVALID_HANDLE_VALUE) {
            return {};
        }
        ProcessHandle lock(handle);
        BY_HANDLE_FILE_INFORMATION info {};
        if (!GetFileInformationByHandle(handle, &info) || !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
            return {};
        }
        return lock;
    }

    class StagedPackages
    {
    public:
        explicit StagedPackages(const fs::path &protectedParent = {})
        {
            GUID id;
            wchar_t name[40];
            std::error_code error;
            const auto parent = protectedParent.empty() ? fs::temp_directory_path(error) : protectedParent;
            if (error || FAILED(CoCreateGuid(&id)) || StringFromGUID2(id, name, std::size(name)) == 0) {
                return;
            }
            PSECURITY_DESCRIPTOR descriptor = nullptr;
            if (!protectedParent.empty()) {
                m_parentLock = lockDirectory(parent);
                if (!m_parentLock
                    || !ConvertStringSecurityDescriptorToSecurityDescriptorW(
                            L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;RC;;;OW)", SDDL_REVISION_1, &descriptor,
                            nullptr)) {
                    return;
                }
            }
            const std::unique_ptr<void, decltype(&LocalFree)> security(descriptor, LocalFree);
            SECURITY_ATTRIBUTES attributes { sizeof(attributes), descriptor, FALSE };
            const auto directory = parent / (std::wstring(L"AmneziaVPN-") + name);
            if (!CreateDirectoryW(directory.c_str(), descriptor ? &attributes : nullptr)) {
                return;
            }
            m_lock = lockDirectory(directory);
            if (m_lock) {
                m_directory = directory;
            } else {
                RemoveDirectoryW(directory.c_str());
            }
        }

        ~StagedPackages()
        {
            if (!m_directory.empty()) {
                DeleteFileW(installer().c_str());
                if (!m_keepPrevious) {
                    DeleteFileW(previous().c_str());
                    m_lock.reset();
                    RemoveDirectoryW(m_directory.c_str());
                }
            }
        }

        bool valid() const
        {
            return !m_directory.empty();
        }
        fs::path installer() const
        {
            return m_directory / newPackageName;
        }
        fs::path previous() const
        {
            return m_directory / previousPackageName;
        }
        void keepPrevious(bool keep = true)
        {
            m_keepPrevious = keep;
        }

    private:
        fs::path m_directory;
        ProcessHandle m_parentLock;
        ProcessHandle m_lock;
        bool m_keepPrevious = false;
    };

    bool rootIsGone(const fs::path &root)
    {
        const auto deadline = std::chrono::steady_clock::now() + 30s;
        do {
            if (GetFileAttributesW(root.c_str()) == INVALID_FILE_ATTRIBUTES) {
                const auto error = GetLastError();
                if ((error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) && serviceImage().empty()) {
                    return true;
                }
            }
            std::this_thread::sleep_for(250ms);
        } while (std::chrono::steady_clock::now() < deadline);
        return false;
    }

    bool previousInstalled(const fs::path &root)
    {
        return samePath(serviceImage(), root / L"AmneziaVPN-service.exe") && registeredIfw(root, previousVersion)
                && fs::is_regular_file(root / maintenanceTool) && fs::is_regular_file(root / maintenanceData)
                && ifw::hasKnownPreviousRelease(root);
    }

    DWORD restorePrevious(const fs::path &package, const fs::path &root)
    {
        const auto lockedPackage = lockFile(package);
        if (!lockedPackage || package.filename() != previousPackageName || !ifw::isKnownPreviousPackage(package)
            || !rootIsGone(root)) {
            return ERROR_INSTALL_PACKAGE_REJECTED;
        }
        const DWORD code = run(package,
                               { L"--root", root.native(), L"--accept-licenses", L"--default-answer",
                                 L"--confirm-command", L"install" });
        if (code != ERROR_SUCCESS) {
            return code;
        }
        return previousInstalled(root) && serviceRunning(root, true) ? ERROR_SUCCESS : ERROR_INSTALL_FAILURE;
    }

    DWORD preparePrevious(const fs::path &self, const fs::path &root, const StagedPackages &staged,
                          ProcessHandle &previous)
    {
        if (!staged.valid() || !ifw::stagePreviousRelease(self, staged.previous())) {
            return ERROR_INSTALL_SOURCE_ABSENT;
        }
        previous = lockFile(staged.previous());
        if (!previous || !ifw::isKnownPreviousPackage(staged.previous()) || !ifw::canRemovePreviousRelease(root)) {
            return ERROR_INSTALL_PACKAGE_REJECTED;
        }
        return ERROR_SUCCESS;
    }

    DWORD finishUpgrade(StagedPackages &staged, const fs::path &root, bool expectedRunning, DWORD code,
                        const fs::path &elevationLauncher = {})
    {
        if (code == ERROR_SUCCESS && registeredIfw(root, AMNEZIA_PACKAGE_VERSION) && serviceRunning(root, false)
            && fs::is_regular_file(root / maintenanceTool) && fs::is_regular_file(root / maintenanceData)) {
            staged.keepPrevious(false);
            return code;
        }
        if (previousInstalled(root) && (!expectedRunning || serviceRunning(root, false) || serviceRunning(root, true))) {
            staged.keepPrevious(code == ERROR_INSTALL_FAILURE || code == EXIT_FAILURE);
            return code == ERROR_SUCCESS ? ERROR_INSTALL_USEREXIT : code;
        }

        DWORD restored = ERROR_INSTALL_FAILURE;
        if (elevationLauncher.empty()) {
            restored = restorePrevious(staged.previous(), root);
        } else if (rootIsGone(root)) {
            const auto recovery = launchElevated(elevationLauncher, { recoverArgument, staged.previous().native() });
            if (recovery) {
                restored = waitForProcess(recovery.get());
            }
        }
        if (restored != ERROR_SUCCESS) {
            staged.keepPrevious();
            return ERROR_INSTALL_FAILURE;
        }
        staged.keepPrevious(false);
        return code == ERROR_SUCCESS ? ERROR_INSTALL_FAILURE : code;
    }

    bool hasOtherIfw(const fs::path &root)
    {
        const auto x86Root = programFilesRoot(FOLDERID_ProgramFilesX86);
        return !x86Root.empty() && !samePath(x86Root, root) && fs::exists(x86Root / maintenanceTool);
    }

    DWORD watchUpgrade(const fs::path &self, const fs::path &root, const std::vector<std::wstring> &arguments)
    {
        if (arguments.size() != 6) {
            return ERROR_INVALID_PARAMETER;
        }
        const auto parentId = numericArgument(arguments[1]);
        if (!parentId || parentId > std::numeric_limits<DWORD>::max() || parentId == GetCurrentProcessId()) {
            return ERROR_INVALID_PARAMETER;
        }
        const auto workerToken = processIdentity(GetCurrentProcess());
        if (!workerToken || workerToken->type != TokenElevationTypeFull || !workerToken->elevation.TokenIsElevated) {
            return ERROR_ELEVATION_REQUIRED;
        }
        const ProcessHandle parent(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_DUP_HANDLE | SYNCHRONIZE,
                                               FALSE, static_cast<DWORD>(parentId)));
        if (!parent || !samePath(processImage(parent.get()), self)) {
            return ERROR_INSTALL_PACKAGE_REJECTED;
        }
        const auto parentToken = processIdentity(parent.get());
        if (!parentToken || parentToken->type != TokenElevationTypeLimited || parentToken->elevation.TokenIsElevated
            || parentToken->user != workerToken->user || parentToken->session != workerToken->session) {
            return ERROR_INSTALL_PACKAGE_REJECTED;
        }

        const auto originalLauncher = duplicateHandle(parent.get(), arguments[2], FILE_GENERIC_READ);
        const auto originalInstaller = duplicateHandle(parent.get(), arguments[3], FILE_GENERIC_READ);
        const auto child = duplicateHandle(parent.get(), arguments[4], PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE);
        const auto thread =
                duplicateHandle(parent.get(), arguments[5], THREAD_QUERY_LIMITED_INFORMATION | THREAD_SUSPEND_RESUME);
        if (!originalLauncher || !originalInstaller || !child || !thread) {
            return ERROR_INSTALL_PACKAGE_REJECTED;
        }
        const auto childId = GetProcessId(child.get());
        const auto childToken = processIdentity(child.get());
        if (!childId || GetProcessIdOfThread(thread.get()) != childId
            || !wasStartedBy(childId, static_cast<DWORD>(parentId)) || !childToken
            || childToken->type != TokenElevationTypeLimited || childToken->elevation.TokenIsElevated
            || childToken->user != parentToken->user || childToken->session != parentToken->session) {
            return ERROR_INSTALL_PACKAGE_REJECTED;
        }
        const auto installerPath = processImage(child.get());
        if (!installerPath.is_absolute() || installerPath.filename() != newPackageName) {
            return ERROR_INSTALL_PACKAGE_REJECTED;
        }
        const auto launcherFile = lockFile(self);
        const auto installerDirectory = lockDirectory(installerPath.parent_path());
        const auto installerFile = lockFile(installerPath);
        if (!launcherFile || !sameFile(originalLauncher.get(), launcherFile.get()) || !installerDirectory || !installerFile
            || !sameFile(originalInstaller.get(), installerFile.get()) || !ifw::matchesPackage(installerPath)) {
            return ERROR_INSTALL_PACKAGE_REJECTED;
        }

        const auto installationLock = lockInstallation();
        if (!installationLock) {
            return ERROR_INSTALL_ALREADY_RUNNING;
        }
        if (hasOtherIfw(root) || !previousInstalled(root)) {
            return ERROR_INSTALL_PACKAGE_REJECTED;
        }
        const bool expectedRunning = serviceRunning(root, false);
        StagedPackages staged(root.parent_path());
        ProcessHandle previous;
        const DWORD prepared = preparePrevious(self, root, staged, previous);
        if (prepared != ERROR_SUCCESS) {
            return prepared;
        }
        if (WaitForSingleObject(parent.get(), 0) != WAIT_TIMEOUT || WaitForSingleObject(child.get(), 0) != WAIT_TIMEOUT) {
            return ERROR_INSTALL_FAILURE;
        }
        staged.keepPrevious();
        const DWORD suspended = ResumeThread(thread.get());
        if (suspended != 1) {
            staged.keepPrevious(suspended == 0);
            return ERROR_INSTALL_FAILURE;
        }
        return finishUpgrade(staged, root, expectedRunning, waitForProcess(child.get()));
    }

    std::wstring handleArgument(HANDLE handle)
    {
        return std::to_wstring(reinterpret_cast<std::uintptr_t>(handle));
    }

    struct SuspendedChild
    {
        HANDLE process;

        ~SuspendedChild()
        {
            if (WaitForSingleObject(process, 0) == WAIT_TIMEOUT && TerminateProcess(process, ERROR_INSTALL_USEREXIT)) {
                WaitForSingleObject(process, INFINITE);
            }
        }
    };

    DWORD requestUpgrade(const fs::path &self, const fs::path &installer, HANDLE installerFile)
    {
        const auto launcherFile = lockFile(self);
        if (!launcherFile) {
            return ERROR_INSTALL_SOURCE_ABSENT;
        }
        const auto child = launch(installer, { previousPurgeArgument }, CREATE_SUSPENDED | DETACHED_PROCESS);
        if (!child.process) {
            return child.error;
        }
        const SuspendedChild suspended { child.process.get() };
        const auto worker = launchElevated(self,
                                           { watchArgument, std::to_wstring(GetCurrentProcessId()),
                                             handleArgument(launcherFile.get()), handleArgument(installerFile),
                                             handleArgument(child.process.get()), handleArgument(child.thread.get()) });
        return worker ? waitForProcess(worker.get()) : GetLastError();
    }

    DWORD install(const fs::path &self, const fs::path &root, const std::vector<std::wstring> &arguments)
    {
        auto installationLock = lockInstallation();
        if (!installationLock) {
            return ERROR_INSTALL_ALREADY_RUNNING;
        }
        const bool inspecting = arguments.size() == 1
                && (arguments.front() == L"--help" || arguments.front() == L"-h" || arguments.front() == L"--version");
        const bool updating = !inspecting && (!serviceImage().empty() || fs::exists(root / maintenanceTool));
        if (!inspecting && hasOtherIfw(root)) {
            return ERROR_INSTALL_PACKAGE_REJECTED;
        }
        if (updating
            && (!previousInstalled(root) || !keepsInstallRoot(arguments, root) || !ifw::canRemovePreviousRelease(root))) {
            return ERROR_INSTALL_PACKAGE_REJECTED;
        }

        StagedPackages staged;
        if (!staged.valid() || !ifw::extractPackage(staged.installer())) {
            return ERROR_INSTALL_SOURCE_ABSENT;
        }
        const auto current = lockFile(staged.installer());
        if (!current || !ifw::matchesPackage(staged.installer())) {
            return ERROR_INSTALL_SOURCE_ABSENT;
        }
        if (!updating) {
            return run(staged.installer(), arguments);
        }

        if (arguments.empty() && canPreauthorizeUpgrade()) {
            if (!ReleaseMutex(installationLock.get())) {
                return ERROR_INSTALL_FAILURE;
            }
            installationLock.reset();
            return requestUpgrade(self, staged.installer(), current.get());
        }
        const bool expectedRunning = serviceRunning(root, false);
        ProcessHandle previous;
        const DWORD prepared = preparePrevious(self, root, staged, previous);
        if (prepared != ERROR_SUCCESS) {
            return prepared;
        }
        staged.keepPrevious();
        return finishUpgrade(staged, root, expectedRunning, run(staged.installer(), arguments), self);
    }

    int report(DWORD code, bool interactive)
    {
        if (interactive && (code >= ERROR_INSTALL_FAILURE || code == ERROR_ELEVATION_REQUIRED)) {
            wchar_t message[512];
            if (FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, code, 0, message,
                               std::size(message), nullptr)) {
                MessageBoxW(nullptr, message, L"AmneziaVPN", MB_OK | MB_ICONERROR);
            }
        }
        return static_cast<int>(code);
    }
}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int)
{
    auto arguments = argumentsOf(GetCommandLineW());
    if (arguments.empty()) {
        return ERROR_INVALID_PARAMETER;
    }
    arguments.erase(arguments.begin());
    if (!ifw::hasPackage()) {
        return arguments.size() == 3 && arguments.front() == L"--attach-package"
                        && ifw::attachPackage(arguments[1], arguments[2])
                ? ERROR_SUCCESS
                : ERROR_INVALID_PARAMETER;
    }

    try {
        const auto root = programFilesRoot(FOLDERID_ProgramFilesX64);
        if (root.empty()) {
            return report(ERROR_INSTALL_PACKAGE_REJECTED, arguments.empty());
        }
        const auto self = applicationPath();
        if (!arguments.empty() && arguments.front() == watchArgument) {
            return self.empty() ? ERROR_INSTALL_SOURCE_ABSENT : static_cast<int>(watchUpgrade(self, root, arguments));
        }
        if (arguments.size() == 2 && arguments.front() == recoverArgument) {
            return static_cast<int>(restorePrevious(arguments.back(), root));
        }
        return report(self.empty() ? ERROR_INSTALL_SOURCE_ABSENT : install(self, root, arguments), arguments.empty());
    } catch (const std::exception &) {
        return report(ERROR_INSTALL_FAILURE, arguments.empty());
    }
}
