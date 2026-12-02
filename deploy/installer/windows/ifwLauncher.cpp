#include "ifwPackage.h"
#include "ifwPreviousRelease.h"

#include <windows.h>

#include <shellapi.h>
#include <shlobj.h>

#include <array>
#include <chrono>
#include <memory>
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
    constexpr wchar_t previousPackageName[] = L"AmneziaVPN-previous-ifw.exe";
    constexpr wchar_t newPackageName[] = L"AmneziaVPN-ifw.exe";
    constexpr wchar_t recoverArgument[] = L"--recover-previous-ifw";
    constexpr wchar_t previousVersion[] = L"5.1.1.10";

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
        SERVICE_STATUS status {};
        if (start && (!QueryServiceStatus(service.get(), &status) || status.dwCurrentState == SERVICE_STOPPED)) {
            if (!StartServiceW(service.get(), 0, nullptr) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING) {
                return false;
            }
        }
        const auto deadline = std::chrono::steady_clock::now() + (start ? 30s : 0s);
        do {
            if (QueryServiceStatus(service.get(), &status) && status.dwCurrentState == SERVICE_RUNNING) {
                return true;
            }
            if (start) {
                std::this_thread::sleep_for(250ms);
            }
        } while (std::chrono::steady_clock::now() < deadline);
        return false;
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
        const ProcessHandle process(handle);
        DWORD code = ERROR_INSTALL_FAILURE;
        if (process && WaitForSingleObject(process.get(), INFINITE) == WAIT_OBJECT_0) {
            GetExitCodeProcess(process.get(), &code);
        }
        return code;
    }

    DWORD run(const fs::path &executable, std::vector<std::wstring> arguments)
    {
        arguments.insert(arguments.begin(), executable.native());
        auto command = joinArguments(arguments);
        STARTUPINFOW startup {};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION process {};
        const auto workingDirectory = executable.parent_path();
        if (!CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, FALSE, 0, nullptr,
                            workingDirectory.c_str(), &startup, &process)) {
            return GetLastError();
        }
        const ProcessHandle thread(process.hThread);
        return waitForProcess(process.hProcess);
    }

    DWORD runElevated(const fs::path &executable, const std::vector<std::wstring> &arguments)
    {
        const auto command = joinArguments(arguments);
        SHELLEXECUTEINFOW execution {};
        execution.cbSize = sizeof(execution);
        execution.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
        execution.lpVerb = L"runas";
        execution.lpFile = executable.c_str();
        execution.lpParameters = command.c_str();
        execution.nShow = SW_SHOWNORMAL;
        return ShellExecuteExW(&execution) ? waitForProcess(execution.hProcess) : GetLastError();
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

    class StagedPackages
    {
    public:
        StagedPackages()
        {
            GUID id;
            wchar_t name[40];
            std::error_code error;
            const auto temporary = fs::temp_directory_path(error);
            if (!error && SUCCEEDED(CoCreateGuid(&id)) && StringFromGUID2(id, name, std::size(name)) != 0) {
                const auto directory = temporary / (std::wstring(L"AmneziaVPN-") + name);
                if (fs::create_directory(directory, error)) {
                    const auto handle = CreateFileW(directory.c_str(), FILE_READ_ATTRIBUTES,
                                                    FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                                                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
                    if (handle != INVALID_HANDLE_VALUE) {
                        m_lock.reset(handle);
                        BY_HANDLE_FILE_INFORMATION info {};
                        if (GetFileInformationByHandle(m_lock.get(), &info)
                            && !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                            m_directory = directory;
                            return;
                        }
                    }
                    m_lock.reset();
                    RemoveDirectoryW(directory.c_str());
                }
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
        void keepPrevious()
        {
            m_keepPrevious = true;
        }

    private:
        fs::path m_directory;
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
                && fs::is_regular_file(root / maintenanceTool) && ifw::hasKnownPreviousRelease(root);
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

    DWORD install(const fs::path &self, const fs::path &root, const std::vector<std::wstring> &arguments)
    {
        const ProcessHandle installationLock(CreateMutexW(nullptr, TRUE, L"Global\\AmneziaVPN-IFW"));
        if (!installationLock || GetLastError() == ERROR_ALREADY_EXISTS) {
            return ERROR_INSTALL_ALREADY_RUNNING;
        }
        const bool inspecting = arguments.size() == 1
                && (arguments.front() == L"--help" || arguments.front() == L"-h" || arguments.front() == L"--version");
        const auto x86Root = programFilesRoot(FOLDERID_ProgramFilesX86);
        const bool updating = !inspecting && (!serviceImage().empty() || fs::exists(root / maintenanceTool));
        if (!inspecting && !x86Root.empty() && !samePath(x86Root, root) && fs::exists(x86Root / maintenanceTool)) {
            return ERROR_INSTALL_PACKAGE_REJECTED;
        }
        if (updating && (!previousInstalled(root) || !keepsInstallRoot(arguments, root))) {
            return ERROR_INSTALL_PACKAGE_REJECTED;
        }

        const bool expectedRunning = updating && serviceRunning(root, false);
        StagedPackages staged;
        if (!staged.valid() || !ifw::extractPackage(staged.installer())) {
            return ERROR_INSTALL_SOURCE_ABSENT;
        }
        const auto current = lockFile(staged.installer());
        if (!current || !ifw::matchesPackage(staged.installer())) {
            return ERROR_INSTALL_SOURCE_ABSENT;
        }
        ProcessHandle previous;
        if (updating) {
            if (!ifw::stagePreviousRelease(self, staged.previous())) {
                return ERROR_INSTALL_SOURCE_ABSENT;
            }
            previous = lockFile(staged.previous());
            if (!previous || !ifw::isKnownPreviousPackage(staged.previous())) {
                return ERROR_INSTALL_PACKAGE_REJECTED;
            }
        }

        const DWORD code = run(staged.installer(), arguments);
        if (!updating
            || (code == ERROR_SUCCESS && registeredIfw(root, AMNEZIA_PACKAGE_VERSION) && serviceRunning(root, false)
                && fs::is_regular_file(root / maintenanceTool) && fs::is_regular_file(root / L"maintenancetool.dat"))) {
            return code;
        }
        if (previousInstalled(root) && (!expectedRunning || serviceRunning(root, false))) {
            return code == ERROR_SUCCESS ? ERROR_INSTALL_USEREXIT : code;
        }
        if (!rootIsGone(root) || runElevated(self, { recoverArgument, staged.previous().native() }) != ERROR_SUCCESS) {
            staged.keepPrevious();
            return ERROR_INSTALL_FAILURE;
        }
        return code == ERROR_SUCCESS ? ERROR_INSTALL_FAILURE : code;
    }

    int report(DWORD code, bool interactive)
    {
        if (interactive && code >= ERROR_INSTALL_FAILURE) {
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
        if (arguments.size() == 2 && arguments.front() == recoverArgument) {
            return static_cast<int>(restorePrevious(arguments.back(), root));
        }
        const auto self = applicationPath();
        return report(self.empty() ? ERROR_INSTALL_SOURCE_ABSENT : install(self, root, arguments), arguments.empty());
    } catch (const std::exception &) {
        return report(ERROR_INSTALL_FAILURE, arguments.empty());
    }
}
