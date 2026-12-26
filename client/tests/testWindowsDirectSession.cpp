#include "platforms/windows/daemon/windowsdirect.h"

#include <shlobj.h>
#include <windows.h>

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QScopeGuard>

#include <iostream>

namespace
{
    bool localSystem()
    {
        HANDLE token = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
            return false;
        }
        const auto close = qScopeGuard([token] { CloseHandle(token); });
        DWORD size = 0;
        GetTokenInformation(token, TokenUser, nullptr, 0, &size);
        if (!size) {
            return false;
        }
        QByteArray data(size, Qt::Uninitialized);
        return GetTokenInformation(token, TokenUser, data.data(), size, &size)
                && IsWellKnownSid(reinterpret_cast<const TOKEN_USER *>(data.constData())->User.Sid, WinLocalSystemSid);
    }

    QString installedRelay(const QString &mode)
    {
        if (mode != QStringLiteral("tun2socks") && mode != QStringLiteral("awg")) {
            return {};
        }
        PWSTR programFiles = nullptr;
        if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramFilesX64, KF_FLAG_DEFAULT, nullptr, &programFiles))) {
            return {};
        }
        const auto free = qScopeGuard([programFiles] { CoTaskMemFree(programFiles); });
        const QDir directory(QDir::fromNativeSeparators(QString::fromWCharArray(programFiles)));
        const auto expected =
                directory.filePath(mode == QStringLiteral("awg") ? QStringLiteral("AmneziaVPN/AmneziaVPN-service.exe")
                                                                 : QStringLiteral("AmneziaVPN/tun2socks.exe"));
        const auto canonical = QFileInfo(expected).canonicalFilePath();
        return canonical.compare(expected, Qt::CaseInsensitive) == 0 ? canonical : QString();
    }

    int fail(const char *message)
    {
        std::cerr << message << '\n';
        return 1;
    }
}

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    const auto args = app.arguments();
    if (args.size() != 5 || qEnvironmentVariable("GITHUB_ACTIONS") != QStringLiteral("true")
        || qEnvironmentVariable("AMNEZIA_TEST_RUNNER") != QStringLiteral("github-hosted")
        || qEnvironmentVariable("RUNNER_OS") != QStringLiteral("Windows")
        || qEnvironmentVariable("RUNNER_ARCH") != QStringLiteral("X64") || !localSystem()) {
        return fail("Expected hosted Windows runner, LocalSystem and four arguments.");
    }

    const auto primary = args.at(1).toULongLong();
    const auto uplink = args.at(2).toULongLong();
    const auto pid = args.at(3).toULong();
    const auto installed = installedRelay(args.at(4));
    const auto selected = QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral("selected.test.exe"));
    const auto selectedPath = QFileInfo(selected).canonicalFilePath();
    if (!primary || !uplink || primary == uplink || !pid || installed.isEmpty()
        || selectedPath.compare(selected, Qt::CaseInsensitive) != 0 || !QFileInfo(selectedPath).isFile()) {
        return fail("Unexpected adapter, process or executable identity.");
    }

    auto session = WindowsDirect::Session::start(primary, uplink, installed, { selectedPath });
    ULONG serverPid = 0;
    if (!session || !session->isConnected()
        || !GetNamedPipeServerProcessId(reinterpret_cast<HANDLE>(session->socket.socketDescriptor()), &serverPid)
        || serverPid != pid) {
        return fail("The production Directly handshake or server PID check failed.");
    }
    std::cout << "READY " << serverPid << std::endl;

    std::string command;
    const bool requested = std::getline(std::cin, command) && (command == "STOP" || command == "STOP\r");
    if (!session->stop()) {
        return fail("The production Directly stop failed.");
    }
    if (!requested) {
        return fail("The parent did not send STOP.");
    }
    std::cout << "STOPPED" << std::endl;
    return 0;
}
