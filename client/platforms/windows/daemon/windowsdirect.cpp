#include "windowsdirect.h"
#include "windowsexecutablepath.h"

#include <windows.h>
#include <aclapi.h>

#include <QCoreApplication>
#include <QDeadlineTimer>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QScopeGuard>
#include <QThread>
#include <QtEndian>

namespace
{
    HANDLE openPipe(const std::wstring &name)
    {
        QDeadlineTimer deadline(1000);
        do {
            const auto pipe = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                                          FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, nullptr);
            if (pipe != INVALID_HANDLE_VALUE) {
                return pipe;
            }
            const auto error = GetLastError();
            if (error != ERROR_PIPE_BUSY && error != ERROR_FILE_NOT_FOUND) {
                break;
            }
            QThread::msleep(25);
        } while (!deadline.hasExpired());
        return INVALID_HANDLE_VALUE;
    }

    bool matchesImage(HANDLE process, const QString &expected)
    {
        std::wstring path(32768, L'\0');
        DWORD length = static_cast<DWORD>(path.size());
        if (!QueryFullProcessImageNameW(process, 0, path.data(), &length)) {
            return false;
        }
        const auto actual = QFileInfo(QString::fromWCharArray(path.data(), length)).canonicalFilePath();
        return !actual.isEmpty() && actual.compare(QFileInfo(expected).canonicalFilePath(), Qt::CaseInsensitive) == 0;
    }

    HANDLE trustedServer(HANDLE pipe, const QString &expected)
    {
        PSID owner = nullptr;
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        if (GetSecurityInfo(pipe, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr, nullptr, nullptr,
                            &descriptor)
            != ERROR_SUCCESS) {
            return nullptr;
        }
        const auto freeDescriptor = qScopeGuard([&] { LocalFree(descriptor); });
        ULONG pid = 0;
        if (!owner || !IsWellKnownSid(owner, WinLocalSystemSid) || !GetNamedPipeServerProcessId(pipe, &pid)) {
            return nullptr;
        }
        const HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
        if (!process) {
            return nullptr;
        }
        auto closeProcess = qScopeGuard([&] { CloseHandle(process); });
        if (!matchesImage(process, expected)) {
            return nullptr;
        }
        closeProcess.dismiss();
        return process;
    }

    bool exchange(QLocalSocket &socket, const QByteArray &message, char expected)
    {
        if (socket.write(message) != message.size()) {
            return false;
        }
        socket.flush();
        if (!socket.bytesAvailable() && !socket.waitForReadyRead(4000)) {
            return false;
        }
        return socket.read(1) == QByteArray(1, expected);
    }
}

bool WindowsDirect::installedUnderProgramFiles()
{
    const auto directory = QFileInfo(QCoreApplication::applicationDirPath()).canonicalFilePath();
    const auto programFiles = QFileInfo(qEnvironmentVariable("ProgramFiles")).canonicalFilePath();
    return !directory.isEmpty() && !programFiles.isEmpty()
            && directory.startsWith(programFiles + QLatin1Char('/'), Qt::CaseInsensitive);
}

bool WindowsDirect::installedClient(QLocalSocket &socket)
{
    ULONG pid = 0;
    if (!GetNamedPipeClientProcessId(reinterpret_cast<HANDLE>(socket.socketDescriptor()), &pid) || pid == 0) {
        return false;
    }
    const HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
    if (!process) {
        return false;
    }
    const auto closeProcess = qScopeGuard([&] { CloseHandle(process); });
    const auto expected = QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral(AMNEZIA_CLIENT_FILE_NAME));
    return matchesImage(process, expected);
}

WindowsDirect::Session::~Session()
{
    socket.abort();
    if (m_server) {
        CloseHandle(m_server);
    }
}

std::unique_ptr<WindowsDirect::Session>
WindowsDirect::Session::start(quint64 tunnel, quint64 uplink, const QString &program, const QStringList &applications)
{
    if (tunnel == 0 || uplink == 0 || uplink == tunnel || applications.isEmpty()) {
        return {};
    }
    QJsonArray paths;
    for (const auto &application : applications) {
        const auto path = WindowsExecutablePath::toNative(application);
        if (path.isEmpty() || path.contains(QChar::Null)) {
            return {};
        }
        paths.append(path);
    }
    const QJsonObject request { { "uplink", QString::number(uplink) }, { "applications", paths } };
    const auto json = QJsonDocument(request).toJson(QJsonDocument::Compact);
    if (json.size() > 1024 * 1024) {
        return {};
    }
    const auto name = QStringLiteral("\\\\.\\pipe\\AmneziaVPN-Direct-%1").arg(tunnel);
    const auto pipe = openPipe(name.toStdWString());
    if (pipe == INVALID_HANDLE_VALUE) {
        return {};
    }
    auto session = std::make_unique<Session>();
    session->m_name = name;
    session->m_server = trustedServer(pipe, program);
    if (!session->m_server || !session->socket.setSocketDescriptor(reinterpret_cast<qintptr>(pipe))) {
        CloseHandle(pipe);
        return {};
    }
    QByteArray message(sizeof(quint32), Qt::Uninitialized);
    qToBigEndian<quint32>(static_cast<quint32>(json.size()), message.data());
    message.append(json);
    if (!exchange(session->socket, message, 1)) {
        return {};
    }
    return session;
}

bool WindowsDirect::Session::isConnected() const
{
    return socket.state() == QLocalSocket::ConnectedState && WaitForSingleObject(m_server, 0) == WAIT_TIMEOUT;
}

bool WindowsDirect::Session::stop()
{
    if (WaitForSingleObject(m_server, 0) == WAIT_OBJECT_0) {
        return true;
    }
    if (!m_stopping) {
        m_stopping = true;
        if (exchange(socket, QByteArray(1, 0), 0)) {
            return true;
        }
        socket.abort();
    }
    if (WaitForSingleObject(m_server, 250) == WAIT_OBJECT_0) {
        return true;
    }

    const auto pipe = openPipe(m_name.toStdWString());
    if (pipe == INVALID_HANDLE_VALUE) {
        return false;
    }
    ULONG pid = 0;
    QLocalSocket probe;
    if (!GetNamedPipeServerProcessId(pipe, &pid) || !pid || pid != GetProcessId(m_server)
        || !probe.setSocketDescriptor(reinterpret_cast<qintptr>(pipe))) {
        CloseHandle(pipe);
        return false;
    }
    return exchange(probe, QByteArray(sizeof(quint32), 0), 0);
}
