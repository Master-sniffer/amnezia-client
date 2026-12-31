#pragma once

#include <QDeadlineTimer>
#include <QJsonDocument>
#include <QJsonObject>
#include <QScopedValueRollback>
#include <functional>

namespace WindowsTunnelStartup
{
    enum class Status {
        Pending,
        Ready,
        DeviceUnavailable,
        Failed,
        Cancelled
    };

    constexpr int timeoutMs = 90000;
    constexpr int maxPendingBytes = 64 * 1024;

    template<typename Socket> bool cancellationRequested(Socket &socket, const QByteArray &buffer, bool &checking)
    {
        QScopedValueRollback guard(checking, true);
        socket.waitForReadyRead(0);
        if (socket.state() != Socket::ConnectedState || buffer.size() > maxPendingBytes
            || socket.bytesAvailable() > maxPendingBytes - buffer.size()) {
            return true;
        }
        const auto pending = buffer + socket.peek(maxPendingBytes - buffer.size());
        qsizetype start = 0;
        for (auto end = pending.indexOf('\n'); end != -1; end = pending.indexOf('\n', start)) {
            const auto type = QJsonDocument::fromJson(pending.sliced(start, end - start)).object().value("type");
            if (type == "deactivate" || type == "activate") {
                return true;
            }
            start = end + 1;
        }
        return false;
    }

    template<typename Start, typename Poll, typename Pause>
    Status run(Start start, Poll poll, Pause pause, const std::function<bool()> &cancelled,
               const QDeadlineTimer &deadline = QDeadlineTimer(timeoutMs))
    {
        if (!start()) {
            return Status::Failed;
        }
        bool retried = false;
        while (!deadline.hasExpired()) {
            const auto state = poll();
            if (state == Status::Pending) {
                pause();
                continue;
            }
            if (retried || state != Status::DeviceUnavailable || !cancelled || deadline.remainingTime() < timeoutMs / 2) {
                return retried && cancelled() ? Status::Cancelled : state;
            }
            if (cancelled()) {
                return Status::Cancelled;
            }
            pause();
            if (cancelled()) {
                return Status::Cancelled;
            }
            if (deadline.hasExpired() || !start()) {
                return Status::Failed;
            }
            retried = true;
        }
        return Status::Failed;
    }
}
