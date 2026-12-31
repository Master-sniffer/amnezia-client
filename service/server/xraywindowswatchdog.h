#ifndef XRAYWINDOWSWATCHDOG_H
#define XRAYWINDOWSWATCHDOG_H

#include <QLocalSocket>
#include <QPointer>
#include <QProcess>
#include <QTimer>
#include <chrono>

class XrayWindowsWatchdog final : public QTimer
{
public:
    XrayWindowsWatchdog()
    {
        setSingleShot(true);
        setTimerType(Qt::PreciseTimer);
    }

    void waitForRoutes(qint64 owner, bool initial = true)
    {
        clearStartup();
        m_extensionOwner = owner;
        m_initialOwner = initial ? owner : 0;
        start(std::chrono::seconds(60));
    }

    void watchTun2Socks(qint64 owner, const QLocalSocket *control, QProcess *helper)
    {
        if (owner <= 0 || owner != m_extensionOwner || !isActive() || !control || !helper
            || helper->state() != QProcess::Running) {
            return;
        }
        m_control = control;
        m_helper = helper;
        m_pid = helper->processId();
    }

    qint64 retryOwner() const
    {
        if (m_initialOwner <= 0 || !controlConnected() || !m_helper) {
            return 0;
        }
        const bool failed = m_helper->state() == QProcess::NotRunning && m_helper->exitStatus() == QProcess::NormalExit
                && m_helper->exitCode() == 1;
        const bool expired = !isActive() && !m_extensionOwner && helperRunning();
        return failed || expired ? m_initialOwner : 0;
    }

    bool extendOrExpireStartup()
    {
        const bool connected = controlConnected();
        const bool running = helperRunning();
        if (running && connected && m_extensionOwner > 0) {
            m_extensionOwner = 0;
            start(std::chrono::seconds(30));
            return true;
        }
        if (running && !connected) {
            m_helper->kill();
        }
        clearStartup();
        return false;
    }

    void retryCleanup()
    {
        clearStartup();
        start(std::chrono::seconds(5));
    }

    void disarm()
    {
        stop();
        clearStartup();
    }

private:
    bool controlConnected() const
    {
        return m_control && m_control->state() == QLocalSocket::ConnectedState;
    }

    bool helperRunning() const
    {
        return m_helper && m_helper->state() == QProcess::Running && m_pid > 0 && m_helper->processId() == m_pid;
    }

    void clearStartup()
    {
        m_initialOwner = 0;
        m_extensionOwner = 0;
        m_control.clear();
        m_helper.clear();
        m_pid = 0;
    }

    qint64 m_initialOwner = 0;
    qint64 m_extensionOwner = 0;
    QPointer<const QLocalSocket> m_control;
    QPointer<QProcess> m_helper;
    qint64 m_pid = 0;
};

#endif
