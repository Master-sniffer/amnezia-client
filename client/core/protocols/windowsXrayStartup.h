#ifndef WINDOWSXRAYSTARTUP_H
#define WINDOWSXRAYSTARTUP_H

#include <QProcess>

class WindowsXrayStartup
{
public:
    void beginHelper()
    {
        m_tail.clear();
        m_deviceNotReady = false;
        m_routingStarted = false;
    }

    bool observe(const QByteArray &output)
    {
        if (m_routingStarted) {
            return false;
        }
        const auto text = m_tail + output.toLower();
        if (text.contains("[stack] tun://") && text.contains("<-> socks5://")) {
            m_tail.clear();
            m_routingStarted = true;
            return true;
        }
        m_deviceNotReady |= text.contains("device is not ready") || text.contains("0x000010df")
                || text.contains("timed out waiting for device query");
        m_tail = text.right(64);
        return false;
    }

    bool routingStarted() const
    {
        return m_routingStarted;
    }

    bool deviceNotReady(int code, QProcess::ExitStatus status) const
    {
        return !m_routingStarted && m_deviceNotReady && code == 1 && status == QProcess::NormalExit;
    }

private:
    QByteArray m_tail;
    bool m_deviceNotReady = false;
    bool m_routingStarted = false;
};

#endif
