#pragma once

#include <QTimer>

class WindowsAppIncludeStop
{
public:
    template<typename Warn> WindowsAppIncludeStop(int requestTimeout, Warn warn)
    {
        m_confirmation.setSingleShot(true);
        m_confirmation.setTimerType(Qt::PreciseTimer);
        m_confirmation.setInterval(2 * requestTimeout);
        QObject::connect(&m_confirmation, &QTimer::timeout, &m_confirmation, warn);
    }

    bool request()
    {
        if (m_requested) {
            return false;
        }
        m_requested = true;
        m_confirmation.start();
        return true;
    }

    bool requested() const
    {
        return m_requested;
    }

    void confirmed()
    {
        m_confirmation.stop();
    }

    template<typename Reply, typename Verify, typename Reconnect>
    void watchVerification(Reply *stop, Reply *query, Verify verify, Reconnect reconnect) const
    {
        QObject::connect(query, &Reply::finished, stop, [stop, query, verify] {
            if (!stop->isFinished()) {
                verify(query);
            }
        });
        QTimer::singleShot(m_confirmation.interval() / 2, query, [stop, query, reconnect] {
            if (!stop->isFinished() && !query->isFinished()) {
                reconnect();
            }
        });
    }

    bool repeatedFailure()
    {
        constexpr int warningThreshold = 5;
        if (m_retries < warningThreshold) {
            ++m_retries;
            return false;
        }
        return true;
    }

private:
    QTimer m_confirmation;
    bool m_requested = false;
    int m_retries = 0;
};
