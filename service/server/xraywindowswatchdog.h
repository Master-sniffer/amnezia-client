#ifndef XRAYWINDOWSWATCHDOG_H
#define XRAYWINDOWSWATCHDOG_H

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

    void waitForRoutes()
    {
        start(std::chrono::seconds(60));
    }

    void retryCleanup()
    {
        start(std::chrono::seconds(5));
    }
};

#endif
