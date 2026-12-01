#ifndef WINDOWSAPPINCLUDEFILTERS_H
#define WINDOWSAPPINCLUDEFILTERS_H

#include <QHostAddress>
#include <QStringList>

#include <memory>

class WindowsAppIncludeFilters
{
public:
    WindowsAppIncludeFilters();
    ~WindowsAppIncludeFilters();

    WindowsAppIncludeFilters(const WindowsAppIncludeFilters &) = delete;
    WindowsAppIncludeFilters &operator=(const WindowsAppIncludeFilters &) = delete;

    bool arm(const QStringList &absoluteExePaths, const QHostAddress &reservedIpv4,
             const QHostAddress &reservedIpv6 = {});
    bool activate(quint64 tunnelLuid, const QHostAddress &reservedIpv4, const QHostAddress &tunnelIpv6);
    void suspend();
    bool disarm();
    static bool isDisarmed();
    static bool removeOwnedCatalog();

private:
    struct State;
    std::unique_ptr<State> m_state;
};

#endif
