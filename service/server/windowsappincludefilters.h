#ifndef WINDOWSAPPINCLUDEFILTERS_H
#define WINDOWSAPPINCLUDEFILTERS_H

#include <QByteArray>
#include <QHostAddress>
#include <QStringList>

#include <memory>

class WindowsAppIncludeFilters
{
public:
    enum class Claim {
        Start,
        Recover,
        Prepare
    };

    WindowsAppIncludeFilters();
    ~WindowsAppIncludeFilters();

    WindowsAppIncludeFilters(const WindowsAppIncludeFilters &) = delete;
    WindowsAppIncludeFilters &operator=(const WindowsAppIncludeFilters &) = delete;

    bool prepareEngine();
    bool arm(const QStringList &absoluteExePaths, const QHostAddress &reservedIpv4, const QHostAddress &reservedIpv6,
             const QByteArray &owner, Claim claim);
    bool activate(quint64 tunnelLuid, const QHostAddress &reservedIpv4, const QHostAddress &tunnelIpv6);
    void suspend();
    bool disarm();
    static bool isDisarmed();
    static bool removeOwnedCatalog(const QByteArray &owner = {}, bool preparationOnly = false);

private:
    struct State;
    std::unique_ptr<State> m_state;
};

#endif
