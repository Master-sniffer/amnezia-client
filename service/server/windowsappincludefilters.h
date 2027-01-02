#ifndef WINDOWSAPPINCLUDEFILTERS_H
#define WINDOWSAPPINCLUDEFILTERS_H

#include <QByteArray>
#include <QHostAddress>
#include <QStringList>

#include <memory>
#include <optional>
#include <utility>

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
    struct TunnelSources
    {
        QHostAddress ipv4;
        QHostAddress ipv6;
    };
    QStringList applicationIds() const;
    enum class Activation {
        Active,
        TransactionBusy,
        Failed
    };

    class Startup
    {
    public:
        template<typename AddRoutes> Activation finish(Activation permit, AddRoutes addRoutes)
        {
            if (permit == Activation::TransactionBusy && !std::exchange(m_deferred, true)) {
                return Activation::TransactionBusy;
            }
            return permit == Activation::Active && addRoutes() ? Activation::Active : Activation::Failed;
        }

    private:
        bool m_deferred = false;
    };

    Activation activate(quint64 tunnelLuid, const TunnelSources &reserved, const TunnelSources &primary);
    void suspend();
    bool disarm();
    static bool isDisarmed();
    static std::optional<bool> ownsCatalog(const QByteArray &owner);
    static bool removeOwnedCatalog(const QByteArray &owner = {}, bool preparationOnly = false);

private:
    struct State;
    std::unique_ptr<State> m_state;
};

#endif
