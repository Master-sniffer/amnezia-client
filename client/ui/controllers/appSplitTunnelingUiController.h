#ifndef APPSPLITTUNNELINGUICONTROLLER_H
#define APPSPLITTUNNELINGUICONTROLLER_H

#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    #include <QFutureWatcher>
#endif

#include <QObject>
#include <QVector>

#include "core/controllers/appSplitTunnelingController.h"
#include "core/utils/errorCodes.h"
#include "core/utils/routeModes.h"
#include "core/utils/commonStructs.h"
#include "ui/models/appSplitTunnelingModel.h"

class AppSplitTunnelingUiController : public QObject
{
    Q_OBJECT

    Q_PROPERTY(bool windowsIncludeAvailable READ includeAvailable NOTIFY includeAvailabilityChanged)
    Q_PROPERTY(bool windowsIncludeChecked READ includeChecked NOTIFY includeAvailabilityChanged)
    Q_PROPERTY(int routeMode READ getRouteMode WRITE setRouteMode NOTIFY routeModeChanged)
    Q_PROPERTY(bool displayExecutablePaths READ displayExecutablePaths NOTIFY routeModeChanged)
    Q_PROPERTY(bool isSplitTunnelingEnabled READ isSplitTunnelingEnabled NOTIFY isSplitTunnelingEnabledChanged)

public:
    explicit AppSplitTunnelingUiController(AppSplitTunnelingController* appSplitTunnelingController,
                                          AppSplitTunnelingModel* appSplitTunnelingModel,
                                          QObject *parent = nullptr);

public slots:
    void addApp(const QString &appPath);
    void addApps(QVector<QPair<QString, QString>> apps);
    void removeApp(const int index);
    void removeAppByPath(const QString &appPath);
    void toggleSplitTunneling(bool enabled);
    void setRouteMode(int routeMode);

    int getRouteMode() const;
    bool isSplitTunnelingEnabled() const;
    bool includeAvailable() const;
    bool includeChecked() const;
    void refreshIncludeAvailability();
    bool displayExecutablePaths() const;
    bool isExecutableAvailable(const QString &appPath) const;
    QString executablePathFilter(const QString &text) const;

    void updateModel();

signals:
    void includeAvailabilityChanged();
    void routeModeChanged();
    void isSplitTunnelingEnabledChanged();
    void errorOccurred(const QString &errorMessage);
    void finished(const QString &message);

private:
    bool m_includeAvailable = false;
#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    QFutureWatcher<bool> m_availabilityWatcher;
    bool m_refreshInFlight = false;
    bool m_includeChecked = false;
#endif
    AppSplitTunnelingController* m_appSplitTunnelingController;
    AppSplitTunnelingModel* m_appSplitTunnelingModel;
};

#endif // APPSPLITTUNNELINGUICONTROLLER_H
