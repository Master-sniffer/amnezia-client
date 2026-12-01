#ifndef WINDOWSAPPINCLUDEPROTOCOL_H
#define WINDOWSAPPINCLUDEPROTOCOL_H

#include "vpnProtocol.h"

#include <memory>

class WindowsAppIncludeProtocol final : public VpnProtocol
{
public:
    WindowsAppIncludeProtocol(const QJsonObject &configuration, DockerContainer container,
                              const QStringList &applications);
    ~WindowsAppIncludeProtocol() override;

    static bool isAvailable();
    static bool supports(DockerContainer container);

    ErrorCode start() override;
    void stop() override;

private:
    struct Session;

    const DockerContainer m_container;
    const QStringList m_applications;
    const std::unique_ptr<Session> m_session;
};

#endif
