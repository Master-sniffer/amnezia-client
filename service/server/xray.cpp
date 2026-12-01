#include "xray.h"
#include "core/utils/networkUtilities.h"
#ifdef Q_OS_MAC
#include "router_mac.h"
#endif

#include <QDebug>
#include <QNetworkInterface>
#include <QCoreApplication>
#include <amnezia_xray.h>
#include <qdebug.h>

#ifdef Q_OS_DARWIN
    #include <arpa/inet.h>
    #include <cerrno>
    #include <cstddef>
    #include <cstdint>
    #include <cstring>
    #include <ifaddrs.h>
    #include <net/if.h>
    #include <netinet/in.h>
    #include <netinet/ip.h>
    #include <sys/socket.h>
#endif
#ifdef Q_OS_WIN
    #include <QCryptographicHash>
    #include <QJsonArray>
    #include <QJsonDocument>
    #include <QJsonObject>
    #include <limits>
    #include <winsock2.h>
    #include <ws2tcpip.h>
#endif
#ifdef Q_OS_LINUX
    #include "xray_defs.h"
    #include <sys/socket.h>
#endif

#ifdef Q_OS_WIN
namespace
{
    QByteArray appIncludeCredentials(quint16 port, const QString &username, const QString &password)
    {
        const auto user = username.toUtf8();
        const auto secret = password.toUtf8();
        if (port == 0 || user.size() != 16 || secret.size() != 32) {
            return {};
        }
        return QCryptographicHash::hash(QByteArray::number(port) + ':' + user + secret, QCryptographicHash::Sha256);
    }

    QByteArray appIncludeCredentials(const QString &configuration)
    {
        constexpr int maximumSize = 1024 * 1024 + 4096;
        if (configuration.size() > maximumSize) {
            return {};
        }
        const auto encoded = configuration.toUtf8();
        if (encoded.size() > maximumSize) {
            return {};
        }
        const auto inbounds = QJsonDocument::fromJson(encoded).object().value(QStringLiteral("inbounds")).toArray();
        if (inbounds.size() != 1) {
            return {};
        }
        const auto inbound = inbounds.first().toObject();
        const auto settings = inbound.value(QStringLiteral("settings")).toObject();
        const auto accounts = settings.value(QStringLiteral("accounts")).toArray();
        const auto port = inbound.value(QStringLiteral("port")).toInt();
        if (inbound.value(QStringLiteral("protocol")).toString() != QStringLiteral("socks")
            || inbound.value(QStringLiteral("listen")).toString() != QStringLiteral("127.0.0.1")
            || settings.value(QStringLiteral("auth")).toString() != QStringLiteral("password") || accounts.size() != 1
            || port < 1 || port > (std::numeric_limits<quint16>::max)()) {
            return {};
        }
        const auto account = accounts.first().toObject();
        return appIncludeCredentials(static_cast<quint16>(port), account.value(QStringLiteral("user")).toString(),
                                     account.value(QStringLiteral("pass")).toString());
    }
}
#endif

qint64 Xray::start(const QString &cfg)
{
#ifdef Q_OS_WIN
    if (!m_appIncludeReservation.isEmpty()) {
        if (m_appIncludeStartAttempted || appIncludeCredentials(cfg) != m_appIncludeReservation) {
            return 0;
        }
        m_appIncludeStartAttempted = true;
    }
#endif
    if (m_currentToken != 0) {
        qDebug() << "Xray::start() engine is busy (token" << m_currentToken << "), stopping it for the new owner";
        stopXray();
        m_currentToken = 0;
    }

    if (!startXray(cfg)) {
        return 0;
    }

    m_currentToken = ++m_lastToken;
    qDebug() << "Xray::start() engine started, owner token" << m_currentToken;
    return m_currentToken;
}

bool Xray::stop(qint64 token)
{
    if (m_currentToken == 0) {
        return true;
    }

    if (token == 0 || token != m_currentToken) {
        qDebug() << "Xray::stop() stale owner token" << token << "(current" << m_currentToken << "), ignoring";
        return true;
    }

#ifdef Q_OS_WIN
    if (!m_appIncludeReservation.isEmpty()) {
        return false;
    }
#endif
    m_currentToken = 0;
    return stopXray();
}

bool Xray::stopAny()
{
#ifdef Q_OS_WIN
    if (!m_appIncludeReservation.isEmpty()) {
        return false;
    }
#endif
    if (m_currentToken == 0) {
        return true;
    }

    m_currentToken = 0;
    return stopXray();
}

qint64 Xray::currentToken() const
{
    return m_currentToken;
}

#ifdef Q_OS_WIN
bool Xray::reserveForAppInclude(quint16 port, const QString &username, const QString &password)
{
    if (m_currentToken != 0 || !m_appIncludeReservation.isEmpty()) {
        return false;
    }
    m_appIncludeReservation = appIncludeCredentials(port, username, password);
    return !m_appIncludeReservation.isEmpty();
}

bool Xray::ownsAppInclude(qint64 token, quint16 port, const QString &username, const QString &password) const
{
    return token != 0 && token == m_currentToken && !m_appIncludeReservation.isEmpty()
            && appIncludeCredentials(port, username, password) == m_appIncludeReservation;
}

bool Xray::releaseAppInclude()
{
    if (m_appIncludeReservation.isEmpty() || (m_appIncludeStartAttempted && !stopXray())) {
        return false;
    }
    m_currentToken = 0;
    m_appIncludeReservation.clear();
    m_appIncludeStartAttempted = false;
    return true;
}
#endif

bool Xray::startXray(const QString &cfg)
{
    qDebug() << "Xray::startXray()";
    const auto gatewayAndIface = NetworkUtilities::getGatewayAndIface();
    const QString defaultGateway = gatewayAndIface.first;
    const QNetworkInterface defaultIface = gatewayAndIface.second;
#ifdef Q_OS_LINUX
    m_defaultIfaceName = defaultIface.name().toUtf8();
#else
    m_defaultIfaceIdx = defaultIface.index();
#endif
    if (defaultIface.index() > 0) {
        qDebug() << "[xray] using uplink interface:" << defaultIface.name() << "(" << defaultIface.index() << ")";
    }

#ifdef Q_OS_MAC
    m_uplinkIfaceName = defaultIface.name();
    m_uplinkGateway = defaultGateway;
    if (!m_uplinkIfaceName.isEmpty()) {
        const bool installed = RouterMac::Instance().routeAddXray(m_uplinkIfaceName, m_uplinkGateway);
        if (!installed) {
            qWarning() << "[xray] failed to install xray routes on" << m_uplinkIfaceName;
        }
    }
#endif

    if (auto err = amnezia_xray_setsockcallback(ctxSockCallback, this); err != nullptr) {
        qDebug() << "[xray] sockopt failed: " << err;
        amnezia_xray_free(err);
        return false;
    }

    amnezia_xray_setloghandler(ctxLogHandler, this);

    QByteArray bytes = cfg.toUtf8();
    if (auto err = amnezia_xray_configure(bytes.data()); err != nullptr) {
        qDebug() << "[xray] configuration failed: " << err;
        amnezia_xray_free(err);
        return false;
    }

    if (auto err = amnezia_xray_start(); err != nullptr) {
        qDebug() << "[xray] failed to start: " << err;
        amnezia_xray_free(err);
        return false;
    }

    return true;
}

bool Xray::stopXray()
{
    qDebug() << "Xray::stopXray()";
    bool success = true;
    if (auto err = amnezia_xray_stop(); err != nullptr) {
        qDebug() << "[xray] failed to stop: " << err;
        amnezia_xray_free(err);
        success = false;
    }

#ifdef Q_OS_MAC
    if (!m_uplinkIfaceName.isEmpty()) {
        RouterMac::Instance().routeDeleteXray(m_uplinkIfaceName, m_uplinkGateway);
    }
    m_uplinkIfaceName.clear();
    m_uplinkGateway.clear();
#endif

    return success;
}

void Xray::logHandler(char* str)
{
    QMetaObject::invokeMethod(qApp, [str = QString::fromUtf8(str)] {
        qDebug() << "[xray]" << str;
    }, Qt::QueuedConnection);
}

void Xray::sockCallback(uintptr_t fd)
{
#ifdef Q_OS_MAC
    if (m_defaultIfaceIdx > 0) {
        setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &m_defaultIfaceIdx, sizeof(m_defaultIfaceIdx));
        setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &m_defaultIfaceIdx, sizeof(m_defaultIfaceIdx));
    }
#endif
#ifdef Q_OS_WIN
    if (DWORD idx = m_defaultIfaceIdx; idx > 0) {
        setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_IF, reinterpret_cast<char *>(&idx), sizeof(idx));
        idx = htonl(idx); // IP_UNICAST_IF expects index in network byte order
        setsockopt(fd, IPPROTO_IP, IP_UNICAST_IF, reinterpret_cast<char *>(&idx), sizeof(idx));
    }
#endif
#ifdef Q_OS_LINUX
    if (!m_defaultIfaceName.isEmpty()) {
        setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, m_defaultIfaceName.data(), m_defaultIfaceName.size());
        setsockopt(fd, SOL_SOCKET, SO_MARK, &amnezia::xray::xrayTrafficMark, sizeof(amnezia::xray::xrayTrafficMark));
    }
#endif
}
