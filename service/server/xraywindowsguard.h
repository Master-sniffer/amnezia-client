#pragma once

#include "xraywindowsroutes.h"

#include <QScopeGuard>

namespace XrayWindowsRoutes
{
    class GuardJournal
    {
        Q_DISABLE_COPY_MOVE(GuardJournal)

    public:
        explicit GuardJournal(const QString &applicationKey) : m_applicationKey(applicationKey)
        {
            const auto path = m_applicationKey + QStringLiteral("\\XrayIpv6Guard");
            m_status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, reinterpret_cast<LPCWSTR>(path.utf16()), 0,
                                     KEY_QUERY_VALUE | KEY_SET_VALUE, &m_key);
        }

        ~GuardJournal()
        {
            if (m_key) {
                RegCloseKey(m_key);
            }
        }

        bool install(const NET_LUID &loopback, const QStringList &prefixes, QList<MIB_IPFORWARD_ROW2> &owned)
        {
            if (!owned.isEmpty() || !openForInstall()) {
                return false;
            }
            auto rollback = qScopeGuard([&] {
                if (!release(prefixes, owned)) {
                    qWarning() << "Could not roll back the Xray IPv6 guard";
                }
            });
            for (const auto &prefix : prefixes) {
                const auto row = route(loopback, prefix);
                auto current = row;
                const auto status = GetIpForwardEntry2(&current);
                if (status != ERROR_NOT_FOUND && status != ERROR_FILE_NOT_FOUND) {
                    return false;
                }
                if (RegSetValueExW(m_key, reinterpret_cast<LPCWSTR>(prefix.utf16()), 0, REG_QWORD,
                                   reinterpret_cast<const BYTE *>(&loopback.Value), sizeof(loopback.Value))
                            != ERROR_SUCCESS
                    || CreateIpForwardEntry2(&row) != NO_ERROR) {
                    return false;
                }
                owned.append(row);
            }
            rollback.dismiss();
            return true;
        }

        bool release(const QStringList &prefixes, QList<MIB_IPFORWARD_ROW2> &owned)
        {
            for (auto remaining = prefixes.size(); remaining > 0; --remaining) {
                if (remaining == owned.size()) {
                    if (!removeIfUnchanged(owned.constLast())) {
                        return false;
                    }
                    owned.removeLast();
                }
                if (!forget(prefixes.at(remaining - 1))) {
                    return false;
                }
            }
            return owned.isEmpty();
        }

        bool recover(const NET_LUID &loopback, const QStringList &prefixes)
        {
            if (!m_key) {
                return m_status == ERROR_FILE_NOT_FOUND || m_status == ERROR_PATH_NOT_FOUND;
            }
            bool ok = true;
            for (const auto &prefix : prefixes) {
                quint64 luid = 0;
                DWORD size = sizeof(luid);
                const auto read = RegGetValueW(m_key, nullptr, reinterpret_cast<LPCWSTR>(prefix.utf16()),
                                               RRF_RT_REG_QWORD, nullptr, &luid, &size);
                if (read == ERROR_FILE_NOT_FOUND) {
                    continue;
                }
                if (read != ERROR_SUCCESS || size != sizeof(luid) || !luid || luid != loopback.Value) {
                    ok = false;
                    continue;
                }

                if (!removeIfUnchanged(route(loopback, prefix)) || !forget(prefix)) {
                    ok = false;
                }
            }
            return ok;
        }

    private:
        bool openForInstall()
        {
            if (m_key) {
                return true;
            }
            HKEY parent = nullptr;
            if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, reinterpret_cast<LPCWSTR>(m_applicationKey.utf16()), 0, nullptr,
                                REG_OPTION_NON_VOLATILE, KEY_CREATE_SUB_KEY, nullptr, &parent, nullptr)
                != ERROR_SUCCESS) {
                return false;
            }
            const auto close = qScopeGuard([parent] { RegCloseKey(parent); });
            return RegCreateKeyExW(parent, L"XrayIpv6Guard", 0, nullptr, REG_OPTION_VOLATILE,
                                   KEY_QUERY_VALUE | KEY_SET_VALUE, nullptr, &m_key, nullptr)
                    == ERROR_SUCCESS;
        }

        bool forget(const QString &prefix)
        {
            if (!m_key) {
                return m_status == ERROR_FILE_NOT_FOUND || m_status == ERROR_PATH_NOT_FOUND;
            }
            const auto status = RegDeleteValueW(m_key, reinterpret_cast<LPCWSTR>(prefix.utf16()));
            return status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND;
        }

        QString m_applicationKey;
        HKEY m_key = nullptr;
        LSTATUS m_status;
    };
}
