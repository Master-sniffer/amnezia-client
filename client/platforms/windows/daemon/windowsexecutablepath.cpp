/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "windowsexecutablepath.h"

#include <windows.h>

#include <QDebug>
#include <QUrl>
#include <string>

QString WindowsExecutablePath::toNative(const QString &path)
{
    QString normalized = path.trimmed();
    if (normalized.startsWith("file:", Qt::CaseInsensitive)) {
        const QString localPath = QUrl(normalized).toLocalFile();
        if (!localPath.isEmpty()) {
            normalized = localPath;
        }
    }
    normalized.replace('/', '\\');
    auto parts = normalized.split(QLatin1Char('\\'), Qt::SkipEmptyParts);
    if (parts.size() < 2 || !parts.front().contains(QLatin1Char(':'))) {
        qWarning() << "Invalid executable path for DOS device conversion";
        return {};
    }
    const auto drive = parts.takeFirst().toStdWString();
    std::wstring buffer(2048, L'\0');
    for (int attempt = 0; attempt < 4; ++attempt) {
        if (QueryDosDeviceW(drive.c_str(), buffer.data(), static_cast<DWORD>(buffer.size()))) {
            parts.prepend(QString::fromWCharArray(buffer.data()));
            return parts.join(QLatin1Char('\\'));
        }
        const auto error = GetLastError();
        if (error != ERROR_INSUFFICIENT_BUFFER) {
            qWarning() << "QueryDosDeviceW failed" << error;
            return {};
        }
        buffer.resize(buffer.size() * 2);
    }
    qWarning() << "QueryDosDeviceW failed after buffer growth";
    return {};
}
