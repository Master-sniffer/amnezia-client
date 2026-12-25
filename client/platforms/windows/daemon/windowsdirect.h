#ifndef WINDOWSDIRECT_H
#define WINDOWSDIRECT_H

#include <QLocalSocket>
#include <QStringList>

#include <memory>

namespace WindowsDirect
{
    bool installedUnderProgramFiles();
    bool installedClient(QLocalSocket &socket);

    class Session final
    {
    public:
        ~Session();
        static std::unique_ptr<Session> start(quint64 tunnel, quint64 uplink, const QString &program,
                                              const QStringList &applications);
        bool isConnected() const;
        bool stop();
        QLocalSocket socket;

    private:
        void *m_server = nullptr;
        QString m_name;
        bool m_stopping = false;
    };
}

#endif
