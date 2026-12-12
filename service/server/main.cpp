#include <QDir>

#include "version.h"
#include "localserver.h"
#include "logger.h"
#include "systemservice.h"
#include "core/utils/utilities.h"

#ifdef AMNEZIA_WINDOWS_APP_INCLUDE
    #include "windowsappinclude.h"
    #include "windowsappincludefilters.h"
#endif

#ifdef Q_OS_WIN
#include "platforms/windows/daemon/windowsdaemontunnel.h"
    #include "platforms/windows/daemon/windowssplittunnel.h"

namespace {
int s_argc = 0;
char** s_argv = nullptr;
}  // namespace

#endif

int runApplication(int argc, char** argv)
{
    QCoreApplication app(argc,argv);

#ifdef Q_OS_WIN
    if(argc > 2){
        s_argc = argc;
        s_argv = argv;
        QStringList tokens;
        for (int i = 1; i < argc; ++i) {
            tokens.append(QString(argv[i]));
        }

        if (!tokens.empty() && tokens[0] == "tunneldaemon") {
            WindowsDaemonTunnel daemon;
            return daemon.run(tokens);
        }
    }
#endif

    LocalServer localServer;
    return app.exec();

}

int main(int argc, char **argv)
{
#ifdef Q_OS_WIN
    if (argc == 2 && QString::fromLatin1(argv[1]) == QStringLiteral("--verify-installation")) {
        QCoreApplication app(argc, argv);
    #ifdef AMNEZIA_WINDOWS_APP_INCLUDE
        if (!WindowsAppInclude::verifyInstallation()) {
            return 1;
        }
    #endif
        return WindowsDaemonTunnel::isAvailable() ? 0 : 1;
    }
    if (argc == 2 && QString::fromLatin1(argv[1]) == QStringLiteral("--remove-owned-split-tunnel-driver")) {
        QCoreApplication app(argc, argv);
    #ifdef AMNEZIA_WINDOWS_APP_INCLUDE
        if (!WindowsAppIncludeFilters::removeOwnedCatalog()) {
            return 1;
        }
    #endif
        return WindowsSplitTunnel::uninstallDriver() ? 0 : 1;
    }
#endif
    Utils::initializePath(Logger::systemLogDir());

    if (argc >= 2) {
        qInfo() << "Started as console application";
        return runApplication(argc, argv);
    }
    else {
        qInfo() << "Started as system service";
#ifdef Q_OS_WIN
        SystemService systemService(argc, argv);
        return systemService.exec();
#else
    return runApplication(argc, argv);
#endif

    }
}
