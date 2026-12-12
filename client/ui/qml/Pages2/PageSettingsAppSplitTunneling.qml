import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import QtQuick.Dialogs

import QtCore

import SortFilterProxyModel 0.2

import PageEnum 1.0
import ContainerProps 1.0
import Style 1.0

import "./"
import "../Controls2"
import "../Controls2/TextTypes"
import "../Config"
import "../Components"

PageType {
    id: root

    readonly property bool pageEnabled: !ConnectionController.isConnected && !ConnectionController.isConnectionInProgress

    Component.onCompleted: {
        if (ConnectionController.isConnected) {
            PageController.showNotificationMessage(qsTr("Cannot change split tunneling settings during active connection"))
        }
    }

    Timer {
        interval: 15000
        running: Qt.platform.os === "windows" && root.visible && root.pageEnabled
        repeat: true
        triggeredOnStart: true
        onTriggered: AppSplitTunnelingController.refreshIncludeAvailability()
    }

    readonly property var routeModes: [
        { type: 1, segmentName: qsTr("Via VPN"), name: qsTr("Only the apps from the list should have access via VPN") },
        { type: 2, segmentName: qsTr("Directly"), name: qsTr("Apps from the list should not have access via VPN") }
    ]

    readonly property int routeModeIndex: AppSplitTunnelingController.routeMode === 2 ? 1 : 0
    readonly property bool windowsIncludeAvailable: Qt.platform.os === "windows" && AppSplitTunnelingController.windowsIncludeAvailable
    readonly property bool displayExecutablePaths: AppSplitTunnelingController.displayExecutablePaths
    readonly property string appFilterPattern: root.displayExecutablePaths
                                               ? AppSplitTunnelingController.executablePathFilter(searchField.textField.text)
                                               : ".*" + searchField.textField.text + ".*"

    Connections {
        target: AppSplitTunnelingController
        function onErrorOccurred(message) {
            if (root.visible && root.displayExecutablePaths) {
                PageController.showNotificationMessage(message)
            }
        }
    }

    ListViewType {
        id: listView

        anchors.top: parent.top
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: addAppPanel.top

        model: SortFilterProxyModel {
            id: proxyAppSplitTunnelingModel
            sourceModel: AppSplitTunnelingModel
            filters: AnyOf {
                RegExpFilter {
                    roleName: "appPath"
                    pattern: root.appFilterPattern
                    caseSensitivity: Qt.CaseInsensitive
                }
                RegExpFilter {
                    enabled: root.displayExecutablePaths
                    roleName: "executablePath"
                    pattern: root.appFilterPattern
                    caseSensitivity: Qt.CaseInsensitive
                }
            }
            sorters: [
                RoleSorter { roleName: "appPath"; sortOrder: Qt.AscendingOrder }
            ]
        }

        header: ColumnLayout {
            width: listView.width

            z: 2

            spacing: 0

            onHeightChanged: {
                if (!listView.moving) {
                    Qt.callLater(listView.positionViewAtBeginning)
                }
            }

            NavigationBarType {
                id: navigationBar

                Layout.fillWidth: true

                title: qsTr("App split tunneling")
            }

            ListItemType {
                Layout.fillWidth: true
                Layout.leftMargin: 16
                Layout.rightMargin: 16

                enabled: root.pageEnabled

                text: qsTr("App split tunneling")

                onClicked: {
                    splitTunnelingSwitch.toggle()
                    splitTunnelingSwitch.toggled()
                }

                SwitchType {
                    id: splitTunnelingSwitch

                    focusPolicy: Qt.NoFocus

                    checked: AppSplitTunnelingController.isSplitTunnelingEnabled

                    onToggled: AppSplitTunnelingController.toggleSplitTunneling(checked)
                }
            }

            SegmentedControlType {
                id: modeSelector

                Layout.fillWidth: true
                Layout.topMargin: 24
                Layout.leftMargin: 16
                Layout.rightMargin: 16

                enabled: root.pageEnabled && (Qt.platform.os === "android" || root.windowsIncludeAvailable
                          || (Qt.platform.os === "windows" && root.routeModeIndex === 0))

                model: root.routeModes.map(function(mode) { return mode.segmentName })
                currentIndex: root.routeModeIndex

                onActivated: function(index) {
                    if (AppSplitTunnelingController.routeMode !== root.routeModes[index].type) {
                        AppSplitTunnelingController.routeMode = root.routeModes[index].type
                    }
                }

                Connections {
                    target: AppSplitTunnelingController

                    function onRouteModeChanged() {
                        modeSelector.currentIndex = root.routeModeIndex
                    }
                }
            }

            BodyTextType {
                Layout.fillWidth: true
                Layout.topMargin: 8
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                Layout.bottomMargin: 24

                text: root.routeModes[modeSelector.currentIndex].name
                color: AmneziaStyle.color.textSecondary
            }

            NotificationType {
                Layout.fillWidth: true
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                Layout.bottomMargin: 24

                text: {
                    if (!AppSplitTunnelingController.windowsIncludeChecked) {
                        return qsTr("Checking the AmneziaVPN service…")
                    }
                    if (root.windowsIncludeAvailable) {
                        return qsTr("The rule applies to new connections from every instance of the selected EXE at this path. Add other executables separately, including those started by the app. Windows DNS Client uses the system DNS settings.")
                    }
                    return root.displayExecutablePaths
                            ? qsTr("Via VPN is unavailable. Your selection is saved. Check the AmneziaVPN service and try again.")
                            : qsTr("Via VPN is unavailable. Check that your installation supports it and the AmneziaVPN service is running.")
                }

                visible: (Qt.platform.os === "windows") && root.pageEnabled
                         && (!root.windowsIncludeAvailable || root.routeModeIndex === 0)
            }
        }

        delegate: Item {
            width: listView.width
            implicitHeight: appItem.implicitHeight

            enabled: root.pageEnabled

            ListItemType {
                id: appItem

                anchors.fill: parent
                anchors.leftMargin: 16
                anchors.rightMargin: 16

                text: root.displayExecutablePaths && executablePath !== "" ? executablePath : appPath
                subtitle: root.visible && root.displayExecutablePaths && !AppSplitTunnelingController.isExecutableAvailable(executablePath)
                          ? qsTr("Executable unavailable. Remove this entry and add the application again.") : ""
                titleWrapMode: root.displayExecutablePaths && executablePath !== ""
                               ? Text.WrapAtWordBoundaryOrAnywhere : Text.WordWrap
                trailingIconSource: "qrc:/images/controls/trash.svg"

                onClicked: {
                    const selectedMode = AppSplitTunnelingController.routeMode
                    const selectedPath = root.displayExecutablePaths ? executablePath : ""
                    const controller = AppSplitTunnelingController
                    var headerText = qsTr("Remove ") + appItem.text + "?"
                    var yesButtonText = qsTr("Continue")
                    var noButtonText = qsTr("Cancel")

                    var yesButtonFunction = selectedPath ? function() {
                        if (root.pageEnabled && controller.routeMode === selectedMode) {
                            controller.removeAppByPath(selectedPath)
                        }
                    } : function() {
                        if (root.pageEnabled && controller.routeMode === selectedMode) {
                            controller.removeApp(proxyAppSplitTunnelingModel.mapToSource(index))
                        }
                    }
                    var noButtonFunction = function() {
                    }

                    Dialogs.askQuestion(headerText, "", yesButtonText, noButtonText, yesButtonFunction, noButtonFunction,
                                        appItem.titleWrapMode)
                }
            }
        }
    }

    Rectangle {
        id: addAppPanel

        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        anchors.bottomMargin: searchField.textField.activeFocus ? 0 : PageController.imeHeight

        implicitHeight: searchField.implicitHeight + 32 + PageController.safeAreaBottomMargin

        color: AmneziaStyle.color.bgBase

        TextFieldType {
            id: searchField

            anchors.top: parent.top
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.topMargin: 24
            anchors.leftMargin: 16
            anchors.rightMargin: 16

            enabled: root.pageEnabled

            textField.placeholderText: qsTr("application name")
            buttonImageSource: "qrc:/images/controls/plus.svg"
            buttonJoined: true

            rightButtonClickedOnEnter: true

            clickedFunc: function() {
                searchField.focus = false
                PageController.showBusyIndicator(true)

                if (Qt.platform.os === "windows") {
                    const selectedMode = AppSplitTunnelingController.routeMode
                    var fileName = SystemController.getFileName(qsTr("Open executable file"),
                                                                root.displayExecutablePaths ? qsTr("Executable files (*.exe)")
                                                                                            : qsTr("Executable files (*.*)"))
                    if (root.pageEnabled && AppSplitTunnelingController.routeMode === selectedMode && fileName !== "") {
                        AppSplitTunnelingController.addApp(fileName)
                    }
                } else if (Qt.platform.os === "android"){
                    installedAppDrawer.open()
                }

                PageController.showBusyIndicator(false)
            }
        }
    }

    InstalledAppsDrawer {
        id: installedAppDrawer
    }
}
