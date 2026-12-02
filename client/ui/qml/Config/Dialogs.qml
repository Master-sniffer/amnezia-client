pragma Singleton

import QtQuick

QtObject {
    signal questionRequested(string headerText, string descriptionText, string yesButtonText, string noButtonText,
                             var yesButtonFunction, var noButtonFunction, int headerWrapMode)

    function askQuestion(headerText, descriptionText, yesButtonText, noButtonText, yesButtonFunction, noButtonFunction, headerWrapMode) {
        questionRequested(headerText, descriptionText, yesButtonText, noButtonText, yesButtonFunction, noButtonFunction,
                          headerWrapMode === undefined ? Text.WordWrap : headerWrapMode)
    }
}
