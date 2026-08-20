/*
 * Surfaces Tapo connection failures in the UI.
 *
 * A 403 from the plug needs the user to flip a switch in the Tapo app, so it is useless
 * buried in octoprint.log. The backend only sends a message when the state actually
 * changes, so one failure produces one popup no matter how often PSU Control polls.
 */
$(function () {
    function PSUControlTapoViewModel(parameters) {
        var self = this;

        self.popup = undefined;

        self._closePopup = function () {
            if (self.popup !== undefined) {
                self.popup.remove();
                self.popup = undefined;
            }
        };

        self._title = function (state) {
            switch (state) {
                case "blocked":
                    return "Tapo: local access blocked";
                case "auth_failed":
                    return "Tapo: login rejected";
                default:
                    return "Tapo: device unreachable";
            }
        };

        self.onDataUpdaterPluginMessage = function (plugin, data) {
            if (plugin !== "psucontrol_tapo") return;

            // The device answered again, retract whatever we were showing.
            if (data.state === "ok" || !data.message) {
                self._closePopup();
                return;
            }

            // Never stack popups: replace the previous one.
            self._closePopup();
            self.popup = new PNotify({
                title: self._title(data.state),
                text: data.message,
                type: "error",
                // Needs a manual fix in the Tapo app, so do not fade away.
                hide: false
            });
        };
    }

    OCTOPRINT_VIEWMODELS.push({
        construct: PSUControlTapoViewModel,
        // No dependencies and no elements: this is a global listener, so the popup
        // shows up regardless of which tab the user is on.
        dependencies: [],
        elements: []
    });
});
