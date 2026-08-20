# coding=utf-8
from __future__ import absolute_import
import os
import threading
import time

__author__ = "Dennis Schwerdel <schwerdel@gmail.com>"
__license__ = "GNU Affero General Public License http://www.gnu.org/licenses/agpl.html"
__copyright__ = "Copyright (C) 2022 Dennis Schwerdel - Released under terms of the AGPLv3 License"

import octoprint.plugin
from .tapo import P100, TapoAuthError, ThirdPartyBlockedError
from . import tapo

# PSU Control polls get_psu_state() several times a second. Refresh the cached value at
# most this often, otherwise every poll opens a new connection to the plug.
MIN_REFRESH_INTERVAL = 2.0


def _mask(key, value):
    """Render a settings value safe to write into octoprint.log."""
    if not value:
        return "<empty>"
    if key == "password":
        return "<set>"
    if key == "username":
        name, at, domain = str(value).partition("@")
        return "{}***{}{}".format(name[:1], at, domain)
    return value


# RestartNeedingPlugin is deliberately not listed: AssetPlugin already derives from it,
# and naming it here as well puts a base class ahead of its own subclass, which makes
# the MRO unsolvable and the plugin fail to import.
class PSUControl_Tapo(octoprint.plugin.StartupPlugin,
                      octoprint.plugin.AssetPlugin,
                      octoprint.plugin.TemplatePlugin,
                      octoprint.plugin.SettingsPlugin):

    def __init__(self):
        self.config = dict()
        self.device = None
        self.last_status = None
        self._refresh_lock = threading.Lock()
        self._refreshing = False
        self._last_refresh = 0.0
        # Last state pushed to the browser, so a failure that repeats on every poll
        # produces one popup and one log line rather than hundreds.
        self._notified_state = None


    def get_settings_defaults(self):
        return dict(
            address = '',
            username = '',
            password = ''
        )


    def on_settings_initialized(self):
        # Route the tapo module's logs through the plugin logger. Once, not on every
        # settings save.
        tapo.log = self._logger
        self.reload_settings()


    def on_settings_save(self, data):
        octoprint.plugin.SettingsPlugin.on_settings_save(self, data)
        self.reload_settings()


    def get_settings_version(self):
        return 1


    def on_settings_migrate(self, target, current=None):
        pass


    def _reconnect(self):
        self._logger.info(f"Connecting to Tapo device at {self.config['address']}")
        self.device = P100(
            self.config["address"],
            self.config["username"],
            self.config["password"],
            # Keep the legacy protocol's RSA key out of the world-readable /tmp.
            keypair_file=os.path.join(self.get_plugin_data_folder(), "tapo.key"),
        )

    def reload_settings(self):
        for k, v in self.get_settings_defaults().items():
            if type(v) == str:
                v = self._settings.get([k])
            elif type(v) == int:
                v = self._settings.get_int([k])
            elif type(v) == float:
                v = self._settings.get_float([k])
            elif type(v) == bool:
                v = self._settings.get_boolean([k])

            self.config[k] = v
            self._logger.debug("{}: {}".format(k, _mask(k, v)))
        try:
            summary = ", ".join(f"{k}={_mask(k, v)}" for k, v in self.config.items())
            self._logger.info(f"Config: {summary}")
            self._reconnect()
        except Exception:
            self._logger.exception(f"Failed to connect to Tapo device")


    def on_startup(self, host, port):
        psucontrol_helpers = self._plugin_manager.get_helpers("psucontrol")
        if not psucontrol_helpers or 'register_plugin' not in psucontrol_helpers.keys():
            self._logger.warning("The version of PSUControl that is installed does not support plugin registration.")
            return

        self._logger.debug("Registering plugin with PSUControl")
        psucontrol_helpers['register_plugin'](self)


    def _describe(self, exc):
        """Map an exception to a (state, human readable cause) pair."""
        if isinstance(exc, ThirdPartyBlockedError):
            return "blocked", (
                "The Tapo device refused local access (HTTP 403). Open the Tapo app, "
                "select this device and enable 'Third-Party Compatibility' (device "
                "Settings, or Me > Tapo Lab). Firmware 1.4.x turns this off again "
                "after an update."
            )
        if isinstance(exc, TapoAuthError):
            return "auth_failed", (
                "The Tapo device rejected the configured credentials. Use the e-mail "
                "and password of the TP-Link account that owns the device; both are "
                "case sensitive."
            )
        return "error", (
            f"Cannot reach the Tapo device at {self.config.get('address')}: {exc}"
        )

    def _notify(self, state, message=None):
        """Push a state change to the browser, only when the state actually changed."""
        if state == self._notified_state:
            return
        self._notified_state = state
        try:
            self._plugin_manager.send_plugin_message(
                self._identifier, dict(state=state, message=message)
            )
        except Exception:
            self._logger.exception("Failed to send plugin message")

    def _handle_error(self, action, exc):
        """Log one actionable line instead of a stack trace, and tell the UI."""
        state, message = self._describe(exc)
        if state == self._notified_state:
            # Same failure as last time. PSU Control keeps polling, do not flood the log.
            self._logger.debug(f"{action}: {message}")
        else:
            self._logger.error(f"{action}: {message}")
            if state == "error":
                self._logger.debug("Details", exc_info=True)
        self._notify(state, message)

    def _switch(self, on):
        action = "Switching PSU On" if on else "Switching PSU Off"
        self._logger.debug(action)
        if not self.device:
            self._reconnect()
        try:
            self.device.set_status(on)
        except Exception as e:
            self.device = None
            self._handle_error(action, e)
            raise
        self.last_status = on
        self._notify("ok")

    def turn_psu_on(self):
        self._switch(True)

    def turn_psu_off(self):
        self._switch(False)


    def _fetch_psu_state(self):
        if not self.device:
            self._reconnect()
        self._logger.debug("get_psu_state")
        try:
            self.last_status = self.device.get_status()
        except Exception as e:
            self.device = None
            self._handle_error("Failed to get PSU state", e)
            raise
        self._notify("ok")

    def _refresh_in_background(self):
        try:
            self._fetch_psu_state()
        except Exception:
            pass  # already reported by _handle_error
        finally:
            with self._refresh_lock:
                self._refreshing = False
                self._last_refresh = time.monotonic()

    def get_psu_state(self):
        if self.last_status is None:
            # Nothing cached yet, so the caller has to wait for a real answer. Throttle
            # it all the same: while the device is unreachable this is hit on every poll.
            with self._refresh_lock:
                due = time.monotonic() - self._last_refresh >= MIN_REFRESH_INTERVAL
                self._last_refresh = time.monotonic()
            if due:
                try:
                    self._fetch_psu_state()
                except Exception:
                    pass  # already reported by _handle_error
            return bool(self.last_status)

        # Refresh in the background, at most one thread in flight at a time.
        with self._refresh_lock:
            start = (not self._refreshing
                     and time.monotonic() - self._last_refresh >= MIN_REFRESH_INTERVAL)
            if start:
                self._refreshing = True
        if start:
            threading.Thread(target=self._refresh_in_background, daemon=True).start()
        return self.last_status

    def get_template_configs(self):
        return [
            dict(type="settings", custom_bindings=False)
        ]

    def is_template_autoescaped(self):
        # The settings template only contains knockout bindings, no HTML pushed in
        # through variables, so autoescaping is safe.
        return True

    def get_assets(self):
        return dict(js=["js/psucontrol_tapo.js"])


    def get_update_information(self):
        return dict(
            psucontrol_tapo=dict(
                displayName="PSU Control - Tapo",
                displayVersion=self._plugin_version,

                # version check: github repository
                type="github_release",
                user="dswd",
                repo="OctoPrint-PSUControl-Tapo",
                current=self._plugin_version,

                # update method: pip w/ dependency links
                pip="https://github.com/dswd/OctoPrint-PSUControl-Tapo/archive/{target_version}.zip"
            )
        )

__plugin_name__ = "PSU Control - Tapo"
__plugin_pythoncompat__ = ">=2.7,<4"

def __plugin_load__():
    global __plugin_implementation__
    __plugin_implementation__ = PSUControl_Tapo()

    global __plugin_hooks__
    __plugin_hooks__ = {
        "octoprint.plugin.softwareupdate.check_config": __plugin_implementation__.get_update_information
    }
