# OctoPrint PSU Control - Tapo
Adds Tapo Smart Plug support to OctoPrint-PSUControl as a sub-plugin

## Setup
- Install the plugin using Plugin Manager from Settings
- Configure this plugin
- Select this plugin as a Switching and/or Sensing method in [PSU Control](https://github.com/kantlivelong/OctoPrint-PSUControl)

## Troubleshooting

### `403 Forbidden` on `/app/handshake1`

The device is refusing local API access. This is a setting on the plug, not a plugin bug,
and no update to this plugin can work around it.

Open the Tapo app, select the device, and enable **Third-Party Compatibility** (under the
device's Settings, or under *Me > Tapo Lab*). Firmware 1.4.x turns this switch off again
after an update, so it may need re-enabling after the plug auto-updates. If it is already
on, toggle it off and back on.

The plugin shows a popup in the OctoPrint UI when this happens; it closes by itself once
the device answers again.

### `error_code 1003` on `/app`

Firmware 1.4.x and later dropped the legacy AES passthrough protocol and only speak KLAP.
This message is expected on current firmware and harmless: the plugin uses KLAP and only
falls back to the old protocol for devices on older firmware. After the first 1003 the
plugin stops probing the legacy protocol for the rest of the session.

### Credentials

Use the e-mail address and password of the TP-Link account that **owns** the device. Both
are case sensitive. A shared/guest account will not authenticate locally.

## Support
Help can be found at the [OctoPrint Community Forums](https://community.octoprint.org)
