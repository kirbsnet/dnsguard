# DNS Guard

Keeps a Nintendo Switch 2 running [kaiHEN](https://github.com/ouncebrew/kaihen) on
[90DNS](https://gitlab.com/a/90dns), using an app and a background plugin.

![DNS Guard](docs/screenshot.png)

*Screenshot rendered on a PC from the app's drawing code.*

> **Use at your own risk.** This is early software, tried on one console. It changes
> the console's saved network settings. DNS blocking lowers ban risk but does not
> remove it.

## Features

- Sets USA, NOT USA or custom DNS on every saved network
- Turns Wi-Fi off when it cannot confirm the settings
- Optionally turns IPv6 off on every saved network
- Built-in test

## Requirements

A Switch 2 running kaiHEN 1.0.0 or newer.

## Install

1. Download `dns-guard.nro` from Releases and copy it to `/switch/` on the SD card.
2. Turn mobile or internet data off, or stay in flight mode.
3. Start kaiHEN and open DNS Guard.
4. Pick a region (**USA** for the Americas, **NOT USA** elsewhere).
5. Turn on **Protection** and **Disable IPv6**.
6. If the app shows **Restart console**, restart. Wi-Fi stays off until then.
7. Load kaiHEN again, then press **Run test** online. If you need Wi-Fi to load
   kaiHEN, turn flight mode off in System Settings first.

After updating the app, turn Protection off and on to update the plugin.

## Limits

- The plugin does not run between a restart and loading kaiHEN.
- A new network can be online briefly before it is caught.
- Wired connections cannot be turned off.
- IPv6 changes apply only after a restart, so the plugin keeps Wi-Fi off from
  the change until then. This includes networks you add later.
- The IPv6 setting was worked out from dumps on one console and may differ on
  other firmware.
- Turning the switches off does not restore your old settings. Use System Settings.
- If Wi-Fi stays off, turn flight mode off in System Settings and delete
  `/config/dns-guard/wifi_off`.
- To remove the plugin, delete `/kaihen/plugins/dnsguard` and restart.

## Build

Push to GitHub and download the artifact from the **build** workflow. To build
locally with Docker, run the commands from the two build steps in
`.github/workflows/build.yml`.

## License

MIT. Built with libkaihen and libounce, both ISC.
