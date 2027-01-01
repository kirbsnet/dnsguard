# DNS Guard (Switch 2, kaiHEN)

An app plus a background plugin that keeps every saved network on 90DNS and turns
Wi-Fi off when that cannot be confirmed.

**Status: untested on a console.** The code passes a type check against the
libounce and kaiHEN headers, and the config code passes its tests on a PC.

## Build (GitHub, nothing to install)

1. Create a GitHub repository and upload everything in this folder, including `.github`.
2. Open **Actions**, wait for **build** to finish, and download the `dns-guard` artifact.

Or on a PC with Docker:

    git clone https://github.com/ouncebrew/ounce-devkit
    docker build -t ounce-devkit ounce-devkit
    docker run --rm -v "$PWD:/build" -w /build ounce-devkit make

The result is `app/dns-guard.nro`. The plugin is packed inside it.

## Before first use

In System Settings, on every network: **turn IPv6 off**, and set 90DNS by hand once.
The plugin only controls IPv4 DNS. Keep the console in flight mode until this is done.

## Install and use

1. Copy `dns-guard.nro` to `/switch/` on the SD card.
2. Start kaiHEN, open the app from the homebrew menu.
3. Pick a region, turn **Protection** on. This installs and starts the plugin.
4. Press **Run test**.

## First run checks

- "Plugin error" or a non-zero last error: the plugin was refused a system service.
  Note the code; `/kaihen/plugin-status.txt` also helps.
- Change the DNS by hand in System Settings. Within a few seconds it should be
  put back.

## Limits

- Nothing runs between a reboot and loading kaiHEN. The saved DNS settings stay,
  but new networks are unprotected then.
- A new network can be online for about a second before it is caught.
- A wired connection cannot be turned off. The app shows "UNSAFE".
- IPv6 is not enforced. The test reports a leak only if a lookup reveals it.
- Turning protection off leaves the DNS settings in place. Change them in
  System Settings if you want automatic DNS back.
- If Wi-Fi stays off and the app cannot restore it, turn flight mode off in
  System Settings and delete `/config/dns-guard/wifi_off`.
- DNS blocking lowers ban risk but does not remove it. kaiHEN has full system
  access, and a faulty homebrew can brick a console.

## License

The plugin links kaiHEN's libkaihen (ISC) and libounce (ISC).
