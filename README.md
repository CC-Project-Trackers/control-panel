# Control Panel

One window that shows the AI tools, developer tools and apps on your computer: what each one is, where it is and what uses it. You can install, update, test and remove them from there, and undo most changes. It runs on Macs and on Ubuntu.

## Install it on a Mac

For macOS 14 or newer, with an Apple or an Intel processor.

1. Download **Mac-Control-Panel-….dmg** from the [newest release](https://github.com/CC-Project-Trackers/control-panel/releases/latest) and open it.
2. Drag **Mac Control Panel** onto the **Applications** folder next to it.
3. Open it from your Applications folder. macOS says that it could not check the app, because it does not come from a registered Apple developer. Press **Done**.
4. Open **System Settings**, then **Privacy & Security**. Scroll down to **Security** and press **Open Anyway** next to Mac Control Panel. macOS asks for your password.

You only do this once. After that it opens like any other app.

## Install it on Ubuntu

For Ubuntu 24.04 or newer with a desktop.

1. Download **control-panel_…_all.deb** from the [newest release](https://github.com/CC-Project-Trackers/control-panel/releases/latest).
2. Open Terminal and run this. It asks for your password and brings what it needs.

```bash
sudo apt install ~/Downloads/control-panel_*_all.deb
```

3. Open **Control Panel** from your apps.

## Updates

It looks for a newer version about once a day and shows a button when there is one. You don't need a GitHub account. Every update is checked against the code on this page before it is used, and you can go back to the version you had.

## Good to know

- **It shows its steps first.** Nothing is installed, changed or removed before you have seen the steps and said yes.
- **Undo is on the Activity page.** What it removes goes to a backup folder first where that is possible. Clearing disk space can't be undone, and undoing an uninstall usually installs the app again, sometimes in a newer version.
- **What it found stays on your computer.** To look for updates it asks the places your tools came from, such as Homebrew, npm, PyPI and GitHub, and those see the names of the packages it asks about. It has no account and no tracking.
- **Keys and passwords are never shown.**

## Your own rules

To keep something from ever being changed, make a file called `~/.config/control-panel/rules.json`. This one protects a Homebrew package, and everything with "my-server" in its name or place:

```json
{
  "exact": { "brew-formula:postgresql@17": { "update_policy": "PINNED_GUARDRAIL" } },
  "control_panel": { "protect": ["my-server"] }
}
```

Press Rescan after you change it.

## Remove it

Switch off the weekly check-up and opening at sign-in, if you used those. On a Mac, drag Mac Control Panel to the Trash. On Ubuntu, run `sudo apt remove control-panel`. Its backups stay in the hidden folder `.local/state` in your home folder, so nothing you removed with it is lost.

It is shared as it is, without any warranty.
