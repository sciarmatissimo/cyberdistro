# Desktop — a macOS-inspired experience (without Apple assets)

Goal: macOS-inspired elegance, consistency and simplicity, achieved by
**configuring KDE Plasma** rather than rewriting a desktop environment. No
Apple logos, icons, fonts or other proprietary assets.

## Choices
- **KDE Plasma** (Wayland, with X11 fallback): highly themeable, actively
  maintained, solid HiDPI/scaling and accessibility, two native themes
  (light/dark).
- **Top panel**: system status (network, privacy, battery, notifications) +
  global menu. **Bottom dock**: favorite apps and open windows.
- **Central launcher / universal search**: KRunner (apps, files, guides, actions).
- **Free icons/fonts**: Papirus (icons), Inter/Noto (fonts). No unlicensed fonts.
- **Light animations** (compositor), which can be turned off in the *Basic*
  profile.

## Where the configuration lives
The Plasma, SDDM and theme configuration is applied to the image through:
- packages: `build/config/package-lists/00-system.list.chroot`
- skel/system files: `build/config/includes.chroot/` (e.g. `/etc/skel` for the
  defaults of the `analyst` user profile)
- the **`org.cyberdistro.desktop` look-and-feel** (`desktop/look-and-feel/`):
  panel layout (`contents/layouts/org.kde.plasma.desktop-layout.js`) and
  theme/icon defaults (`contents/defaults`). It is selected for all users via
  `/etc/xdg/kdeglobals` (`LookAndFeelPackage=`), so plasmashell applies it at
  first startup. Bottom bar: menu → System Settings → **Security Center** →
  Files → Terminal → Tor Browser. The `0250-desktop-layout` hook checks that
  every launcher exists.

## Accessibility
- **Orca** screen reader, scaling, high contrast (Plasma themes), shortcuts.
- Goal: common operations can be completed without a terminal.

## Localization
- Complete **it/en** interface (see `security-center/.../i18n/`); the
  architecture is ready for more languages (one YAML file per language).

## Status
Configured (package lists, includes, look-and-feel). **Not started** in this
environment (no display): the layout rendering must be verified on a VM or
real hardware.
