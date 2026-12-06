---
title: Application Settings
summary: Appearance, fonts, editors, terminal defaults, embedded browser behavior, and portable preferences.
order: 5
---

# Application Settings

Open **Settings** in the main navigation. These preferences apply across projects.
Project execution limits, upstream proxy settings, and AI providers remain in
**Project settings** inside each project.

Change preferences, then choose **Save**. Saving applies appearance and
editor preferences immediately. **Discard** returns to the last saved values.
Draft values survive navigation between settings sections. Search finds controls
across every section; section defaults can be restored without resetting other
sections.

## Appearance

Choose Dark, Light, Midnight, High contrast, or Follow system. Accent colors,
interface and monospace fonts, interface scale, density, and reduced motion are
configurable. IBM Plex Sans and Mono ship with AWE for offline use. System fonts
use fonts installed on the current device. Interface scale and embedded website
zoom are independent. Drawing canvases also retain their own content zoom and coordinate units.

## Editors and terminal

Configure code font size, line spacing, indentation, long-line wrapping, message
line numbers, and body pretty-printing defaults. Pretty formatting affects the
body; it does not turn HTTP headers into JSON or change raw message bytes.
Existing Decoder and Comparer buffers retain their own saved wrap settings;
new buffers use the global default. Terminal preferences control the font size,
cursor style and blink, and scrollback. Terminals use the selected monospace font.

## Embedded browser

Desktop preferences control the new-tab page, default named session, website zoom,
tab restoration, pop-ups, download behavior and folder, spellchecking, JavaScript,
autoplay, user agent, and website permissions. New-tab pages accept `about:blank`
or HTTP/HTTPS URLs. Named sessions remain isolated per project. Changing a default
session does not move existing tabs into a different session.

Zoom, spellchecking, user-agent selection, and permission policy apply to existing
views; reload a page to send its new user agent. JavaScript and autoplay changes
apply to newly opened tabs. Close and reopen a tab to recreate its browser view.
Disabling tab restoration takes effect at the next desktop startup and keeps
website storage and profiles.

Automatic downloads retain existing files and assign unique names. Permission
policy can ask or block, with separate controls for media, location, notifications,
and clipboard requests. Blocking takes precedence over earlier temporary grants.
**Clear temporary permission grants** removes those grants while retaining cookies,
website storage, and extensions. It affects future permission checks; it does not
terminate media streams that are already running.

The **Saved user agents** collection accepts a pasted list with one user agent per
line, or a file upload. Text files contain one user agent per line; JSON files contain
an array of strings. Uploads can be up to 5 MB. Blank lines and duplicates are skipped.
Search by browser, platform, or other
text, then select an entry and save changes to apply it. You can also add the current
custom value to the collection or select **Chromium default**. Removing the selected
entry returns the form to Chromium's default; save to apply the change. Collections
support up to 10,000 entries of 512 characters each, with paged results for large
lists. The collection and selected value persist across restarts and are included
in preference imports and exports. Reload existing pages after changing the agent.

For a different user agent in one project, open **Project settings → Embedded
browser**, also linked from the browser's options menu. **Use app default** follows
the current app preference. **Override for this project** accepts a custom value or
a choice from the searchable app collection. **Chromium default** uses the native
browser identity even when the app has a custom default. The project override is
stored with the project and applies to all of its browser sessions. Saving updates
its open tabs; reload existing sites to use the new identity. Changes to the app
default only affect projects that inherit it.


These controls need the native desktop host. Restart Desktop once after updating
AWE to enable new host capabilities. Web deployments still support appearance,
editor, terminal, navigation, and import/export preferences.

## Persistence and transfer

Desktop saves preferences atomically to `.awe-desktop/ui-preferences.json` in its
workspace. They survive port changes and application restarts. Web deployments
store preferences in the current browser. Preferences are local to this desktop
workspace or browser; they are not synchronized to other devices or accounts.
Save errors are displayed and the last applied preferences are retained.

Export creates `awe-preferences.json` from the current form, including pending
changes. Import validates a versioned preferences file and loads it into the form;
save to apply it. Restore defaults likewise changes the form first. Preference
exports contain no project data, credentials, browser cookies, captured messages,
or Decoder/Comparer workspaces.
