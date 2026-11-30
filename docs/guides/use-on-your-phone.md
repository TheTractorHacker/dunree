# Use Dunree on your phone

Change a rate limit, turn a site on or off, or apply an update from your phone, in under 30 seconds. Dunree has a phone view (the **Home** page and a bar at the bottom of the screen) and it can be added to your home screen like an app.

## 1. What you get

- **Home** is the first page on a phone. It shows how things are (sites up and down, what was blocked today, certificates that expire soon), an **Update now** banner when a new version is ready, your sites with an on/off switch and a **limit per second** button, and the last blocked visitors with **Block** and **Allow**.
- A **bar at the bottom** with Home, Sites, Blocked, Security and More. **More** opens every other page of the menu.
- Tables are shown as cards, so nothing scrolls sideways.
- Added to your home screen, Dunree opens full screen. If your phone cannot reach it, it says **Can't reach Dunree. Check your VPN.** instead of a blank page.

![Home on a phone](../img/phone/phone-home.png)

## 2. Before you start

Connect to your VPN first. Dunree's admin page is only reachable through it. Then open the **same address you use on your computer**, for example `https://dunree.example.net:8000`.

Open Dunree at **its own address, not under a path** (for example `https://example.net/dunree/` does not work as an app). The app is tied to the address.

## 3. Add Dunree to your phone

### Android (Chrome)

1. Open Dunree in Chrome and log in.
2. On **Home**, tap **Install app** in the card "Install Dunree on this phone". (You can also open the Chrome menu, the three dots, and tap **Install app** or **Add to Home screen**.)
3. Confirm. Dunree is now on your home screen.

### iPhone (Safari)

The iPhone does not show an install button. This is normal, you add it by hand:

1. Open Dunree in Safari and log in.
2. Tap the **Share** button (the square with an arrow).
3. Scroll down and tap **Add to Home Screen**, then tap **Add**.

On iOS 16.4 and later, Chrome and Edge on the iPhone have the same Share menu entry. Inside another app's own browser (for example from a chat), open the page in Safari first.

![Add to Home Screen steps](../img/phone/phone-install-ios.png)

## 4. "Why do I only get a shortcut?"

A phone offers a real install only for an address it trusts. Otherwise you get a shortcut that opens in the browser.

| Your address | What you get |
|---|---|
| `http://` (plain, for example `http://10.0.0.5:8000`) | A shortcut only. No offline message, no app install. Dunree says "Install is not available on this address" |
| `https://` with the certificate Dunree makes for itself (`-webui_tls auto`) | A shortcut only, until the phone trusts the small Dunree local CA. Dunree says the certificate is not trusted and shows **Make this app installable**: trust it once, then the full install works (see [Install Dunree as an app](install-as-an-app.md)) |
| `https://` with a **trusted certificate** (a real certificate for the address, for example a Dunree site in front of the admin port, or `-webui_tls custom` with a real certificate) | The full install: opens like an app, fast start, "Can't reach Dunree" screen |

To make your phone trust Dunree's own certificate (internal addresses, no public name needed), follow [Install Dunree as an app](install-as-an-app.md). To use a real certificate instead, see [Certificates](ssl-troubleshooting.md). The usual way is a name on your own domain, a certificate for it, and a Dunree site that sends that name to the admin port.

## 5. What is stored on the phone

Only the app's own files: the program code, the pictures and the translations. **Never** your sites, settings, passwords or your login. Every page and every answer comes live from Dunree each time. When you log out, everything that was stored after the first start is removed. Only the offline page and the logo stay, because they hold nothing private and the "Can't reach Dunree" screen needs them.

To remove it all: uninstall the app (long-press the icon), or on Android open **Settings > Apps > Dunree > Storage > Clear**.

## 6. Problems

- **"Can't reach Dunree. Check your VPN."** The phone cannot reach the server. Turn the VPN on, then tap **Try again**. It also tries again by itself when the network comes back.
- **The app does not update.** A new version asks first: "A new version of Dunree is ready. Reload to use it." Tap **Reload**. It never reloads while you have unsaved changes or while an update is running. When Dunree itself is updated and restarts, the app picks up the new version the next time you open it.
- **There is no Install button.** You are on `http://` or on a certificate your phone does not trust (see section 4), or Dunree is already installed. On iPhone there is never a button, use Share (section 3).
- **Pinching to zoom** works everywhere. Text on the phone page follows your phone's font size.

## 7. What was tested and what only a real phone can show

Dunree is tested on emulated phones (Chrome on Android sizes, iPhone sizes, both held upright and sideways, light and dark, with notch and gesture-bar insets). The emulation cannot prove: a real install on Android, "Add to Home Screen" and the standalone window on Safari, the on-screen keyboard, the notch in landscape, and how an update behaves over a slow VPN. Please check these on your own phone and tell us what is wrong.
