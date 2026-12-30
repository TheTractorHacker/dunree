# Install Dunree as an app

Dunree can be installed like an app on a phone, a tablet or a computer (it opens in its own window, starts fast and says "Can't reach Dunree" when the network is off). A browser only offers this for a page whose certificate it **trusts**. Dunree makes its own certificate, so you tell each device **once** that it can trust it. This page shows how.

You need the Dunree page to run on HTTPS with `-webui_tls auto` (the default for a new installation; an upgraded one can switch it on under System > Utilities > Security). Everything here uses internal addresses only (for example `https://10.0.0.11:8000`). No public name, no Let's Encrypt, no DNS.

## Where to find it
<!-- topic: where -->

Open **Settings**, then **Settings**.

![The Settings page](img/install-app.png)

## The short version
<!-- topic: short -->

1. Open **Settings**. If your device does not trust Dunree yet, the card **Make this app installable** is at the top. (On a phone it is also behind **Show how** in the install card on Home.)
2. Press **Download certificate**.
3. Follow the steps for your device in the card (Windows, Mac, Android, iPhone / iPad, Linux / Brave / Chrome).
4. Press **Check again**. When it says **This device trusts Dunree - you can install the app now.**, install it: **Install app** in the browser, or **Add to Home Screen** on an iPhone.

You do this once per device. Later renewals of the server certificate, a second server and the floating IP all keep working, because the device trusts the small "Dunree local CA" that signs them, not one single certificate.

The card shows a **fingerprint** for experts. Most devices show nothing to compare it with (Windows shows a different, SHA-1 value), so you do not need it. The card only appears when this device does not trust the server yet; on a device that already trusts it you see nothing.

## What you download

Only the **public** certificate of the Dunree local CA. It cannot be used to log in to anything. The matching private key stays on the server (`<conf>/webui-ca/ca.key`, readable by the Dunree user only) and is never served.

| Device | File | Why this one |
|---|---|---|
| iPhone / iPad | `dunree-local-ca.mobileconfig` | A profile; Safari offers to install it |
| Android | `dunree-local-ca.crt` | Android recognises it as a CA certificate |
| Windows | `dunree-local-ca.cer` | Opens with the Windows certificate wizard |
| Mac | `dunree-local-ca.crt` | Opens in Keychain Access |
| Linux, Brave, Chrome, Firefox | `dunree-local-ca.pem` | Plain PEM for the browser's certificate list |

The download needs a login, like the rest of the admin page (`/api/webui/ca?format=crt|cer|pem|mobileconfig`).

## Steps per device

### iPhone and iPad (Safari)

1. Open Dunree in **Safari** and press **Download certificate**. Tap **Allow** when asked to download a configuration profile.
2. Open **Settings**. At the top tap **Profile Downloaded**, then **Install** (top right), enter your passcode, and tap **Install** twice more, then **Done**.
3. Open **Settings > General > About > Certificate Trust Settings**. Under **Enable full trust for root certificates** switch on **Dunree local CA** and tap **Continue**. Installing the profile is not enough; without this switch the iPhone still does not trust it.
4. Go back to Safari, open Dunree and tap **Share > Add to Home Screen**.

Safari is the most reliable on an iPhone. Chrome and Brave can also add a page to the Home Screen (**Share > Add to Home Screen**) on iOS 16.4 and later.

### Android (Brave or Chrome)

1. Press **Download certificate**. `dunree-local-ca.crt` is saved in Downloads.
2. If Android asks you to set a screen lock first, do that. Open **Settings** and search for *CA certificate*. The path is **Security > Encryption & credentials > Install a certificate > CA certificate** (on some phones **Security & privacy > More security & privacy**; on a Samsung phone **Security and privacy > More security settings > Install from device storage > CA certificate**).
3. Android warns that your data may be at risk. That is the standard text for any certificate; the certificate can only vouch for private addresses (see below). Tap **Install anyway** and choose `dunree-local-ca.crt`.
4. Close Brave or Chrome from the list of recent apps, open Dunree again and tap **Check again**. Then use the browser menu **Install app**.

### Windows (Edge, Chrome, Brave)

1. Press **Download certificate** (`dunree-local-ca.cer`).
2. Double-click the file, **Open**, then **Install Certificate**.
3. Choose **Current User**, **Next**.
4. Choose **Place all certificates in the following store** and press **Browse**.
5. Pick **Trusted Root Certification Authorities**, **OK**, **Next**, **Finish**.
6. Windows asks a security question about *Dunree local CA*. Press **Yes**.
7. Close every browser window, open Dunree again and press **Check again**.

### Mac (Safari, Chrome, Brave)

1. Press **Download certificate** (`dunree-local-ca.crt`) and double-click it. Keychain Access opens. Choose the keychain **login** and press **Add**.
2. In Keychain Access open **Certificates**, double-click **Dunree local CA** and open **Trust**.
3. Next to **When using this certificate** choose **Always Trust**. Close the window and enter your Mac password.
4. Quit the browser (Command-Q), open Dunree again and press **Check again**.

### Linux (Brave, Chrome)

1. Press **Download certificate** (`dunree-local-ca.pem`).
2. Open the browser **Settings > Privacy and security > Security > Manage certificates**. Choose the **Authorities** tab and press **Import**.
3. Pick `dunree-local-ca.pem`, tick **Trust this certificate for identifying websites** and press **OK**.
4. Close every browser window, open Dunree again and press **Check again**.

Menu names differ a little between versions. In a terminal instead (close the browser first; new Chrome and Brave use `$HOME/.local/share/pki/nssdb`, older ones `$HOME/.pki/nssdb`; a Snap or Flatpak browser keeps its own list, so use its Manage certificates window): `certutil -d sql:$HOME/.local/share/pki/nssdb -A -t "C,," -n "Dunree local CA" -i dunree-local-ca.pem` or `certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n "Dunree local CA" -i dunree-local-ca.pem` (certutil comes with the package `libnss3-tools`).

Firefox on a computer cannot install web apps at all, whatever the certificate. Use Brave, Chrome or Edge.

## Two servers and the floating IP

If you run two Dunree servers behind a floating IP (for example `10.0.0.11`, `10.0.0.12` and `10.0.0.10`), the card says what applies:

- **The two servers are linked (Cluster / HA) and share the CA** (the default). The main server copies the Dunree local CA to the backup server together with the other settings. Both servers then sign their certificate with the same CA, so **one trust on a device covers both servers and the floating IP**. The fingerprint is the same on both pages. After the first sync the backup server restarts (as it does for any synced change) and makes a new server certificate from the shared CA. The certificate lists the floating IP.
- **Each server keeps its own CA.** Turn off **Share the admin page's trust certificate** in **Cluster / HA > Settings**, or when the servers are not linked. A device then has to trust each server's CA. Open the other server's own page and do the steps there as well, because the floating IP shows whichever server holds it at that moment.

The server certificate covers every address of the machine and the floating IP once it is known (restart Dunree after you set up the floating IP so the certificate lists it). Names other than `localhost` and the machine's own name are not part of it.

Design and risks: [docs/cluster/webui-ca.md](../cluster/webui-ca.md).

## When no install is offered

The card gives one plain line for the usual reasons:

- **iPhone**: open this page in Safari and use Share > Add to Home Screen. There is no Install button on an iPhone.
- **http**: an address that starts with `http://` is never installable. Use the `https://` address.
- **Firefox on a computer** cannot install web apps.

A certificate you supply yourself (`-webui_tls custom`) is not touched: Dunree makes no CA then, and the card does not appear. Use a certificate your devices already trust.

## Problems

- **"Not trusted yet" after Check again.** Close the browser completely (on Android: from the recent apps list), open Dunree again and press **Check again**. On an iPhone make sure the switch under **Certificate Trust Settings** is on.
- **The certificate changed after an upgrade.** The first start of this version replaces the old self-signed certificate with one signed by a new Dunree local CA. Trust the CA once more on each device (devices that never trusted the old one lose nothing). After that, renewals do not ask again.
- **The CA must be replaced.** Stop Dunree, delete the `webui-ca` folder and the `webui` folder in the conf folder and start it. Every device has to trust the new CA, and a backup server that shares it takes the new one at its next sync.
