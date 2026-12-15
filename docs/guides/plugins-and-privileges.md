# Plugins and privileges

A plugin (an add-on) is a separate program that Dunree starts and talks to. This guide says what a plugin can do on your server, what Dunree does to limit it, and what you should do before you install one.

## What a plugin can do

- A plugin runs **with the same rights as Dunree**. On the usual install that is root. A plugin can read and change any file Dunree can, open network connections and start other programs.
- Dunree does not run a plugin in a sandbox or a container. The plugin permissions in the Plugin Manager decide which **Dunree API endpoints** the plugin may call. They do not limit what the program can do on the machine.
- So install only plugins you trust: from the Dunree add-on store (signed, checked on install and on update) or that you built yourself.

## What Dunree does about it

- **Signed add-ons by default.** The Dunree add-on store is signed and Dunree checks the signature. Sources that are not signed are refused unless you turn on "Allow add-ons from sources that are not signed" (Plugin Manager > Plugin safety settings).
- **no_new_privs (Linux).** Since v1.0.0-beta.10 every plugin process starts with the no_new_privs bit set (through `setpriv` from util-linux, which is on nearly every Linux server). The plugin, and everything it starts, can never gain more rights through a set-uid program (`sudo`, `ping` with set-uid, ...) or file capabilities (`setcap`). It does **not** reduce what the plugin can already do with the rights it has: a plugin that runs as root is still root.
  - If `setpriv` is not on the server, the plugin starts without the bit and the log says so.
  - A plugin that really needs a set-uid helper or file capabilities needs the start flag `-plugin_allow_new_privs` (Docker: not available as a variable, use a custom command).
- **A user of its own.** Start Dunree with `-plugin_user someuser` (Dunree must be root for this) and plugins run as that unprivileged user instead of root. This is the strongest setting you have.
- **Limits.** Plugin Manager > Details > Limits can cap memory, CPU, tasks and open files (systemd scopes on Linux).
- **Plugin pages.** A **new** installation shows plugin pages from a listener of their own (the admin port plus one, for example 8001), in a sandbox, without your admin session. An installation that existed before keeps what it had; Plugin Manager > Plugin safety settings > Plugin pages changes it. A plugin page that needs the admin API stops working when the pages are isolated. In Docker the extra port is not published, so a new Docker install starts with the pages not isolated.

## Before you install a plugin

1. Is it from the Dunree add-on store, or do you know who wrote it?
2. Read the permissions it asks for.
3. If you can, run plugins as an unprivileged user (`-plugin_user`).
4. After the install, look at Plugin Manager > Health.

*Verified:* no_new_privs is set on a started plugin process (Go test on Linux). *Not verified:* behaviour on a distribution without `setpriv`, with systemd scopes on every distribution, and in the Docker image (not checked for `setpriv`; without it the plugin starts without the bit and the log says so).
