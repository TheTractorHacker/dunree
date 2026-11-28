# Export your hosts to clean up DNS records

Some DNS providers cap the number of records (Cloudflare's free plan allows 200). Old hosts that Dunree no longer answers for still
take up records. This page shows how to get the list of host names out of Dunree so you can find and delete the matching records.

Everything happens in your browser, from the list that is already open. Dunree does not talk to your DNS provider and needs no key
or password for it.

## Steps

1. Open **HTTP Proxy**.
2. Choose **Export** above the list, then which hosts you want:
   * **All hosts**, **Enabled hosts only**, **Disabled hosts only**. Disabled hosts are usually the ones whose records you can delete.
   * **Hosts in the current filter or search**: filter or search the list first (by tag, by state, or by typing), then export what you see.
   * **Selected hosts**: tick hosts in the list, then choose **Export selected** in the bar that appears.
   Each choice shows how many hosts it holds. A choice with no host (nothing selected, no filter) is greyed out.
3. In the dialog choose what goes in the file:
   * **Host names only**: one name for each host, plus its alias names. Untick **Include alias host names** to leave the aliases out.
   * **Full rule details**: one entry for each host with its upstream servers, tags, login method, WAF mode, rate limit, path routes and
     extra ports. Passwords, tokens, API keys, captcha secrets and header values are never included.
4. Choose the format: **Plain text** (one name per line), **CSV** (opens in Excel, Numbers, Google Sheets) or **JSON** (for scripts).
5. Check the preview, then **Copy to clipboard** or **Download file**. The file is named like
   `dunree-proxy-hosts-disabled-2026-11-28.txt`.

## Using the list at your DNS provider

Search for each name in your DNS provider's record list and delete the record if nothing else needs it. Before deleting:

* A name that starts with `*` is a wildcard. At the DNS provider it is one record with the same name (`*.example.com`).
* Several names can share one record, for example when the provider has a wildcard record that covers them. Delete only what you no
  longer need, and keep records used by mail (`MX`, `TXT`) or other services.
* Names appear once, in lower case, sorted alphabetically, even if two hosts list the same alias.

## About the CSV file

Spreadsheets run a cell that starts with `=`, `+`, `-` or `@` as a formula. Dunree puts an apostrophe in front of such a cell (for
example `'=name.example.com`). Remove the apostrophe if you need the exact text.
