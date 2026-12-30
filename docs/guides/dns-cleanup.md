# DNS Cleanup

Over the years a domain collects DNS records nobody needs any more: a test site, an old server address, a leftover from a certificate request. DNS Cleanup lists the records of your domains, helps you spot the ones that are probably unused, and removes the ones you mark. A removed record goes to a trash on this server first, so you can bring it back.

## Where to find it
<!-- topic: where -->

Open **Network**, then **DNS Cleanup** (press **More tools** in the menu if you do not see it). Press **Ctrl+K** and type **DNS** to jump there.

![The DNS Cleanup page](img/dns-cleanup.png)

## What does it do?
<!-- topic: what -->

DNS Cleanup works with the DNS provider that holds your domain. Today that is **Cloudflare**. Other providers are shown as "not supported yet", and nothing pretends to work for them.

You pick a domain, tick the records you want gone, and choose **Move to trash** or **Delete for good**. Dunree asks you to read what will happen, type a short sentence and enter your password before it changes anything. The list starts with the records worth a look (**Needs review**); **All records** shows every one. The arrow on a record opens the full reason, and the button with your domain name opens the domain choice, search and filters.

It only talks to your DNS provider, and only when you press a button on the page. It never changes a record by itself.

## Give it access
<!-- topic: access -->

Dunree needs a key to read and remove records. There are two ways to give it one:

- **Reuse the access you saved for certificates.** If the ACME Client page already has a Cloudflare entry for your certificates, DNS Cleanup can use it. Choose it in the list.
- **Save a Cloudflare API token here.** You need an **API Token**, not the "Global API Key" (Dunree does not accept that one, and it can do far more than this page needs). In Cloudflare open **My Profile**, then **API Tokens**, then **Create Token**. Next to **Edit zone DNS** press **Use template**. Check that it has exactly two permissions: **Zone, DNS, Edit** and **Zone, Zone, Read**. Under **Zone Resources** choose **Include, Specific zone** and pick the domain to clean up. Press **Continue to summary**, then **Create Token**, and copy it right away: Cloudflare shows it only once. Paste it on the page and press **Save and test**. Dunree tells you how many domains it can see; 0 means the token is limited to the wrong domain.

Dunree tests the token before it keeps it. It is stored encrypted on this server, it is never shown again and it is not part of a configuration export. You can remove it at any time.

## What do the notes mean?
<!-- topic: notes -->

Each record has hints in the last column. They are worked out on this server from your sites and from the list of records. They are hints, not orders.

- **Used by a site** (red): one of your Dunree sites uses this name. Removing the record can make the site unreachable. You must tick a box to say you understand.
- **Points here**: the address is one of this server's own addresses.
- **Email**: a mail record (MX, SPF, DKIM or DMARC). Removing it can stop mail.
- **Duplicate**: another record has exactly the same type, name and content.
- **Target missing**: an alias (CNAME) points to a name in this domain that has no record.
- **No site uses it**: none of your Dunree sites has this name. It may still be used by another server, so check before you remove it.
- **Certificate leftover**: a `_acme-challenge` text record left behind by a certificate request.

The button **Check alias targets now** looks up the target of the alias records on the page from this server, to find aliases that point nowhere. It only runs when you press it.

## Trash or delete for good?
<!-- topic: trash -->

**Move to trash** is the safe choice and the default. Dunree saves a complete copy of each record on this server, then deletes it at your provider. **Restore** creates it again with the same type, name, content, time to live and the other settings. A restored record gets a new internal id at the provider, which does not matter for DNS.

**Delete for good** keeps no copy. The only record of it is the audit log, which lists the name, type and content.

The trash keeps records for 30 days, then removes them from this server. You can change that under **Trash**: a number of days, or 0 to keep them until you remove them yourself. Making the time shorter asks you first when it would remove entries now.

Under **Trash** you can also export everything as JSON or CSV, to keep a copy of what you removed.

## Is it safe?
<!-- topic: safe -->

- Nothing changes until you confirm. The review shows exactly which records will go.
- You type a sentence such as `trash 3 records` and your password. A wrong password counts like a wrong sign-in.
- At most 50 records at a time. If one record cannot be removed, the others still are, and the result lists each record with the reason.
- The records are read from your provider again when you confirm. The page cannot slip in a different record.
- Every removed or restored record is written to the audit log in Security Center with who did it and from where.
- Only administrators can use the page. A viewer account cannot see it.
- In a cluster, the trash lives on the server where you removed the record. The access you saved here is also local to this server.

Not tested against the real Cloudflare from this build, because there was no account to test with. The code follows Cloudflare's documented API and is tested against a copy of it. Try it first on a record you do not mind losing, and use **Move to trash**.
