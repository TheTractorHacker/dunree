# API tokens and API docs

Everything you can do in Dunree can be scripted. A script does not use your password. It uses an **API token**.

## Where to find it
<!-- topic: where -->

Open **Access Management**, then **API Tokens** (press **More tools** in the menu if you do not see it).

![The API Tokens page](img/api-tokens.png)

## What is an API token?
<!-- topic: api-token -->

A token is a long secret text that lets one script use the Dunree API. You make one on the **API tokens** page, give it a name (for example "monitoring") and choose whether it may only read or also change things.

You see the token **once**, when you create it. Dunree keeps only a fingerprint of it, so it cannot show it again. Copy it into your script right away. If you lose it, delete it and make a new one.

## How do I use a token?
<!-- topic: api-use -->

Send it in the `Authorization` header of every request:

```
curl -H "Authorization: Bearer YOUR_TOKEN" https://your-dunree:8000/api/v1/proxy-rules
```

Replace `YOUR_TOKEN` with your token. The page **Help > API** shows examples with your server's own address, ready to copy.

## What can I call?
<!-- topic: api-docs -->

The page **Help > API** lists every call, grouped by what it does, with an example for each one. The same list as a file for tools like Postman is at `/api/v1/openapi.yaml`.

## Keep tokens safe

- Give a token the smallest right it needs: "read only" for monitoring.
- Limit it to the addresses it will be used from, on the API tokens page.
- Revoke a token you no longer use. It stops working at once.
