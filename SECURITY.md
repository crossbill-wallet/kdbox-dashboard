# Security

## What the dashboard holds

- Each miner's root SSH password, in `miners.json` in its data folder (`~/.kdbox-dashboard` on a computer,
  `/data` on StartOS). The folder is readable by its owner only. Anyone who can read it can sign in to your
  miners.
- The sign-in password, as a PBKDF2-SHA256 hash (600,000 rounds) in `auth.json`, with the secret that signs
  session cookies. The password itself is never stored.
- Each miner's SSH host key, in `host-keys/`, saved the first time it connects.

## What it guards

- Listening on any address but 127.0.0.1, nothing but `/api/health` answers until a password is set.
- With a password set, every page and call needs a session cookie (HttpOnly, SameSite=Strict, 30 days).
  Setting a new password signs out every session at once.
- Calls that change anything also need a request header that a page on another site cannot send.
- Wrong passwords are answered one at a time, a second apart.
- `/api/summary` (totals and miner names, for StartOS health checks) answers the same machine without
  a session.

## What it does not do

- No TLS of its own. On StartOS, use the interface's `https://` address or its onion; at home, keep it on a
  network you trust. The miners' own SSH is encrypted.
- It does not make the miners safer. The kd-video800.sh script's watchdog on each miner is what stops it when
  it overheats; the dashboard only shows what that watchdog reports.

## Reporting a problem

Open an issue at https://github.com/crossbill-wallet/kdbox-dashboard/issues, leaving out anything that
identifies your miners or network. For something you would rather not post, say so there and ask for a
private channel.
