# Changelog

## 0.2.0

- **Pair Crossbill.** A button at the top of the page shows a QR code that Crossbill Wallet's new Mining
  tab scans once. Crossbill then gets a key of its own and reads the miners over the dashboard's API, through
  Tor on an iPhone, or inside the Start9 for Crossbill on StartOS. The code works once, for 10 minutes.
- A **Crossbill Wallet** card lists each paired app, when it was paired and last seen, with Remove to cut it off
  at once. Setting a new password doesn't unpair apps; Remove does.
- The pairing code carries the dashboard's .onion address. On StartOS the package hands it over in
  `KDBOX_ADDRESSES`; elsewhere, open the page at its .onion address to make a code an iPhone can use away
  from home.
- Crossbill's API, under `/api/mining/v1/`: `pair`, `status`, `action` and `unpair`. It sends the totals and
  each miner's readings, never SSH details or raw miner output, and allows Stop, Resume and Clear fault, as the
  page does.
- The QR code is drawn by the dashboard itself, so it still needs nothing beyond Python's standard library.
- Fixed: the Cancel button and the Forget saved SSH key box showed on the page even when not editing a miner.

## 0.1.0

First release, for StartOS and for running on your own computer.

- One page for every converted KD Box on your network: hashrate now and on average with a one-hour graph,
  accepted and rejected shares, hardware errors, chip temperatures, fan speeds, uptime, pool and worker.
- Totals across all miners in the band at the top: total hashrate, miners mining, accepted shares and the
  hottest chip.
- Stop, Resume, and Clear fault and restart, through the conversion script's own commands.
- Edit a miner: change its name, IP address, SSH user, port or password. A box that moves to a new IP
  after a power cut keeps its saved SSH key, as keys are kept per miner, not per address. A Forget saved
  SSH key option accepts the new key of a box that was reset or replaced.
- A sign-in password. Listening only on 127.0.0.1 with no password set, the page stays open to that
  computer, as before. On any other address it shows nothing until a password is set with
  `set-password`, which StartOS runs from its Set Password action. Setting a new password signs out
  every session at once.
- Settings from `KDBOX_HOST`, `KDBOX_PORT` and `KDBOX_DATA_DIR`. `/api/health` for StartOS, and
  `/api/summary` with totals for its health checks.
- Crossbill's palette: the black band, ember red for what needs a look, the cyan eye for miners that
  are working. Light and dark follow the device.
