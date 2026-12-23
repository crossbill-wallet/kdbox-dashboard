# Changelog

## 0.4.2

- **The script's log no longer fills the miner.** `kd-video800.sh` appends the miner program's output to
  `/mnt/config/kd-video800.log` and never trims it. That log shares the miner's 30 MB system storage and
  fills it in about a week, after which nothing can be saved on the miner: a pool change leaves an empty
  settings file, and a safety stop cannot be recorded. The dashboard now trims the log to its last 200 lines
  whenever it passes 1 MB, as part of its normal read of each converted miner.
- Convert trims the log and checks for free space before it writes anything, and stops with a plain message
  if the storage is still full.

## 0.4.1

- **Change a converted box's pool.** Running Convert on a box that is already converted, with pool details
  that differ from the ones it has saved, updates them with the script's own commands and restarts mining.
  The same details change nothing, as before.
- **A wrong pool is caught.** After starting the miner, Convert asks it whether the pool accepted the
  connection, and reports a refused address or port in plain words.
- **Firmware 2.2.3 and 2.2.4.** Convert recognises them and gives the steps for going back to 2.2.1 with
  Goldshell's own firmware file, which was tested from 2.2.4.

## 0.4.0

- **Convert a KD Box.** `python3 kdbox_dashboard.py convert`, and the Convert a KD Box action on StartOS, set
  up a new original KD Box for BLAKE2b from start to finish: sign in over SSH, check the box, copy
  `kd-video800.sh` by Mining Degen to it, run its installer with your pool settings, and add the miner to the
  dashboard. Nothing is pasted into the miner.
- The script is downloaded from Mining Degen's gist at one fixed revision and checked against a SHA-256 hash
  before it goes anywhere near a miner. It is not shipped in this repository.
- With the SSH password left blank, Convert tries the two factory passwords reported for old KD Box firmware.
- Stock firmware 2.2.1 keeps SSH switched off. When SSH doesn't answer, Convert signs in to the miner's own
  page and starts it, then writes a small boot file on the miner that keeps SSH on after every restart.
- A box that is already converted keeps its mining setup: Convert only checks its SSH access and adds it if
  it is missing. Running it again repairs a box that went unreachable after a power cut.
- The running dashboard notices a miner added by `convert` within ten seconds, with no restart.

## 0.3.0

- **Now the Crossbill Mining Dashboard.** The name changes because it covers more than the KD Box. The file,
  the repository and the StartOS package ID keep their `kdbox` names, so updates and saved miners carry over.
- **Goldshell miners on stock firmware,** such as the HS Box in its blake2b(SC) mode. Choose the kind under Add
  a miner and enter the IP address. They are read through the miner's own web API on port 80 and its miner API
  on 4028, with nothing installed on the miner and no SSH. The card shows hashrate, shares, hardware errors,
  temperature, fans, uptime, pool, worker, model, firmware and algorithm, and they count in the totals, the
  StartOS health checks and Crossbill's Mining tab.
- **Stop and Resume on stock firmware** switch the miner between its mining power plan and its idle one. The
  dashboard signs in as the miner's own page does, with the password encrypted. They
  need the miner's own dashboard password, saved with the miner; without it the card is view only. Tested with
  the HS Box on firmware 2.2.6.
- The temperature warning on a stock miner uses the miner's own upper limit (80 C on the HS Box) in place of the
  conversion script's 78 C, and its slower fans no longer show as a warning.
- The miner's pool password, which stock firmware hands to anything on the network, is never read into the page.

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
