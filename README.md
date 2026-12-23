<p align="center">
  <img src="icon.png" alt="Crossbill Mining Dashboard" width="21%">
</p>

# Crossbill Mining Dashboard

A web dashboard for Goldshell box miners mining BLAKE2b (XBT): original KD Boxes converted with `kd-video800.sh`,
and Goldshell miners on stock firmware such as the HS Box. It was the KD Box Dashboard until 0.3.0; the file,
repository and StartOS package keep their `kdbox` names.

One Python file and the OpenSSH client. Run it on your own computer, or install it on StartOS from the
Crossbill registry and reach it from anywhere through Tor.

## Goldshell miners on stock firmware

A Goldshell that mines BLAKE2b on its own firmware, such as the HS Box in its **blake2b(SC)** mode, needs no
conversion and no SSH (recent firmware has SSH closed anyway). Choose **Goldshell stock firmware** under Add a
miner and enter its IP address. The dashboard reads the miner's own web API on port 80 (`/mcb/cgminer`,
`/mcb/pools`, `/mcb/setting`, `/mcb/status`) and its miner API on port 4028, and shows the same card: hashrate,
shares, hardware errors, temperature, fans, uptime, pool and worker, plus the model, firmware and algorithm.
Nothing is installed or changed on the miner.

**Stop** and **Resume** switch the miner between its mining power plan and its idle one (0 MHz). They need the
password of the miner's own dashboard page, entered when you add or edit the miner; without it the card is
view only. Tested with the HS Box on firmware 2.2.6.

## Why it exists

The original Goldshell KD Box was built for Kadena (BLAKE2s). Since late October 2026 it can mine BLAKE2b
with the `kd-video800.sh` script by Mining Degen, which pauses the stock Goldshell controller and starts the
miner's built-in engine in BLAKE2b mode.

That conversion costs you the Goldshell dashboard: it no longer shows or controls mining. After it, the only
way to see what a box is doing is to open SSH and paste a status command. With several boxes, or when you just
want to glance at temperatures, that gets old fast.

This dashboard puts a page back. It signs in to each miner over SSH every ten seconds, runs the same status
queries the script uses, and shows:

- Hashrate now and on average, with a one-hour graph
- Accepted and rejected shares, and hardware errors
- Chip temperatures and fan speeds, with a warning colour when they need a look
- Uptime, pool and worker, and the script's log
- Safety stops, with the reason the script recorded
- Stop, Resume, and Clear fault and restart buttons
- Totals across every miner: total hashrate, miners mining, accepted shares, hottest chip

The script never trims its own log, which would fill the miner's small system storage in about a week, so
each read also cuts `/mnt/config/kd-video800.log` back to its last 200 lines once it passes 1 MB. Apart from
that, it changes nothing on a miner except through those three buttons, which run the script's own `stop` and
`resume` commands, and through Convert, described below, when you run it.

## Compatibility

| Requirement       | Detail                                                                                                   |
| ----------------- | -------------------------------------------------------------------------------------------------------- |
| Model             | **Original Goldshell KD Box (1.6 TH/s) only**                                                            |
| Conversion script | `kd-video800.sh` by Mining Degen, installed in `/mnt/config`                                             |
| Access            | Root SSH with a password                                                                                 |
| Miner tools       | `/usr/bin/intminer` and `/usr/bin/intminer-rpc` (stock on firmware that allows root SSH)                |

Conversion script: https://gist.github.com/miningdegen/7c4dea0a4fb28be2a50e886328a581f0

## Converting a new KD Box

The dashboard can do the conversion for you, so nothing is pasted into the miner. On StartOS, run the
**Convert a KD Box** action. Anywhere else:

```sh
python3 kdbox_dashboard.py convert
```

It asks for the miner's IP address, its root SSH password, and your pool's host, port and worker. Then it:

1. Signs in over SSH. With the password left blank it tries the two factory passwords reported for this
   firmware, `192837465` and then `!@#$%123`. If SSH doesn't answer, it signs in to the miner's own page
   (password `123456789` unless you give another) and asks it to start SSH: stock firmware 2.2.1 has SSH
   but keeps it switched off.
2. Checks that the box is an original KD Box with the stock miner tools, and stops there if not.
3. Downloads `kd-video800.sh` from Mining Degen's gist, at the one revision this version was tested with, and
   checks it against a SHA-256 hash. A script that differs is never sent to a miner.
4. Copies it to `/mnt/config` on the miner, checks it arrived whole, and runs its `install` with your pool
   settings. The script starts BLAKE2b mining and sets itself to start again after a reboot.
5. Writes one small boot file, `/etc/init.d/S98crossbillssh`, that keeps the miner's SSH server running
   after every restart. Without it a 2.2.1 box keeps mining after a power cut but drops off the dashboard.
6. Adds the miner to the dashboard.

A box that is already converted, on the dashboard or not, keeps its script. Given the same pool details as
it has saved, Convert only checks its SSH access, writes the boot file, and adds it if it is missing. Given
different pool details, it changes the pool with the script's own stop, install and resume, and restarts
mining. After every start it asks the miner whether the pool accepted the connection, and says so if not. Run it again on such a box if it
went unreachable after a power cut. A converted box freezes its own page about 90 seconds after it starts,
so if its SSH is off, start Convert and then switch the miner off and on: Convert waits for the page.

Before you run it:

- **Original KD Box only.** Not the KD Box Pro or KD Box II.
- **Firmware 2.2.1 or older.** Tested on 2.2.1. Firmware 2.2.3 and later lock SSH, so do not update the
  miner's firmware. A box already on 2.2.3 or 2.2.4 can be put back on 2.2.1 through its own Update page
  with Goldshell's `firmware-Goldshell-KDBox-2.2.1.cpb` (tested from 2.2.4); Convert gives the steps.
- **Give the box a fixed IP address** (a DHCP reservation in your router), so it is still found after a reboot.
- **Worker name:** most BLAKE2b pools and a Datum gateway want your payout address, a dot, and a label, with no
  spaces: `bc1q...xyz.KDbox1`.
- **Heat.** The script replaces the miner's stock fan and heat control with its own watchdog, which stops the
  box at 84 C. Give it clear airflow and watch its temperature here for the first hour.

The script is Mining Degen's work and is not part of this repository. The download needs internet access once;
the copy is then kept in the data folder.

**Not compatible:** the KD Box Pro, KD Box II, KD Lite, KD5, KD6, KD Max, or any other model. Those either
cannot hash BLAKE2b or do not run this script. A KD Box converted with another tool that installs its own web
dashboard does not need this one.

The status reading was checked against four original KD Boxes on the script, mining to a Datum gateway.

## On StartOS

Install **Crossbill Mining Dashboard** from the Crossbill registry (`https://start9.crossbillwallet.com`). Run **Set
Password**, start the service, open its **Web UI** and sign in, then add each miner by its IP address and root
SSH password. The Web UI's onion address reaches it through Tor from anywhere. The package lives at
[crossbill-wallet/kdbox-dashboard-startos](https://github.com/crossbill-wallet/kdbox-dashboard-startos).

## On your own computer

Needs Python 3.8 or later and the OpenSSH client 8.4 or later. Both come with macOS once Apple's command line
tools are installed (`xcode-select --install`). No pip packages.

See it with fake data first, no miner needed:

```
python3 kdbox_dashboard.py --demo
```

Run it for real:

```
python3 kdbox_dashboard.py
```

Your browser opens at http://127.0.0.1:8765. Use **Add a miner** with the miner's IP address and SSH
password. Press Control-C in the terminal to quit.

To start it at login on macOS and keep it running:

```
sh install_autostart_macos.sh
```

Run the same command again to update an earlier install; your miners are kept. To undo it:

```
sh uninstall_autostart_macos.sh
```

If miners show as unreachable only when it starts at login, macOS is blocking local network access for
background Python. Allow Python under System Settings, Privacy & Security, Local Network.

## Crossbill Wallet

Crossbill Wallet's Mining tab shows the same totals and miners, and can stop and resume them. On the dashboard,
choose **Pair Crossbill**; in Crossbill, open the Mining tab, tap **Pair** and scan the code. An iPhone reaches
the dashboard through Tor at its .onion address, which the code carries. Crossbill on StartOS reaches it inside
the Start9. Each paired app is listed on the page, with **Remove** to cut it off.

## When a miner's IP address changes

Routers hand out addresses again after a power cut, so a box can come back at a new one. Choose **Edit** on its
card, enter the new address and save; leave the password blank to keep the saved one. The box's saved SSH key
stays valid, because keys are kept per miner rather than per address. A DHCP reservation in your router stops
it happening at all.

If you reset or replaced a box, its SSH key changes and the card says so. Choose **Edit**, tick **Forget saved
SSH key**, and save.

## Settings

| Variable         | Default              | What it does                                    |
| ---------------- | -------------------- | ----------------------------------------------- |
| `KDBOX_HOST`     | `127.0.0.1`          | Address to listen on                            |
| `KDBOX_PORT`     | `8765`               | Port to listen on                               |
| `KDBOX_DATA_DIR` | `~/.kdbox-dashboard` | Miners, their SSH keys, and the password hash   |
| `KDBOX_SSH`      | `ssh`                | The ssh client to run                           |
| `KDBOX_ADDRESSES`| (none)               | The dashboard's .onion address(es), for pairing |

## Password

Listening only on 127.0.0.1 with no password set, the page is open to that computer, and to nothing else.

On any other address it shows nothing until a password is set:

```
python3 kdbox_dashboard.py set-password
```

That asks for the password on the next line (eight characters or more). Setting a new one signs out every
session at once, with no restart. StartOS runs the same command from its Set Password action.

## What it runs on a miner

Every 10 seconds, one SSH session per miner runs:

- `intminer-rpc summary` and `intminer-rpc devs` (hashrate, shares, temperatures, fans)
- `tail` of `/mnt/config/kd-video800.log`
- reads of `kd-video800.fault`, `kd-video800.disabled` and `kd-video800.json`

| Button                  | Command on the miner                                |
| ----------------------- | --------------------------------------------------- |
| Stop                    | `sh /mnt/config/kd-video800.sh stop`                |
| Resume                  | `sh /mnt/config/kd-video800.sh resume`              |
| Clear fault and restart | removes `kd-video800.fault`, then `resume`          |

Old miner firmware often offers only legacy SSH algorithms. When a connection fails for that reason, the
dashboard turns on only the algorithms that miner offers, for that miner only.

## Safety

This is a monitor, not a safety system. Protection against overheating comes from the conversion script's own
watchdog on the miner, which its author describes as not fully verified. That watchdog stops mining at 84 C, on
slow fans above 60 C, or on missing sensor data. After a safety stop the miner stays off, across reboots too,
until the fault is cleared.

Do not use **Clear fault and restart** until you have looked at the fans and airflow in person.

See [SECURITY.md](SECURITY.md) for what the dashboard stores and how it guards it.

## License

Apache 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Not affiliated with Goldshell or with the
conversion script's author.
