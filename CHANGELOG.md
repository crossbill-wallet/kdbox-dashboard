# Changelog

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
