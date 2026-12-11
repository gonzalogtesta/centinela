# Changelog

## Unreleased

### Security
- **A trusted image tag could be silently replaced.** The `docker` check trusted an image by name and tag, but a tag is only a label: a rebuilt or retagged image carrying the same name ran without any alert. `[docker.pins]` now ties a tag to the image id you approved, and a container that runs it with a different id is reported as critical. `centinela trust add image` and `trust approve` record the pin; `trust diff` marks a changed build with `~` and `approve` never accepts it silently; `--no-pin` keeps the old tag-only behaviour. The confirmation shows the full image id, and `trust add image NAME:TAG --id sha256:...` takes the id your CI printed: it is refused, trusting nothing, if the image on the machine has another id, and, if the image has not arrived yet, the id is checked against the images on the machine: one that belongs to another image is refused by name, and one that does not exist at all needs an explicit yes (and is refused with `--yes`). The setup wizard offers to pin the trusted images it finds, showing their full ids, and never replaces an existing pin. A pin must be the full 64-character id (a prefix is never accepted, and a pin that is not a full id is reported as critical), a pinned build that cannot be read is critical, and a trusted image with no pin gets a warning (`warn_unpinned = false` turns that off) and is listed by `trust diff`. Pins are opt-in, so existing configurations behave as before until you pin: to protect an image you already trust, run `sudo centinela trust add image NAME:TAG` once for it (pull it first if it is not on the machine).

## 1.1.3

### Added
- **`centinela trust` adds to the trust lists without re-running the wizard.** `trust diff` shows the Docker images, services and listening ports that no list covers yet (exit status 1 when there are any), `sudo centinela trust approve` adds them, and `sudo centinela trust add image|service|port ...` adds one by hand. It shows what it will write and asks first, and it writes only `centinela.d/30-trusted.toml`, so the wizard's file and your own are never edited.

### Fixed
- **`fwrules` reported a change after every fail2ban restart.** fail2ban starts its jails in parallel and re-adds its rules in whatever order they finish, so the rules that jump into its chains came back in a different order. The check hides those chains but compared the jumps into them in order, so the same firewall read as changed. Runs of such jumps are now compared without regard to their order. A jump that is gone (a jail that did not start) or a new one is still reported.

If you approved your rules with an earlier version on a host with fail2ban or Docker, `sudo centinela firewall diff` will show these jumps once more after upgrading. Review it and run `sudo centinela firewall approve` once.

## 1.1.2

### Fixed
- **`fwrules` could report a change that was not one.** When it hid the chains that change by themselves (Docker, fail2ban, Kubernetes), it left the closing brace of each hidden chain in the text it compares. The text then depended on how many such chains existed, so a fail2ban jail starting or stopping, or Docker adding a chain, looked like a changed firewall. The braces are now dropped with their block.

If you approved your rules with 1.1.0 or 1.1.1 on a host with Docker or fail2ban, run `sudo centinela firewall diff`: it will show only these stray braces. Approve again with `sudo centinela firewall approve` once after upgrading.

## 1.1.1

### Fixed
- **The `cve` check never ran on Debian.** The safety guard read the `debsecan` script (Python), found `os.rename` on its own cache and refused it, so the check was reported as blind. The built-in `debsecan` command is now exempt from the script scan; commands from your own configuration are still guarded in full.

## 1.1.0

Upgrading from 1.0: run `sudo centinela migrate` (it changes nothing without `--write`) and read "Upgrading from 1.0" in the README. The changes that can alter what you receive are marked **behaviour change**.

### Behaviour changes
- **Services are opt-in.** 1.0 assumed `fail2ban` was required and watched `nginx`, `docker` and `ssh` when the config did not say. 1.1 assumes nothing; choose with `sudo centinela setup`, or `sudo centinela migrate --write` to keep the old behaviour.
- **Disk alerts need two conditions**: a high percentage *and* little free space (20 GB / 10 GB or less), so a big, mostly empty disk stops alerting. `warn_free_gb = 0` and `crit_free_gb = 0` restore the old rule.
- **A safety guard checks every command before it runs.** A configured command that could change the machine is refused and reported as a warning instead of running.
- **Notification credentials are not passed to the commands Centinela runs.**
- **Messages may end with "N checks could not run: ..."** so a blind check cannot look healthy (`[general] coverage_line = false` turns it off).
- **The schedules watch each other**: a daily or weekly run that stopped completing is reported.
- **Two checks were split in two.** `firewall` is now `ufw` (is it active) and `fwrules` (the rules in force match what you approved); `docker` is now `docker` (containers) and `docker-images` (tags and rebuilds on Docker Hub, which needs the network and so is no longer part of the frequent timer). A config that names `firewall` or `docker` in `enable`, `disable` or `[notify.routes]` now needs the new names: `centinela migrate` shows them and `--write` adds `centinela.d/06-module-names.toml`, and until then a warning tells you. Settings keep their `[docker]` and `[firewall]` sections. The findings have new ids, so each problem that is still true is reported once more after the upgrade.

### New checks
- `memory` (percent *and* absolute free), `load` (per CPU), `oom` (a process killed by the kernel for lack of memory), `expect` (a command must print what you expect), and `fwrules`, which reports a change in the rules in force (`centinela firewall show|diff|approve`).

### Notifications
- Notifiers are modules: Telegram, ntfy and a generic webhook ship; write your own and put it in `/etc/centinela/notifiers.d/` or `[notify] modules`.
- `[notify.routes]` sends the findings of a check to its own channels, or all findings of a level (`level:crit`, `disk:warn`); `centinela --list-channels` shows each channel, its secrets and where findings go, and the wizard offers the routes when two channels can deliver. A failed route falls back to the default channels and only delivered findings are recorded as sent.
- A failed scheduled run sends one short notice (`OnFailure=`); an optional heartbeat URL and `centinela --status` show whether Centinela itself is running.

### Running it
- Optional 15 minute timer (`centinela --mode frequent`) for critical findings of the fast checks.
- Restricted install: its own account with one capability; Docker and ufw are read from their files when the socket is not available. `sudo centinela setup` now offers Full, Restricted or Advanced, shows what each costs per check, asks for the secrets with a hidden prompt, tries every check as the service would, and starts the timers. `centinela --coverage` lists which checks can run as the current user.

### Writing your own
- `centinela.testing` (`FakeCtx`, `FakeNotifier`), a module contract version (`CONTRACT = 1`), `[general] modules` to load files by path, helper imports next to a check, four tested examples (`centinela --print example-tcp-port | example-file-age | example-http-status | example-command-threshold`) and a multi-file one with its own unit test (`centinela --print example-package`, `example-package-test`).

### Testing
- `packaging/test/run.sh` runs the single file in Debian and Ubuntu containers (amd64 and arm64, with and without ufw) as root and as the restricted and advanced accounts. See "The container test matrix" in the README.
