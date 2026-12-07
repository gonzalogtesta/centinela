"""What runs on this machine that your lists do not cover yet, and a way to add it.

The wizard (`centinela setup`) writes the lists once. Later a new container, service or listener shows up
and you want it accepted without answering the whole wizard again:

    centinela trust diff                       what runs now and no list covers (exit 1 if there is something)
    sudo centinela trust approve [kind ...]    add all of it; kind is images, services or ports
    sudo centinela trust add image redis:7.4   add one item by hand
    sudo centinela trust add service cron.service
    sudo centinela trust add port tcp/8080@local

Everything goes into one file of its own, centinela.d/30-trusted.toml. The wizard's file and yours are
never touched, and a later file overrides an earlier one, so this one wins over 10-wizard.toml.
Nothing is written without showing it first and asking (--yes skips the question, --dry-run only shows).
"""
from __future__ import annotations

import argparse
import fnmatch
import os
import sys
import tomllib

from .checks import _docker, docker, ports, services
from .core import Blocked, Config, Ctx, Skip

DROPIN = "30-trusted.toml"
KINDS = ("images", "services", "ports")
RUNNING = ("running", "restarting")
HEADER = ("# Written by `centinela trust`. It rewrites this file whenever you approve or add something;\n"
          "# put your own overrides in a later file such as centinela.d/40-local.toml.\n\n")


def image_rule(image, exact=False):
    """'redis:7.4' -> ('redis', '7.*'); with exact, ('redis', '7.4'). A name with no tag is 'latest'."""
    repo, tag = docker.split_image(image)
    if exact:
        return repo, tag
    general = docker.generalize(image)
    return repo, (general.rsplit(":", 1)[1] if ":" in general.rsplit("/", 1)[-1] else "latest")


def running_images(ctx):
    rc, out, _ = ctx.run(["docker", "ps", "--format", _docker.PS_FORMAT])
    if rc != 0:
        return None
    return sorted({c.image for c in _docker.parse_ps(out) if c.state in RUNNING and not c.image.startswith("sha256:")})


def new_images(ctx, found):
    rules = docker.image_rules(ctx.cfg)
    patterns = ctx.cfg.list("docker", "trusted_images") + ctx.cfg.list("docker", "ignore_images")
    return [i for i in found if docker.matching_rule(i, rules) is None
            and not any(fnmatch.fnmatchcase(f, p) for f in docker.image_forms(i) for p in patterns)]


def running_services(ctx):
    rc, out, _ = ctx.run(["systemctl", "list-units", "--type=service", "--state=running",
                          "--no-legend", "--plain", "--no-pager"])
    return None if rc != 0 else sorted(set(services.parse_running(out)))


def instance_pattern(unit):
    """getty@tty1.service -> getty@*.service: instances are allowed as a family, never one by one."""
    return unit.split("@")[0] + "@*.service" if "@" in unit else unit


def new_services(ctx, found):
    cfg = ctx.cfg
    allowed = [services.unit_name(n) for n in cfg.list("services", "required") + cfg.list("services", "watch")
               + cfg.list("services", "known")]
    return sorted({instance_pattern(u) for u in found if not any(fnmatch.fnmatchcase(u, p) for p in allowed)})


def running_ports(ctx):
    try:
        return ports.listing(ctx)
    except Skip:
        return None


def new_ports(ctx, listeners):
    expected, known = ctx.cfg.list("ports", "expected"), ctx.cfg.list("ports", "known")
    out = []
    for l in listeners:
        if ports.allows(expected, l) or ports.allows(known, l):
            continue
        if any(e.startswith("%s/%d" % (l.proto, l.port)) for e in expected):
            continue  # listed, but more exposed than approved: the ports check reports that, it is not new
        out.append(ports.entry(l))
    return out


def survey(ctx, kinds):
    """{kind: items not covered} and {kind: reason it could not be read}."""
    new, blind = {}, {}
    probes = {"images": (running_images, new_images), "services": (running_services, new_services),
              "ports": (running_ports, new_ports)}
    for kind in kinds:
        look, diff = probes[kind]
        try:
            found = look(ctx)
        except (Blocked, Skip) as exc:
            found = None
            blind[kind] = str(exc)
        if found is None:
            blind.setdefault(kind, {"images": "docker is not available to this account",
                                    "services": "systemctl could not list the services",
                                    "ports": "ss could not list the listeners"}[kind])
        else:
            new[kind] = diff(ctx, found)
    return new, blind


# --- the file ----------------------------------------------------------

def load_file(path):
    try:
        with open(path, "rb") as fh:
            return tomllib.load(fh)
    except FileNotFoundError:
        return {}


def merged(ctx, data, additions, monitor=False):
    """`data` (what the file holds) plus `additions`, with the effective lists as the starting point.

    Lists replace the earlier files' lists when merged, so each one written here is the whole list: what the
    config says now plus the new items."""
    cfg = ctx.cfg
    data = {s: dict(t) if isinstance(t, dict) else t for s, t in data.items()}
    if additions.get("images"):
        table = {k: list(v) for k, v in docker.image_rules(cfg).items()}
        mine = dict(data.get("docker", {}).get("images", {}))
        for repo, rule in additions["images"]:
            rules = table.setdefault(repo, [])
            if rule not in rules:
                rules.append(rule)
            mine[repo] = rules[0] if len(rules) == 1 else list(rules)
        data.setdefault("docker", {})["images"] = mine
    for kind, section, key in (("services", "services", "watch" if monitor else "known"),
                               ("ports", "ports", "expected" if monitor else "known")):
        if additions.get(kind):
            current = data.get(section, {}).get(key) or cfg.list(section, key)
            data.setdefault(section, {})[key] = sorted(set(current) | set(additions[kind]))
    return data


def render(data):
    from .setup import dump_toml  # the same writer as the wizard
    return HEADER + dump_toml(data)


def describe(ctx, additions):
    lines = []
    for repo, rule in additions.get("images", []):
        lines.append("  image    %s:%s" % (repo, rule))
    lines += ["  service  %s" % s for s in additions.get("services", [])]
    lines += ["  port     %s" % p for p in additions.get("ports", [])]
    return "\n".join(lines)


def notes(ctx, additions):
    cfg, out = ctx.cfg, []
    if additions.get("images") and not cfg.bool("docker", "freeze_images", bool(
            cfg.list("docker", "trusted_images") or docker.image_rules(cfg))):
        out.append("docker freeze is off: unlisted images are not reported, so this only adds update checks")
    if additions.get("services") and not cfg.bool("services", "freeze", False):
        out.append("services freeze is off: new services are not reported either way")
    if additions.get("ports") and not cfg.bool("ports", "freeze", False):
        out.append("ports freeze is off: new listeners are not reported either way")
    return out


def write(path, text):
    os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        fh.write(text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


# --- the command -------------------------------------------------------

def parse_item(kind, text, exact=False):
    """One thing typed by hand -> its addition, or raises ValueError with what is wrong with it."""
    if kind == "image":
        if not text or any(c.isspace() for c in text):
            raise ValueError("an image is written like redis:7.4, redis:7.* or ghcr.io/me/app")
        ref = text.split("@", 1)[0]
        if ":" not in ref.rsplit("/", 1)[-1]:
            return docker.norm_repo(ref), "*"  # a bare name: any tag
        repo, tag = docker.split_image(text)
        return repo, tag
    if kind == "service":
        if not text or any(c.isspace() for c in text):
            raise ValueError("a service is written like cron.service or getty@*.service")
        return services.unit_name(text)
    if not ports.ENTRY.match(text):
        raise ValueError("a port is written like tcp/8080, udp/53 or tcp/6379@local")
    return text


def main(argv, ask=input, say=print):
    ap = argparse.ArgumentParser(prog="centinela trust", description=__doc__.strip().splitlines()[0])
    sub = ap.add_subparsers(dest="action", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", default=os.environ.get("CENTINELA_CONF", "/etc/centinela/centinela.toml"))
    common.add_argument("--output", help="file to write (default: centinela.d/%s next to --config)" % DROPIN)
    common.add_argument("--dry-run", action="store_true", help="show what would be written, write nothing")
    common.add_argument("--yes", action="store_true", help="do not ask before writing")
    d = sub.add_parser("diff", parents=[common], help="what runs now and no list covers")
    d.add_argument("kinds", nargs="*", metavar="kind", help="images, services, ports (default: all)")
    a = sub.add_parser("approve", parents=[common], help="add everything that runs now and no list covers")
    a.add_argument("kinds", nargs="*", metavar="kind", help="images, services, ports (default: all)")
    a.add_argument("--monitor", action="store_true",
                   help="services: must stay running (watch); ports: must keep listening (expected). Default: allowed only")
    ad = sub.add_parser("add", parents=[common], help="add one item by hand")
    ad.add_argument("kind", choices=("image", "service", "port"))
    ad.add_argument("item", nargs="+")
    ad.add_argument("--monitor", action="store_true", help="a service must stay running; a port must keep listening")
    args = ap.parse_args(argv)
    kinds = tuple(args.kinds) if getattr(args, "kinds", None) else KINDS
    if any(k not in KINDS for k in kinds):
        ap.error("kind must be one of: %s" % ", ".join(KINDS))
    try:
        cfg = Config.load(args.config)
    except (ValueError, OSError) as exc:
        print("centinela: cannot read config: %s" % exc, file=sys.stderr)
        return 2
    ctx = Ctx(cfg)
    target = args.output or os.path.join(os.path.dirname(os.path.abspath(args.config)), "centinela.d", DROPIN)

    if args.action == "add":
        additions = {"images": [], "services": [], "ports": []}
        for text in args.item:
            try:
                value = parse_item(args.kind, text)
            except ValueError as exc:
                print("centinela: %r: %s" % (text, exc), file=sys.stderr)
                return 2
            additions[args.kind + "s"].append(value)
        monitor = args.monitor
        if monitor and args.kind == "image":
            print("centinela: --monitor does not apply to images (they are always checked for updates)", file=sys.stderr)
            return 2
    else:
        new, blind = survey(ctx, kinds)
        for kind, why in sorted(blind.items()):
            print("centinela: %s not checked: %s (run with sudo?)" % (kind, why), file=sys.stderr)
        if args.action == "diff":
            for kind in kinds:
                for item in new.get(kind, []):
                    say("+ %-9s %s" % (kind[:-1], item))
            if not any(new.values()):
                say("Everything running is covered by your lists." if not blind else "Nothing new in what could be read.")
                return 0 if not blind else 2
            return 1
        additions = {"images": [image_rule(i) for i in new.get("images", [])],
                     "services": new.get("services", []), "ports": new.get("ports", [])}
        monitor = args.monitor
        if not any(additions.values()):
            say("Nothing to add: everything running is covered by your lists." if not blind else "Nothing new in what could be read.")
            return 0 if not blind else 2

    try:
        text = render(merged(ctx, load_file(target), additions, monitor))
    except (tomllib.TOMLDecodeError, OSError) as exc:
        print("centinela: cannot read %s: %s" % (target, exc), file=sys.stderr)
        return 2
    say("Adding to %s:\n%s" % (target, describe(ctx, additions)))
    for line in notes(ctx, additions):
        say("  note: " + line)
    if args.dry_run:
        say("\n" + text + "(dry run: nothing written)")
        return 0
    if not args.yes and ask("Write it? [Y/n] ").strip().lower() not in ("", "y", "yes"):
        say("Nothing written.")
        return 0
    try:
        write(target, text)
    except PermissionError:
        print("centinela: cannot write %s; run it with sudo" % target, file=sys.stderr)
        return 2
    say("Written: %s" % target)
    return 0
