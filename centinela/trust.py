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
import json
import re
import tomllib

from .checks import _docker, docker, ports, services
from .core import Blocked, Config, Ctx, Skip

DROPIN = "30-trusted.toml"
IMAGE_ID = re.compile(r"^(?:sha256:)?([0-9a-f]{64})$")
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


def local_image_id(ctx, ref):
    """The id of the image a tag points at on this machine, or None (not pulled, or no access)."""
    try:
        rc, out, _ = ctx.run(["docker", "image", "inspect", "--format", "{{.Id}}", ref], timeout=30)
    except (Blocked, Skip):
        return None
    return out.strip() if rc == 0 and out.strip().startswith("sha256:") else None


def image_tags(ctx, image_id):
    """The tags the image with this id has on this machine ([] for an untagged one), or None when no such image is here."""
    try:
        rc, out, _ = ctx.run(["docker", "image", "inspect", "--format", "{{json .RepoTags}}", image_id], timeout=30)
    except (Blocked, Skip):
        return None
    if rc != 0:
        return None
    try:
        tags = json.loads(out.strip() or "null") or []
    except ValueError:
        return []
    return [docker.image_key(t) for t in tags if t and t != "<none>:<none>"]


def running_pins(ctx):
    """{'repo:tag': image id} of what runs now. A tag whose containers run different builds is left out."""
    try:
        containers = [c for c in _docker.list_containers(ctx, "trust")
                      if c.state in RUNNING and not c.image.startswith("sha256:")]
        ids = _docker.image_ids(ctx, containers)
    except (_docker.Unreachable, Blocked, Skip):
        return {}
    seen = {}
    for c in containers:
        if c.name in ids:
            seen.setdefault(docker.image_key(c.image), set()).add(ids[c.name])
    return {key: next(iter(found)) for key, found in seen.items() if len(found) == 1}


def unpinned_running(ctx):
    """Running tags your lists trust by name only (allowed by a rule, no pin)."""
    try:
        containers = _docker.list_containers(ctx, "trust")
    except (_docker.Unreachable, Blocked, Skip):
        return []
    return docker.unpinned_keys(ctx.cfg, containers)


def changed_pins(ctx):
    """[(tag, approved ids, running id)]: approved tags that now run a different build."""
    pinned = docker.pins(ctx.cfg)
    if not pinned:
        return []
    now = running_pins(ctx)
    return [(key, pinned[key], now[key]) for key in sorted(now)
            if key in pinned and not any(docker.same_image_id(now[key], p) for p in pinned[key])]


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
    if additions.get("pins"):
        mine = dict(data.get("docker", {}).get("pins", {}))
        mine.update(additions["pins"])
        data.setdefault("docker", {})["pins"] = mine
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
    old = docker.pins(ctx.cfg)
    for key, image_id in sorted(additions.get("pins", {}).items()):
        was = old.get(key)
        lines.append("  pin      %s = %s%s" % (key, image_id, " (was %s)" % ", ".join(was) if was and
                                              not any(docker.same_image_id(image_id, w) for w in was) else ""))
    lines += ["  service  %s" % s for s in additions.get("services", [])]
    lines += ["  port     %s" % p for p in additions.get("ports", [])]
    return "\n".join(lines)


def notes(ctx, additions):
    cfg, out = ctx.cfg, []
    if additions.get("images") and not cfg.bool("docker", "freeze_images", bool(
            cfg.list("docker", "trusted_images") or docker.image_rules(cfg))):
        out.append("docker freeze is off: unlisted images are not reported, so this only adds update checks")
    for text in additions.get("unpinned", []):
        out.append(text)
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
    a.add_argument("--no-pin", action="store_true", help="images: trust the tag only, without recording the build it points at")
    ad = sub.add_parser("add", parents=[common], help="add one item by hand")
    ad.add_argument("kind", choices=("image", "service", "port"))
    ad.add_argument("item", nargs="+")
    ad.add_argument("--monitor", action="store_true", help="a service must stay running; a port must keep listening")
    ad.add_argument("--no-pin", action="store_true", help="images: trust the tag only, without recording the build it points at")
    ad.add_argument("--id", metavar="SHA256", help="image: the full id you expect (from your CI or registry). It is checked against "
                                                    "this machine's image and refused if different; if the image is not here yet it is pinned as given")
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

    careful = False  # an id nobody here has seen: nothing is written unless you say yes
    if args.action == "add":
        expected = None
        if args.id:
            found = IMAGE_ID.match(args.id.lower())
            if args.kind != "image" or len(args.item) != 1 or args.no_pin or not found:
                print("centinela: --id goes with exactly one image and the full 64-character id (sha256:...), "
                      "and not with --no-pin", file=sys.stderr)
                return 2
            expected = "sha256:" + found.group(1)
        additions = {"images": [], "services": [], "ports": [], "pins": {}, "unpinned": []}
        for text in args.item:
            try:
                value = parse_item(args.kind, text)
            except ValueError as exc:
                print("centinela: %r: %s" % (text, exc), file=sys.stderr)
                return 2
            additions[args.kind + "s"].append(value)
            if args.kind == "image" and not args.no_pin:
                repo, rule = value
                if docker.is_exact(rule):
                    local = local_image_id(ctx, text.split("@", 1)[0])
                    if expected and local and local != expected:
                        print("centinela: %s:%s on this machine is %s, not the %s you gave; nothing was trusted. "
                              "Pull the right image or check your CI output." % (repo, rule, local, expected), file=sys.stderr)
                        return 2
                    if expected and not local:
                        tags = image_tags(ctx, expected)
                        if tags:  # the id is real, and it is another image's
                            print("centinela: %s is the id of %s on this machine, not of %s:%s; nothing was trusted. Check "
                                  "that you copied the id of the right build." % (expected, ", ".join(tags), repo, rule), file=sys.stderr)
                            return 2
                        if tags is None:
                            if args.yes:
                                print("centinela: no image with the id %s exists on this machine, so it cannot be checked "
                                      "(a typo would block a good deploy); pull or build the image first, or run this "
                                      "without --yes to pin it anyway" % expected, file=sys.stderr)
                                return 2
                            careful = True
                            additions["unpinned"].append("the id %s does not exist on this machine: it was not checked. If it is "
                                                         "wrong, the right image will be reported as changed when it is deployed" % expected)
                        else:
                            additions["unpinned"].append("the id %s is on this machine but has no tag" % expected)
                    image_id = expected or local
                    if image_id:
                        additions["pins"]["%s:%s" % (repo, rule)] = image_id
                    if not image_id:
                        additions["unpinned"].append("%s:%s is not pinned: the image is not on this machine (pull it first, "
                                                     "or give its id with --id)" % (repo, rule))
                else:
                    additions["unpinned"].append("%s:%s is a pattern, so it cannot be pinned to one build" % (repo, rule))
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
            changed = changed_pins(ctx) if "images" in kinds else []
            for key, approved, running in changed:
                say("~ image     %s is a different build than approved (approved %s, now %s)" % (
                    key, ", ".join(approved), running))
            for key in (unpinned_running(ctx) if "images" in kinds else []):
                say("? image     %s is trusted by name only, not pinned to a build; pin it: sudo centinela trust add image %s" % (key, key))
            if changed:
                return 1
            if not any(new.values()):
                say("Everything running is covered by your lists." if not blind else "Nothing new in what could be read.")
                return 0 if not blind else 2
            return 1
        additions = {"images": [image_rule(i) for i in new.get("images", [])],
                     "services": new.get("services", []), "ports": new.get("ports", []), "pins": {}, "unpinned": []}
        if additions["images"] and not args.no_pin:
            now = running_pins(ctx)
            for image in new["images"]:
                key = docker.image_key(image)
                if key in now:
                    additions["pins"][key] = now[key]
                else:
                    additions["unpinned"].append("%s is not pinned: its containers run different builds, or the build could "
                                                 "not be read" % key)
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
    if not args.yes and ask("Write it? [y/N] " if careful else "Write it? [Y/n] ").strip().lower() not in (
            ("y", "yes") if careful else ("", "y", "yes")):
        say("Nothing written.")
        return 0
    try:
        write(target, text)
    except PermissionError:
        print("centinela: cannot write %s; run it with sudo" % target, file=sys.stderr)
        return 2
    say("Written: %s" % target)
    return 0
