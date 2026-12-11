"""Containers not running or unhealthy, and containers running an image you did not trust.

Needs only the container list, which Docker keeps in files an account with read access can open.
The image tags behind Docker Hub are the separate docker-images check (it asks the network)."""
from __future__ import annotations

import fnmatch
import re
import shutil

from ..core import CRIT, WARN, Finding
from ._docker import PS_FORMAT, Container, Unreachable, image_ids, list_containers, parse_ps, parse_tag, q  # noqa: F401

NAME = "docker"
DESC = "containers down/unhealthy, or running an image you did not trust"
NEEDS = ('files',)  # the container files are enough: see install.py
FREQUENT = True  # cheap and local: also runs on the frequent timer


def applicable(cfg):
    return shutil.which("docker") is not None


def check_containers(ctx, containers):
    cfg = ctx.cfg
    ignore = cfg.list("docker", "ignore_containers")
    allow_exit0 = cfg.bool("docker", "allow_exit_zero", False)
    findings = []
    for c in containers:
        if any(fnmatch.fnmatch(c.name, p) for p in ignore):
            continue
        logs = "docker logs --tail 50 " + q(c.name)
        if c.state != "running":
            if c.state == "exited" and allow_exit0 and "Exited (0)" in c.status:
                continue
            findings.append(Finding(NAME, "down-" + c.name, CRIT,
                                    "container %s is %s (%s)" % (c.name, c.state, c.status), logs))
        elif "(unhealthy)" in c.status:
            findings.append(Finding(NAME, "unhealthy-" + c.name, CRIT,
                                    "container %s is unhealthy (%s)" % (c.name, c.status), logs))
    return findings

REGISTRY_PREFIXES = ("index.docker.io/", "registry-1.docker.io/", "docker.io/")

IMAGE_ID = re.compile(r"^(sha256:)?[0-9a-f]{12,64}$")

def image_forms(image):
    """Spellings a pattern may use: as shown, without @digest, without docker.io/ and library/."""
    forms = {image, image.split("@", 1)[0]}
    for form in list(forms):
        for prefix in REGISTRY_PREFIXES:
            if form.startswith(prefix):
                form = form[len(prefix):]
        forms.add(form[len("library/"):] if form.startswith("library/") else form)
    return forms

def generalize(image):
    """Turn a pinned tag into a pattern: 'redis:7.4' -> 'redis:7.*', 'app:20261118-ab' -> 'app:*'.

    Pure major tags ('redis:7'), 'latest', 'bookworm' and untagged names stay exact.
    """
    ref = image.split("@", 1)[0]
    if ":" not in ref.rsplit("/", 1)[-1]:
        return ref
    name, tag = ref.rsplit(":", 1)
    v = "v" if re.match(r"v\d", tag) else ""
    parsed = parse_tag(tag[len(v):])
    if parsed:
        ver, suffix = parsed
        if ver[0] >= 1000:  # date or build number
            return name + ":*"
        if len(ver) >= 2:
            return "%s:%s%d.*%s" % (name, v, ver[0], "-" + suffix if suffix else "")
        return ref
    return name + ":*" if re.match(r"(v?\d|sha-|[0-9a-f]{7,}$)", tag) else ref

def norm_repo(name):
    """'Docker.io/library/Redis' -> 'redis': the spelling image names and rules are compared in."""
    name = name.lower()
    for prefix in REGISTRY_PREFIXES:
        if name.startswith(prefix):
            name = name[len(prefix):]
    return name[len("library/"):] if name.startswith("library/") else name

def split_image(image):
    """'ghcr.io/Me/App:1.2@sha256:...' -> ('ghcr.io/me/app', '1.2'); no tag means 'latest'."""
    ref = image.split("@", 1)[0]
    name, tag = ref.rsplit(":", 1) if ":" in ref.rsplit("/", 1)[-1] else (ref, "latest")
    return norm_repo(name), tag

def image_rules(cfg):
    """[docker.images] -> {repo: [tag globs]}. `redis = "7.4"` is exactly redis:7.4 (fixed);
    `myapp = "1.*"` any 1.x; `worker = "*"` any tag; a list allows several."""
    rules = {}
    for repo, rule in cfg.table("docker", "images").items():
        rules[norm_repo(str(repo))] = [str(r) for r in rule] if isinstance(rule, list) else [str(rule)]
    return rules

def matching_rule(image, rules):
    repo, tag = split_image(image)
    return next((r for r in rules.get(repo, []) if fnmatch.fnmatchcase(tag, r)), None)

def is_exact(rule):
    return not any(ch in rule for ch in "*?[")

def check_trusted(ctx, containers):
    """Running containers whose image is allowed by none of [docker.images], trusted_images, ignore_images.

    Off if nothing is listed or docker.freeze_images = false (default: on once something is trusted).

    A snapshot at run time: a container that starts and exits between two runs is not seen.
    Applies to every container, including those in ignore_containers.
    """
    trusted = ctx.cfg.list("docker", "trusted_images")
    rules = image_rules(ctx.cfg)
    patterns = trusted + ctx.cfg.list("docker", "ignore_images")  # ignored = seen and not cared about
    if not (patterns or rules) or not ctx.cfg.bool("docker", "freeze_images", bool(trusted or rules)):
        return []
    groups = {}
    for c in containers:
        if c.state in ("running", "restarting") and matching_rule(c.image, rules) is None and not any(
                fnmatch.fnmatchcase(form, p) for form in image_forms(c.image) for p in patterns):
            groups.setdefault(c.image, []).append(c)
    findings = []
    for image, cs in sorted(groups.items()):
        names = ", ".join(c.name for c in cs[:3]) + (" +%d more" % (len(cs) - 3) if len(cs) > 3 else "")
        note = " (an image id: its tag was moved or removed)" if IMAGE_ID.match(image) else ""
        findings.append(Finding(
            NAME, "untrusted-" + image, CRIT,
            "unexpected image %s%s running in %s (%s); not in the trusted list" % (image, note, names, cs[0].status),
            "docker inspect " + q(cs[0].name)))
    return findings


def image_key(image):
    """'Docker.io/library/Redis:7.4@sha256:..' -> 'redis:7.4': the spelling pins are compared in."""
    repo, tag = split_image(image)
    return "%s:%s" % (repo, tag)

FULL_ID = re.compile(r"^(?:sha256:)?([0-9a-f]{64})$")

def normalize_id(value):
    """'SHA256:ABC..' -> 'sha256:abc..' when it is a full 64-character image id, else None."""
    found = FULL_ID.match(str(value).strip().lower())
    return "sha256:" + found.group(1) if found else None

def pin_table(cfg):
    """([docker.pins] -> ({'repo:tag': [full image ids]}, {'repo:tag': [values that are not one]}).

    A tag is only a label: a pin is what makes a rule mean one build. Only a full 64-character id counts: a prefix
    could be matched by an image made to start with it, so it is never accepted, and it is reported, not ignored."""
    good, bad = {}, {}
    for key, value in cfg.table("docker", "pins").items():
        name = image_key(str(key))
        for item in (value if isinstance(value, list) else [value]):
            full = normalize_id(item)
            (good if full else bad).setdefault(name, []).append(full or str(item))
    return good, bad

def pins(cfg):
    return pin_table(cfg)[0]

def same_image_id(a, b):
    """The same full image id, with or without 'sha256:' and in any case. Never a prefix."""
    return normalize_id(a) is not None and normalize_id(a) == normalize_id(b)

def unpinned_keys(cfg, containers):
    """Tags running here that your lists trust by name only: allowed by a rule or by trusted_images, with no pin."""
    if not cfg.bool("docker", "warn_unpinned", True):
        return []
    good, bad = pin_table(cfg)
    rules, trusted = image_rules(cfg), cfg.list("docker", "trusted_images")
    out = set()
    for c in containers:
        key = image_key(c.image)
        if c.state not in ("running", "restarting") or IMAGE_ID.match(c.image) or key in good or key in bad:
            continue
        if matching_rule(c.image, rules) is not None or any(
                fnmatch.fnmatchcase(form, p) for form in image_forms(c.image) for p in trusted):
            out.add(key)
    return sorted(out)

def check_pins(ctx, containers):
    """Running containers whose image carries an approved tag but is not the build you approved.

    The tag may be allowed by a rule and still point at other content: someone rebuilt or retagged it.
    Only images listed in [docker.pins] are compared; applies to every container, like the trusted list.
    Also says so, loudly, when a pin is not a full id, when a pinned build cannot be read, and (a warning)
    when a trusted image has no pin at all."""
    cfg = ctx.cfg
    pinned, bad = pin_table(cfg)
    findings = []
    for key, values in sorted(bad.items()):
        findings.append(Finding(
            NAME, "bad-pin-" + key, CRIT,
            "the pin for %s is not a full image id (%s): it is not being checked. A pin is the 64 hexadecimal characters of "
            "`sha256:...`; a prefix is refused" % (key, ", ".join(values)),
            "sudo centinela trust add image %s --id sha256:<the full id>" % q(key)))
    running = [c for c in containers if c.state in ("running", "restarting") and not IMAGE_ID.match(c.image)
               and image_key(c.image) in pinned]
    ids = image_ids(ctx, running) if running else {}
    short = lambda i: i.removeprefix("sha256:")[:12]
    for c in running:
        got = ids.get(c.name)
        if not got:  # not being able to look must never read as "unchanged"
            findings.append(Finding(NAME, "unverified-" + c.name, CRIT,
                                    "cannot read which build of %s runs in %s, so its pin is not being checked" % (c.image, c.name),
                                    "docker inspect " + q(c.name)))
            continue
        if any(same_image_id(got, p) for p in pinned[image_key(c.image)]):
            continue
        findings.append(Finding(
            NAME, "changed-%s-%s" % (c.image, short(got)), CRIT,
            "image %s in %s is not the build you approved (running %s, approved %s): "
            "it was rebuilt or retagged since" % (c.image, c.name, short(got), ", ".join(short(p) for p in pinned[image_key(c.image)])),
            "docker image inspect " + q(c.image)))
    for key in unpinned_keys(cfg, containers):
        findings.append(Finding(
            NAME, "unpinned-" + key, WARN,
            "image %s is trusted by name only: a rebuilt or retagged image would run under it unnoticed" % key,
            "sudo centinela trust add image %s" % q(key)))
    return findings


def run(ctx):
    try:
        containers = list_containers(ctx, NAME)
    except Unreachable:
        return [Finding(NAME, "daemon", CRIT, "docker daemon is not reachable",
                        "systemctl status docker --no-pager")]
    return check_containers(ctx, containers) + check_trusted(ctx, containers) + check_pins(ctx, containers)
