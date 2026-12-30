#!/usr/bin/env python3
"""Fail when a file to be published holds a trace of the build computer or its owner.

    python3 scripts/check-no-local-paths.py <file or folder> [...]

It looks for: paths into a user profile, the account name, the computer name, the work folder
of this source tree and personal e-mail addresses. It looks inside zip, apk, tar.gz packages and
the self-extracting installer. More private strings (one per line) can be listed in a file that
stays outside the repository: VEYLON_LEAK_LIST=<file>.
The output names the file and the kind of trace, never the private string itself.
"""
import getpass, io, os, pathlib, re, socket, struct, subprocess, sys, tarfile, zipfile

# account names that say nothing about a person (CI runners, containers, examples in help texts)
GENERIC = {"runner", "runneradmin", "root", "user", "users", "public", "default", "admin", "administrator", "build",
           "builder", "ubuntu", "vsts", "docker", "nobody", "pi", "you", "yourname", "username", "name", "me", "openbot"}

USER_PATH = re.compile(rb"(?:(?<![A-Za-z])[A-Za-z]:[\\/]+Users|/mnt/[a-z]/Users|(?<![A-Za-z0-9._\-~}])/(?:home|Users))"
                       rb"[\\/]+([A-Za-z0-9._\-]{2,32})(?=[\\/])")
EMAIL = re.compile(rb"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]{2,40}@(?:gmail|googlemail|proton|protonmail|outlook|hotmail|"
                   rb"live|yahoo|icloud|abv)\.(?:com|me|bg)(?![A-Za-z0-9])", re.I)


def _both(text):
    """The string as UTF-8 and as UTF-16 (Windows resources and Android manifests use the latter)."""
    return {text.encode("utf-8"), text.encode("utf-16-le")}


def private_strings():
    out = []  # (kind, bytes)
    names = set()
    for v in (os.environ.get("USERNAME"), os.environ.get("USER")):
        names.add(v)
    try:
        names.add(getpass.getuser())
    except Exception:
        pass
    for v in names:
        if v and len(v) >= 4 and v.lower() not in GENERIC:
            for s in {v, v.lower()}:
                out += [("account name", b) for b in _both(s)]
    for v in {os.environ.get("COMPUTERNAME"), socket.gethostname()}:
        if v and len(v) >= 6 and v.lower() not in GENERIC and not os.environ.get("CI"):
            for s in {v, v.upper(), v.lower()}:
                out += [("computer name", b) for b in _both(s)]
    # the folder that holds this source tree (not on CI, where it is named after the repository)
    parent = pathlib.Path(__file__).resolve().parent.parent.parent
    if not os.environ.get("CI") and len(parent.parts) > 1:
        for s in {str(parent), parent.as_posix(), str(parent).replace("\\", "\\\\"), parent.name}:
            if len(s) >= 6:
                out += [("work folder", b) for b in _both(s)]
    try:
        mail = subprocess.run(["git", "config", "--global", "user.email"], capture_output=True, text=True).stdout.strip()
        if "@" in mail and "openbot" not in mail.lower():
            out += [("e-mail", b) for b in _both(mail)]
    except OSError:
        pass
    listed = os.environ.get("VEYLON_LEAK_LIST")
    if listed:
        for line in pathlib.Path(listed).read_text(encoding="utf-8").splitlines():
            if line.strip():
                out += [("listed string", b) for b in _both(line.strip())]
    return out


PRIVATE = private_strings()


# every match of the two patterns holds one of these literals; searching for them first and running the
# pattern only around each hit is many times faster on large programs
MAIL_ANCHOR = re.compile(rb"@(?:gmail|googlemail|proton|protonmail|outlook|hotmail|live|yahoo|icloud|abv)\.", re.I)


def _near(pattern, data, anchors, before, after):
    """The matches of pattern, looked for only in the windows around the anchor positions."""
    windows = []
    for p in sorted(anchors):
        start, end = max(0, p - before), min(len(data), p + after)
        if windows and start <= windows[-1][1]:
            windows[-1][1] = end
        else:
            windows.append([start, end])
    for start, end in windows:
        yield from pattern.finditer(data, start, end)


def _positions(data, literal):
    i = data.find(literal)
    while i != -1:
        yield i
        i = data.find(literal, i + 1)


def traces(data):
    found = {}
    anchors = [*_positions(data, b"Users"), *_positions(data, b"/home")]
    n = sum(1 for m in _near(USER_PATH, data, anchors, 64, 128)
            if m.group(1).decode("ascii", "replace").lower() not in GENERIC)
    if n:
        found["user path"] = n
    n = sum(1 for _ in _near(EMAIL, data, [m.start() for m in MAIL_ANCHOR.finditer(data)], 41, 32))
    if n:
        found["e-mail"] = n
    for kind, s in PRIVATE:
        n = data.count(s)
        if n:
            found[kind] = found.get(kind, 0) + n
    return found


def scan(name, data, out, depth=0):
    found = traces(data)
    if found:
        out.append((name, found))
    if depth >= 3:
        return
    low = name.lower()
    if data[-16:-8] == b"VEYSET01":  # one-file installer: program + flat zip + trailer
        size = struct.unpack("<Q", data[-8:])[0]
        scan(f"{name}!payload.zip", data[-16 - size:-16], out, depth + 1)
    elif low.endswith((".zip", ".apk", ".jar")):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for i in z.infolist():
                scan_name = f"{name}!{i.filename}"
                bad_name = traces(i.filename.encode("utf-8"))
                if bad_name:
                    out.append((f"{name}!<file name>", bad_name))
                if not i.is_dir():
                    scan(scan_name, z.read(i), out, depth + 1)
    elif low.endswith((".tar.gz", ".tgz")):
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
            for m in t.getmembers():
                # owner names stored in the archive headers count too
                meta = traces(f"{m.name}\n{m.uname}\n{m.gname}".encode("utf-8"))
                if meta:
                    out.append((f"{name}!<entry header>", meta))
                if m.isfile():
                    scan(f"{name}!{m.name}", t.extractfile(m).read(), out, depth + 1)


def main(paths):
    if not paths:
        sys.exit(__doc__)
    files = []
    for p in paths:
        if os.path.isdir(p):
            for d, dirs, fs in os.walk(p):
                dirs[:] = [x for x in dirs if x != ".git"]
                files += [os.path.join(d, f) for f in fs]
        elif os.path.isfile(p):
            files.append(p)
        else:
            sys.exit(f"not found: {p}")
    bad = []
    for f in files:
        with open(f, "rb") as h:
            scan(f, h.read(), bad)
    for name, found in bad:
        kinds = ", ".join(f"{k} x{v}" for k, v in sorted(found.items()))
        print(f"PRIVATE  {name}  [{kinds}]")
    print(f"checked {len(files)} files, {len(bad)} entries with private traces")
    sys.exit(1 if bad else 0)


main(sys.argv[1:])
