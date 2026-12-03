#!/usr/bin/env python3
"""
New Employee Onboarding - single-screen terminal form (curses, no dependencies)

  ./onboarding.sh          -> fill the form and save to employees.csv
  sudo ./onboarding.sh     -> also create a real Linux user with its groups
"""
import curses, csv, os, re, subprocess, pwd, grp, datetime

DIR = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(DIR, "employees.csv")
LOG = os.path.join(DIR, "onboarding.log")

DEPARTMENTS = {
    "IT":      ["Helpdesk", "SysAdmin", "NetAdmin"],
    "SOC":     ["Tier 1 Analyst", "Tier 2 Analyst", "Tier 3 / Threat Hunter", "Incident Responder"],
    "Cyber":   ["Pentester", "Vulnerability Researcher", "Forensics", "Red Team", "Blue Team"],
    "DevOps":  ["DevOps Engineer", "SRE", "Cloud Architect"],
    "NOC":     ["NOC Operator", "NOC Engineer"],
    "Dev":     ["Backend", "Frontend", "QA"],
    "HR":      ["HR Staff", "HR Manager"],
    "Finance": ["Accountant", "Finance Manager"],
}
GROUPS = [("vpn", True), ("wifi", True), ("siem", False), ("docker", False),
          ("ssh-prod", False), ("admins", False), ("lab", False), ("finance-ro", False)]


class Field:
    def __init__(self, key, label, kind, y, x=2, value="", hidden=False, hint=""):
        self.key, self.label, self.kind, self.y, self.x = key, label, kind, y, x
        self.value, self.hidden, self.hint, self.error = value, hidden, hint, ""


def existing_users():
    users = {p.pw_name for p in pwd.getpwall()}
    if os.path.exists(DB):
        with open(DB) as f:
            users |= {r["username"] for r in csv.DictReader(f)}
    return users


def build_fields():
    F, H = [], []          # fields, section headers (y, title)
    y = 4
    def section(t):
        nonlocal y
        H.append((y, t)); y += 1
    section("Personal details")
    F.append(Field("first", "First name", "text", y)); y += 1
    F.append(Field("last", "Last name", "text", y)); y += 1
    F.append(Field("id", "ID number", "text", y, hint="9 digits")); y += 1
    F.append(Field("phone", "Mobile phone", "text", y, hint="05XXXXXXXX")); y += 2
    section("Account")
    F.append(Field("username", "Username", "text", y, hint="auto-suggested")); y += 1
    F.append(Field("password", "Password", "text", y, hidden=True, hint="8+, Aa1!")); y += 1
    F.append(Field("confirm", "Confirm password", "text", y, hidden=True)); y += 2
    section("Position")
    F.append(Field("dept", "Department", "choice", y, value="IT", hint="<- ->")); y += 1
    F.append(Field("role", "Role", "choice", y, value=DEPARTMENTS["IT"][0], hint="<- ->")); y += 2
    section("Access groups")
    for i, (g, on) in enumerate(GROUPS):
        F.append(Field("grp:" + g, g, "check", y + i // 4, x=4 + (i % 4) * 17, value=on))
    y += 3
    section("Employment")
    F.append(Field("manager", "Direct manager", "text", y)); y += 1
    F.append(Field("start", "Start date", "text", y, value=datetime.date.today().isoformat(),
                   hint="YYYY-MM-DD")); y += 2
    F.append(Field("submit", "[ Submit ]", "button", y, x=20))
    F.append(Field("cancel", "[ Cancel ]", "button", y, x=36))
    return F, H


def validate(f):
    v = {x.key: x.value for x in f}
    err = {}
    if not re.fullmatch(r"[A-Za-z][A-Za-z' -]{1,29}", v["first"]): err["first"] = "letters only, 2-30"
    if not re.fullmatch(r"[A-Za-z][A-Za-z' -]{1,29}", v["last"]): err["last"] = "letters only, 2-30"
    if not re.fullmatch(r"\d{9}", v["id"]): err["id"] = "must be 9 digits"
    if not re.fullmatch(r"05\d{8}", v["phone"]): err["phone"] = "e.g. 0521234567"
    u = v["username"]
    if not re.fullmatch(r"[a-z][a-z0-9_-]{2,31}", u): err["username"] = "a-z,0-9,_,- (3-32)"
    elif u in existing_users(): err["username"] = "already taken"
    p = v["password"]
    if len(p) < 8 or not all(re.search(r, p) for r in ("[A-Z]", "[a-z]", r"\d", r"[^A-Za-z0-9]")):
        err["password"] = "need 8+ with A-Z a-z 0-9 !@#"
    elif u and u in p.lower(): err["password"] = "must not contain username"
    if p != v["confirm"]: err["confirm"] = "passwords do not match"
    if len(v["manager"].strip()) < 2: err["manager"] = "required"
    try: datetime.date.fromisoformat(v["start"])
    except ValueError: err["start"] = "invalid date"
    for x in f:
        x.error = err.get(x.key, "")
    return not err


def draw(scr, F, cur, gy, msg):
    scr.erase()
    h, w = scr.getmaxyx()
    C = curses.color_pair
    title = " NEW EMPLOYEE ONBOARDING FORM "
    scr.addstr(0, 0, " " * (w - 1), C(1))
    scr.addstr(0, max(0, (w - len(title)) // 2), title, C(1) | curses.A_BOLD)
    scr.addstr(2, 2, "Fill in all fields. TAB/arrows: move   SPACE: toggle   <-/->: change option", C(4))
    for y, t in gy:
        scr.addstr(y, 2, "── " + t + " " + "─" * max(0, 50 - len(t)), C(4) | curses.A_BOLD)

    cursor_pos = None
    for i, x in enumerate(F):
        focus = i == cur
        if x.kind == "text":
            scr.addstr(x.y, x.x + 2, f"{x.label:<18}", curses.A_BOLD if focus else 0)
            shown = ("*" * len(x.value)) if x.hidden else x.value
            box = shown[-27:].ljust(28)
            scr.addstr(x.y, x.x + 20, box, C(3) if focus else C(2))
            if focus: cursor_pos = (x.y, x.x + 20 + min(len(shown), 27))
            if x.error: scr.addstr(x.y, x.x + 50, "! " + x.error, C(5) | curses.A_BOLD)
            elif x.hint: scr.addstr(x.y, x.x + 50, x.hint, C(4))
        elif x.kind == "choice":
            scr.addstr(x.y, x.x + 2, f"{x.label:<18}", curses.A_BOLD if focus else 0)
            scr.addstr(x.y, x.x + 20, f"< {x.value:^24} >", C(3) if focus else C(2))
            scr.addstr(x.y, x.x + 50, x.hint, C(4))
        elif x.kind == "check":
            mark = "[x]" if x.value else "[ ]"
            scr.addstr(x.y, x.x, f"{mark} {x.label}", C(3) if focus else (C(6) if x.value else 0))
        elif x.kind == "button":
            scr.addstr(x.y, x.x, x.label, (C(3) | curses.A_BOLD) if focus else C(1))
    if msg:
        scr.addstr(h - 2, 2, msg[: w - 4], C(5) | curses.A_BOLD)
    if cursor_pos:
        curses.curs_set(1); scr.move(*cursor_pos)
    else:
        curses.curs_set(0)
    scr.refresh()


def form(scr):
    curses.start_color(); curses.use_default_colors()
    curses.init_pair(1, curses.COLOR_WHITE, curses.COLOR_BLUE)    # title / buttons
    curses.init_pair(2, curses.COLOR_BLACK, curses.COLOR_WHITE)   # input box
    curses.init_pair(3, curses.COLOR_BLACK, curses.COLOR_CYAN)    # focused
    curses.init_pair(4, curses.COLOR_CYAN, -1)                    # hints / headers
    curses.init_pair(5, curses.COLOR_RED, -1)                     # errors
    curses.init_pair(6, curses.COLOR_GREEN, -1)                   # checked
    scr.keypad(True)

    F, gy = build_fields()
    by = {x.key: x for x in F}
    cur, msg, user_edited = 0, "", False

    while True:
        h, w = scr.getmaxyx()
        if h < 34 or w < 82:
            scr.erase(); scr.addstr(0, 0, f"Please enlarge the terminal to 82x34 (now {w}x{h})"[: w - 1])
            scr.refresh(); scr.get_wch(); continue
        if not user_edited:
            by["username"].value = (by["first"].value[:1] + by["last"].value).lower().replace(" ", "")
        draw(scr, F, cur, gy, msg)
        msg = ""
        k = scr.get_wch()
        x = F[cur]

        if k in ("\t", curses.KEY_DOWN):
            cur = (cur + 1) % len(F)
        elif k in (curses.KEY_BTAB, curses.KEY_UP):
            cur = (cur - 1) % len(F)
        elif k == "\x1b":
            return None
        elif x.kind == "choice" and k in (curses.KEY_LEFT, curses.KEY_RIGHT, " "):
            opts = list(DEPARTMENTS) if x.key == "dept" else DEPARTMENTS[by["dept"].value]
            step = -1 if k == curses.KEY_LEFT else 1
            x.value = opts[(opts.index(x.value) + step) % len(opts)]
            if x.key == "dept":
                by["role"].value = DEPARTMENTS[x.value][0]
        elif x.kind == "check" and k in (" ", "\n"):
            x.value = not x.value
        elif x.kind == "check" and k in (curses.KEY_LEFT, curses.KEY_RIGHT):
            cur = (cur + (1 if k == curses.KEY_RIGHT else -1)) % len(F)
        elif x.kind == "button" and k in ("\n", " "):
            if x.key == "cancel":
                return None
            if validate(F):
                return {f.key: f.value for f in F}
            msg = "Please fix the fields marked in red."
            cur = next(i for i, f in enumerate(F) if f.error)
        elif x.kind == "button" and k in (curses.KEY_LEFT, curses.KEY_RIGHT):
            cur = (cur + (1 if k == curses.KEY_RIGHT else -1)) % len(F)
        elif x.kind == "text":
            if k == "\n":
                cur = (cur + 1) % len(F)
            elif k in (curses.KEY_BACKSPACE, "\x7f", "\b"):
                x.value = x.value[:-1]
                if x.key == "username": user_edited = True
            elif isinstance(k, str) and k.isprintable() and len(x.value) < 64:
                x.value += k
                if x.key == "username": user_edited = True
        elif k == "\n":
            cur = (cur + 1) % len(F)


def save(d):
    groups = [d["dept"].lower()] + [k[4:] for k, v in d.items() if k.startswith("grp:") and v]
    pw_hash = subprocess.run(["openssl", "passwd", "-6", "-stdin"], input=d["password"],
                             capture_output=True, text=True, check=True).stdout.strip()
    new = not os.path.exists(DB)
    with open(DB, "a", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(["created", "username", "first", "last", "id", "phone", "email", "dept",
                        "role", "groups", "manager", "start", "pw_hash"])
        w.writerow([datetime.datetime.now().strftime("%F %T"), d["username"], d["first"], d["last"],
                    d["id"], d["phone"], f'{d["username"]}@company.local', d["dept"], d["role"],
                    ",".join(groups), d["manager"], d["start"], pw_hash])
    os.chmod(DB, 0o600)
    return groups, pw_hash


def create_linux_user(d, groups, pw_hash):
    groups = ["sudo" if g == "admins" else g for g in groups]
    for g in groups:
        try: grp.getgrnam(g)
        except KeyError: subprocess.run(["groupadd", g], check=True)
    subprocess.run(["useradd", "-m", "-s", "/bin/bash", "-c", f'{d["first"]} {d["last"]},{d["dept"]},{d["role"]}',
                    "-G", ",".join(groups), "-p", pw_hash, d["username"]], check=True)
    subprocess.run(["chage", "-d", "0", d["username"]], check=True)  # force password change at first login
    with open(LOG, "a") as f:
        f.write(f'{datetime.datetime.now():%F %T} CREATED {d["username"]} groups={",".join(groups)} '
                f'by={os.environ.get("SUDO_USER", "root")}\n')
    return groups


def main():
    os.environ.setdefault("ESCDELAY", "25")
    d = curses.wrapper(form)
    if d is None:
        print("Form cancelled - nothing was saved."); return
    groups, pw_hash = save(d)
    d["password"] = d["confirm"] = ""
    print("\n\033[1;32m✔ Onboarding form saved\033[0m\n")
    for label, key in (("Name", None), ("Username", "username"), ("Department", "dept"),
                       ("Role", "role"), ("Manager", "manager"), ("Start date", "start")):
        val = f'{d["first"]} {d["last"]}' if key is None else d[key]
        print(f"  {label:<12}: {val}")
    print(f"  {'Groups':<12}: {', '.join(groups)}")
    print(f"  {'Saved to':<12}: {DB}\n")
    if os.geteuid() == 0:
        if input(f"Create Linux user '{d['username']}' now? [y/N] ").strip().lower() == "y":
            try:
                g = create_linux_user(d, groups, pw_hash)
                print(f"\033[1;32m✔ User {d['username']} created (groups: {','.join(g)}). "
                      f"Password change required at first login.\033[0m")
            except subprocess.CalledProcessError as e:
                print(f"\033[1;31m✘ Failed to create user: {e}\033[0m")
    else:
        print("(Run with sudo to also create a real Linux user.)")
    print(f"\nWelcome to the team, {d['first']}!")


if __name__ == "__main__":
    main()
