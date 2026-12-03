#!/usr/bin/env python3
"""
New Employee Onboarding - desktop GUI (Python + GTK3, no extra installs on Ubuntu)

Reads live data from this computer:
  * hostname, OS, kernel, IP / MAC, CPU, RAM, disk, logged-in user
  * existing Linux users (username uniqueness + manager list)
  * existing Linux groups (access-group checklist)

Features: inline validation, live password checklist + generator, conditional
contract end date (contractor / intern -> account expiry), optional SSH key,
equipment request, progress bar, auto-saved draft (resume later), keyboard
shortcuts (Ctrl+Enter submit, Ctrl+S save draft), employees list with search.

Run:   python3 onboarding_gui.py
"""
import csv, datetime, getpass, grp, json, os, platform, pwd, re, secrets, shutil, socket
import string, subprocess, sys, tempfile

DIR = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(DIR, "employees.csv")
LOG = os.path.join(DIR, "onboarding.log")
DRAFT = os.path.join(DIR, ".onboarding_draft.json")
FIELDS = ["created", "username", "first", "last", "preferred", "phone", "email", "dept", "role",
          "emp_type", "groups", "manager", "start", "end", "equipment", "ssh_key", "hostname", "ip",
          "mac", "registered_by", "linux_user", "pw_hash"]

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
EMP_TYPES = ["Full-time", "Part-time", "Contractor", "Intern"]
TEMP_TYPES = {"Contractor", "Intern"}                    # these get an account expiry date
EQUIPMENT = ["Laptop", "Extra monitor", "Headset", "Security key (YubiKey)"]
ORG_GROUPS = {"vpn": "Remote VPN access", "wifi": "Corporate Wi-Fi", "siem": "SIEM / Splunk",
              "ssh-prod": "SSH to production", "lab": "Cyber lab", "finance-ro": "Finance read-only"}
SYSTEM_GROUPS = {"sudo": "Administrator (sudo)", "adm": "Read system logs", "docker": "Run Docker",
                 "wireshark": "Packet capture", "libvirt": "Virtual machines", "dialout": "Serial ports"}
DEFAULT_ON = {"vpn", "wifi"}
SSH_RE = re.compile(r"^(ssh-(ed25519|rsa|dss)|ecdsa-sha2-nistp(256|384|521)|sk-\S+@openssh\.com) "
                    r"[A-Za-z0-9+/]+={0,3}( .*)?$")
PW_RULES = [("8+ characters", lambda p: len(p) >= 8), ("Uppercase", lambda p: re.search("[A-Z]", p)),
            ("Lowercase", lambda p: re.search("[a-z]", p)), ("Number", lambda p: re.search(r"\d", p)),
            ("Symbol", lambda p: re.search(r"[^A-Za-z0-9]", p))]


# ═════════════════════════ local computer data ═════════════════════════
def _run(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=3).stdout.strip()
    except Exception:
        return ""


def system_info():
    info = {"Hostname": socket.gethostname()}
    os_name = platform.system()
    try:
        with open("/etc/os-release") as f:
            os_name = dict(l.rstrip().split("=", 1) for l in f if "=" in l).get("PRETTY_NAME", os_name).strip('"')
    except OSError:
        pass
    info["OS"] = os_name
    info["Kernel"] = platform.release()
    ips, macs = [], []
    for line in _run(["ip", "-4", "-o", "addr"]).splitlines():
        p = line.split()
        if len(p) > 3 and p[1] != "lo":
            ips.append(f"{p[3].split('/')[0]} ({p[1]})")
            try:
                with open(f"/sys/class/net/{p[1]}/address") as f:
                    macs.append(f.read().strip())
            except OSError:
                pass
    info["IP"] = ", ".join(dict.fromkeys(ips)) or "-"
    info["MAC"] = ", ".join(dict.fromkeys(macs)) or "-"
    cpu = platform.processor()
    try:
        with open("/proc/cpuinfo") as f:
            cpu = next((l.split(":", 1)[1].strip() for l in f if l.startswith("model name")), cpu)
    except OSError:
        pass
    info["CPU"] = f"{cpu} ({os.cpu_count()} cores)"
    try:
        with open("/proc/meminfo") as f:
            info["RAM"] = f"{int(f.readline().split()[1]) / 1024 / 1024:.1f} GB"
    except (OSError, ValueError):
        info["RAM"] = "-"
    du = shutil.disk_usage("/")
    info["Disk (/)"] = f"{du.free / 1e9:.1f} GB free of {du.total / 1e9:.0f} GB"
    me = getpass.getuser()
    try:
        gecos = pwd.getpwnam(me).pw_gecos.split(",")[0]
    except KeyError:
        gecos = ""
    info["Logged-in user"] = f"{me} ({gecos})" if gecos and gecos != me else me
    info["Local users"] = str(len(local_users()))
    return info


def local_users():
    return sorted((p.pw_name, p.pw_gecos.split(",")[0] or p.pw_name) for p in pwd.getpwall()
                  if 1000 <= p.pw_uid < 60000 and not p.pw_shell.endswith(("nologin", "false")))


def local_groups():
    existing = {g.gr_name: g for g in grp.getgrall()}
    usernames = {p.pw_name for p in pwd.getpwall()}
    rows = [(n, d, n in existing) for n, d in ORG_GROUPS.items()]
    rows += [(n, d, True) for n, d in SYSTEM_GROUPS.items() if n in existing]
    depts = {d.lower() for d in DEPARTMENTS}
    for n, g in sorted(existing.items()):
        if 1000 <= g.gr_gid < 65000 and n not in usernames and n not in ORG_GROUPS and n not in depts:
            rows.append((n, f"Local group ({len(g.gr_mem)} members)", True))
    return rows


def read_db():
    if not os.path.exists(DB):
        return []
    with open(DB) as f:
        return list(csv.DictReader(f))


def taken_usernames():
    return {p.pw_name for p in pwd.getpwall()} | {r.get("username", "") for r in read_db()}


def write_record(rec):
    rows = read_db() + [rec]
    with open(DB, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    os.chmod(DB, 0o600)


def hash_password(pw):
    return subprocess.run(["openssl", "passwd", "-6", "-stdin"], input=pw,
                          capture_output=True, text=True, check=True).stdout.strip()


def generate_password(n=16):
    pools = [string.ascii_uppercase, string.ascii_lowercase, string.digits, "!@#$%^&*-_=+?"]
    chars = [secrets.choice(p) for p in pools] + [secrets.choice("".join(pools)) for _ in range(n - 4)]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


# ═════════════════════ privileged helper (via pkexec) ═════════════════════
def create_user_helper(path):
    with open(path) as f:
        d = json.load(f)
    for g in d["groups"]:
        try:
            grp.getgrnam(g)
        except KeyError:
            subprocess.run(["groupadd", g], check=True)
    cmd = ["useradd", "-m", "-s", "/bin/bash", "-c", d["gecos"], "-G", ",".join(d["groups"]),
           "-p", d["hash"]]
    if d.get("expire"):
        cmd += ["-e", d["expire"]]                                   # account expiry (contractors / interns)
    subprocess.run(cmd + [d["username"]], check=True)
    subprocess.run(["chage", "-d", "0", d["username"]], check=True)   # must change password at first login
    if d.get("ssh_key"):
        pw = pwd.getpwnam(d["username"])
        ssh_dir = os.path.join(pw.pw_dir, ".ssh")
        os.makedirs(ssh_dir, mode=0o700, exist_ok=True)
        ak = os.path.join(ssh_dir, "authorized_keys")
        with open(ak, "a") as f:
            f.write(d["ssh_key"].strip() + "\n")
        os.chmod(ak, 0o600)
        for p in (ssh_dir, ak):
            os.chown(p, pw.pw_uid, pw.pw_gid)
    with open(LOG, "a") as f:
        f.write(f"{datetime.datetime.now():%F %T} CREATED {d['username']} groups={','.join(d['groups'])} "
                f"expire={d.get('expire') or 'never'} ssh_key={'yes' if d.get('ssh_key') else 'no'} by={d['by']}\n")


if len(sys.argv) == 3 and sys.argv[1] == "--create-user":
    create_user_helper(sys.argv[2])
    sys.exit(0)


# ═════════════════════════════════ GUI ═════════════════════════════════
import gi  # noqa: E402
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, Gdk, GLib  # noqa: E402

G = "#76B900"          # NVIDIA green
G_HOVER = "#8BD400"
G_DARK = "#4E7A00"
CSS = f"""
window, .background, dialog, messagedialog .dialog-vbox {{ background-color: #0B0B0B; color: #EDEDED; }}
headerbar {{ background: #000000; border: none; border-bottom: 3px solid {G}; box-shadow: none; min-height: 46px; }}
headerbar .title {{ color: #FFFFFF; font-weight: 800; }}
headerbar .subtitle {{ color: {G}; }}
headerbar button {{ color: #DDDDDD; }}

notebook > header {{ background: #000000; border-bottom: 1px solid #222; }}
notebook > header tab {{ color: #9A9A9A; padding: 8px 18px; font-weight: bold; }}
notebook > header tab:checked {{ color: {G}; box-shadow: inset 0 -3px {G}; }}
notebook > stack {{ background: #0B0B0B; }}

.title      {{ font-size: 22px; font-weight: 800; color: #FFFFFF; }}
.subtitle   {{ color: #9A9A9A; }}
.section    {{ font-weight: 800; font-size: 12px; color: {G}; letter-spacing: 2px; margin-top: 14px;
               border-bottom: 1px solid #262626; padding-bottom: 3px; }}
.field-lbl  {{ color: #CFCFCF; }}
.error-text {{ color: #FF5A5A; font-size: 11px; }}
.ok-text    {{ color: {G}; font-size: 11px; }}
.hint       {{ color: #8A8A8A; font-size: 11px; }}
.badge-new  {{ color: #FFB020; font-size: 10px; }}

entry, combobox button, combobox entry {{ background: #161616; color: #FFFFFF; border: 1px solid #333333;
               border-radius: 4px; box-shadow: none; caret-color: {G}; }}
entry:focus, combobox entry:focus {{ border-color: {G}; box-shadow: 0 0 0 1px {G}; }}
entry.bad   {{ border-color: #FF5A5A; box-shadow: 0 0 0 1px #FF5A5A; }}
entry selection {{ background: {G}; color: #000; }}
entry:disabled {{ color: #8A8A8A; background: #111; }}
textview, textview text {{ background: #161616; color: #FFFFFF; caret-color: {G}; }}
.ssh-frame  {{ border: 1px solid #333; border-radius: 4px; }}
.ssh-frame.bad {{ border-color: #FF5A5A; }}

button {{ background: #1C1C1C; color: #EDEDED; border: 1px solid #333; border-radius: 4px; box-shadow: none; }}
button:hover {{ background: #262626; border-color: {G}; }}
button.suggested-action {{ background: {G}; color: #000000; font-weight: 800; border: none; padding: 6px 22px; }}
button.suggested-action:hover {{ background: {G_HOVER}; }}
button.suggested-action:active {{ background: {G_DARK}; }}

checkbutton check, radiobutton radio {{ background: #161616; border: 1px solid #444; color: #000; }}
checkbutton check:checked {{ background: {G}; border-color: {G}; }}
checkbutton:hover check {{ border-color: {G}; }}

levelbar block.filled {{ background: {G}; }}
levelbar block.filled.low {{ background: #FF5A5A; }}
levelbar block.filled.high {{ background: #FFB020; }}
levelbar block.empty {{ background: #222; }}
progressbar progress {{ background: {G}; border: none; }}
progressbar trough {{ background: #222; border: none; min-height: 6px; }}
progressbar text {{ color: #9A9A9A; }}

.info-card  {{ background: #121212; border: 1px solid #222; border-top: 3px solid {G}; padding: 16px; }}
.info-head  {{ font-weight: 800; color: #FFFFFF; letter-spacing: 1px; }}
.info-key   {{ font-weight: bold; color: {G}; }}
.bottom-bar {{ background: #000000; border-top: 1px solid #222; }}

treeview.view {{ background: #0F0F0F; color: #EDEDED; }}
treeview.view:selected {{ background: {G}; color: #000; }}
treeview.view header button {{ background: #000; color: {G}; font-weight: bold; border-color: #222; }}
popover, calendar {{ background: #141414; color: #EDEDED; }}
calendar:selected {{ background: {G}; color: #000; }}
menu, .menu, menuitem {{ background: #141414; color: #EDEDED; }}
menuitem:hover {{ background: {G}; color: #000; }}
scrollbar slider {{ background: #333; }}
scrollbar slider:hover {{ background: {G}; }}
""".encode()


def set_combo(combo, text):
    model = combo.get_model()
    for i, row in enumerate(model):
        if row[0] == text:
            combo.set_active(i)
            return


class OnboardingWindow(Gtk.Window):
    REQUIRED = ["first", "last", "phone", "username", "password", "confirm",
                "dept", "role", "emp_type", "manager", "start", "end"]

    def __init__(self):
        super().__init__(title="New Employee Onboarding")
        self.set_default_size(1120, 800)
        self.set_position(Gtk.WindowPosition.CENTER)
        self.sys = system_info()
        self.username_edited = False
        self.loading = False
        self.errors, self.rows = {}, {}
        self.draft_timer = None

        hb = Gtk.HeaderBar(show_close_button=True, title="EMPLOYEE ONBOARDING",
                           subtitle=f"{self.sys['Hostname']}  ·  {self.sys['OS']}")
        self.set_titlebar(hb)

        self.nb = Gtk.Notebook()
        self.add(self.nb)
        self.nb.append_page(self.build_form_page(), Gtk.Label(label="NEW EMPLOYEE"))
        self.nb.append_page(self.build_list_page(), Gtk.Label(label="REGISTERED EMPLOYEES"))
        self.connect("destroy", Gtk.main_quit)
        self.connect("key-press-event", self.on_key)
        self.connect("delete-event", lambda *_: self.save_draft() or False)
        self.update_progress()

    # ─────────────── form page ───────────────
    def build_form_page(self):
        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        body = Gtk.Box(spacing=24, margin=22)
        outer.pack_start(body, True, True, 0)

        scroll = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER)
        body.pack_start(scroll, True, True, 0)
        g = Gtk.Grid(column_spacing=12, row_spacing=6, margin_end=14)
        scroll.add(g)
        self.grid, self.row = g, 0

        t = Gtk.Label(label="Welcome aboard!", xalign=0)
        t.get_style_context().add_class("title")
        g.attach(t, 0, self.row, 3, 1); self.row += 1
        s = Gtk.Label(label="Fields marked * are required. Your progress is saved automatically.", xalign=0)
        s.get_style_context().add_class("subtitle")
        g.attach(s, 0, self.row, 3, 1); self.row += 1

        self.w = {}
        self.section("PERSONAL DETAILS")
        self.add_entry("first", "Legal first name *", "as on official documents")
        self.add_entry("last", "Legal last name *", "")
        self.add_entry("preferred", "Preferred name", "optional – what should we call you?")
        self.add_entry("phone", "Mobile phone *", "05XXXXXXXX")
        self.w["phone"].set_input_purpose(Gtk.InputPurpose.PHONE)

        self.section("ACCOUNT")
        self.add_entry("username", "Username *", "suggested automatically")
        self.add_entry("email", "Email", "")
        self.w["email"].set_sensitive(False)

        pw_box = Gtk.Box(spacing=6)
        self.w["password"] = self.make_password_entry("choose a strong password")
        gen = Gtk.Button(label="Generate")
        gen.set_tooltip_text("Generate a strong 16-character password and copy it to the clipboard")
        gen.connect("clicked", self.on_generate)
        pw_box.pack_start(self.w["password"], True, True, 0)
        pw_box.pack_start(gen, False, False, 0)
        self.add_widget("password", "Password *", pw_box)
        meter = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        self.strength = Gtk.LevelBar(min_value=0, max_value=6)
        self.strength.add_offset_value("low", 3); self.strength.add_offset_value("high", 5)
        self.strength.add_offset_value("full", 6)
        self.pw_rules = Gtk.Label(xalign=0)
        meter.pack_start(self.strength, False, False, 0)
        meter.pack_start(self.pw_rules, False, False, 0)
        self.grid.attach(meter, 1, self.row, 1, 1); self.row += 1
        self.w["confirm"] = self.make_password_entry("")
        self.add_widget("confirm", "Confirm password *", self.w["confirm"])

        self.section("POSITION")
        self.w["dept"] = self.combo(DEPARTMENTS)
        self.add_widget("dept", "Department *", self.w["dept"])
        self.w["role"] = Gtk.ComboBoxText()
        self.add_widget("role", "Role *", self.w["role"])
        self.w["emp_type"] = self.combo(EMP_TYPES)
        self.add_widget("emp_type", "Employment type *", self.w["emp_type"])
        self.w["manager"] = Gtk.ComboBoxText.new_with_entry()
        for u, name in local_users():
            self.w["manager"].append(u, f"{name} ({u})" if name != u else u)
        self.w["manager"].get_child().set_placeholder_text("pick a local user or type a name")
        self.add_widget("manager", "Direct manager *", self.w["manager"])
        self.w["start"] = self.date_entry(datetime.date.today().isoformat())
        self.add_widget("start", "Start date *", self.w["start"])
        self.w["end"] = self.date_entry("")
        self.w["end"].set_placeholder_text("YYYY-MM-DD – account expires on this date")
        self.add_widget("end", "Contract end date *", self.w["end"])

        self.section("ACCESS GROUPS  ·  READ FROM THIS COMPUTER")
        self.group_checks = {}
        gbox = Gtk.FlowBox(selection_mode=Gtk.SelectionMode.NONE, max_children_per_line=3,
                           column_spacing=10, row_spacing=4, homogeneous=True)
        for name, desc, exists in local_groups():
            cb = Gtk.CheckButton(active=name in DEFAULT_ON)
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
            box.pack_start(Gtk.Label(label=name, xalign=0), False, False, 0)
            d = Gtk.Label(label=desc + ("" if exists else "  • new"), xalign=0)
            d.get_style_context().add_class("hint" if exists else "badge-new")
            box.pack_start(d, False, False, 0)
            cb.add(box)
            cb.set_tooltip_text("Exists on this computer" if exists else "Will be created on this computer")
            cb.connect("toggled", self.changed)
            self.group_checks[name] = cb
            gbox.add(cb)
        self.grid.attach(gbox, 0, self.row, 3, 1); self.row += 1
        self.dept_group_lbl = Gtk.Label(xalign=0)
        self.dept_group_lbl.get_style_context().add_class("hint")
        self.grid.attach(self.dept_group_lbl, 0, self.row, 3, 1); self.row += 1

        self.section("EQUIPMENT")
        eq = Gtk.Box(spacing=18)
        self.equip_checks = {}
        for item in EQUIPMENT:
            cb = Gtk.CheckButton(label=item, active=item == "Laptop")
            cb.connect("toggled", self.changed)
            self.equip_checks[item] = cb
            eq.pack_start(cb, False, False, 0)
        self.grid.attach(eq, 0, self.row, 3, 1); self.row += 1

        self.section("SSH ACCESS  ·  OPTIONAL")
        self.ssh_view = Gtk.TextView(wrap_mode=Gtk.WrapMode.CHAR, top_margin=6, bottom_margin=6,
                                     left_margin=8, right_margin=8, monospace=True)
        self.ssh_frame = Gtk.ScrolledWindow(min_content_height=54)
        self.ssh_frame.add(self.ssh_view)
        self.ssh_frame.get_style_context().add_class("ssh-frame")
        self.ssh_view.get_buffer().connect("changed", self.changed)
        self.w["ssh"] = self.ssh_view
        self.add_widget("ssh", "SSH public key", self.ssh_frame)
        hint = Gtk.Label(label="Paste the content of ~/.ssh/id_ed25519.pub – installed into authorized_keys.",
                         xalign=0)
        hint.get_style_context().add_class("hint")
        self.grid.attach(hint, 1, self.row, 2, 1); self.row += 1

        self.section("OPTIONS")
        self.create_user_cb = Gtk.CheckButton(
            label="Also create a real Linux account on this computer (asks for admin password)")
        self.grid.attach(self.create_user_cb, 0, self.row, 3, 1); self.row += 1

        # right: computer info card
        card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        card.get_style_context().add_class("info-card")
        card.set_size_request(330, -1)
        hdr = Gtk.Label(label="THIS COMPUTER", xalign=0)
        hdr.get_style_context().add_class("info-head")
        card.pack_start(hdr, False, False, 2)
        note = Gtk.Label(label="Collected automatically and saved\nwith the employee record.", xalign=0)
        note.get_style_context().add_class("hint")
        card.pack_start(note, False, False, 0)
        ig = Gtk.Grid(column_spacing=12, row_spacing=7, margin_top=10)
        for i, (k, v) in enumerate(self.sys.items()):
            kl = Gtk.Label(label=k, xalign=0, yalign=0)
            kl.get_style_context().add_class("info-key")
            vl = Gtk.Label(label=v, xalign=0, selectable=True, wrap=True, max_width_chars=26)
            ig.attach(kl, 0, i, 1, 1); ig.attach(vl, 1, i, 1, 1)
        card.pack_start(ig, False, False, 0)
        tips = Gtk.Label(xalign=0, margin_top=18)
        tips.set_markup(f"<span foreground='{G}'><b>SHORTCUTS</b></span>\n"
                        "<small>Ctrl+Enter   Submit\nCtrl+S          Save draft\nCtrl+G          Generate password</small>")
        card.pack_end(tips, False, False, 0)
        body.pack_start(card, False, False, 0)

        # bottom bar
        bar = Gtk.Box(spacing=10, margin=0)
        bar.get_style_context().add_class("bottom-bar")
        inner = Gtk.Box(spacing=10, margin=12)
        bar.pack_start(inner, True, True, 0)
        left = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        self.progress = Gtk.ProgressBar(show_text=True)
        self.progress.set_size_request(300, -1)
        self.status = Gtk.Label(xalign=0)
        left.pack_start(self.progress, False, False, 0)
        left.pack_start(self.status, False, False, 0)
        inner.pack_start(left, False, False, 0)
        clear = Gtk.Button(label="Clear")
        clear.connect("clicked", lambda *_: self.reset_form())
        submit = Gtk.Button(label="SUBMIT")
        submit.get_style_context().add_class("suggested-action")
        submit.connect("clicked", self.on_submit)
        inner.pack_end(submit, False, False, 0)
        inner.pack_end(clear, False, False, 0)
        outer.pack_start(bar, False, False, 0)

        # live behaviour
        for k in ("first", "last"):
            self.w[k].connect("changed", self.suggest_username)
        self.w["username"].connect("changed", self.on_username_changed)
        self.w["password"].connect("changed", self.on_password_changed)
        self.w["confirm"].connect("changed", lambda *_: self.check_field("confirm"))
        self.w["dept"].connect("changed", self.on_dept_changed)
        self.w["emp_type"].connect("changed", self.on_type_changed)
        for k in ("first", "last", "preferred", "phone", "username", "password", "confirm", "start", "end"):
            self.w[k].connect("changed", self.changed)
        for k in ("role", "manager"):
            self.w[k].connect("changed", self.changed)
        for k in ("first", "last", "phone", "start", "end"):
            self.w[k].connect("focus-out-event", lambda wd, ev, k=k: self.check_field(k) or False)

        self.w["dept"].set_active(0)
        self.w["emp_type"].set_active(0)
        self.on_password_changed(self.w["password"])
        GLib.idle_add(self.offer_draft)
        return outer

    # ─────────────── builders ───────────────
    def section(self, text):
        l = Gtk.Label(label=text, xalign=0)
        l.get_style_context().add_class("section")
        self.grid.attach(l, 0, self.row, 3, 1); self.row += 1

    def combo(self, items):
        c = Gtk.ComboBoxText()
        for i in items:
            c.append_text(i)
        return c

    def make_password_entry(self, placeholder):
        e = Gtk.Entry(placeholder_text=placeholder, visibility=False, hexpand=True)
        e.set_input_purpose(Gtk.InputPurpose.PASSWORD)
        e.set_icon_from_icon_name(Gtk.EntryIconPosition.SECONDARY, "view-reveal-symbolic")
        e.set_icon_tooltip_text(Gtk.EntryIconPosition.SECONDARY, "Show / hide")
        e.connect("icon-press", lambda en, *_: en.set_visibility(not en.get_visibility()))
        return e

    def date_entry(self, text):
        e = Gtk.Entry(text=text)
        e.set_icon_from_icon_name(Gtk.EntryIconPosition.SECONDARY, "x-office-calendar-symbolic")
        e.connect("icon-press", self.open_calendar)
        return e

    def add_entry(self, key, label, placeholder):
        self.w[key] = Gtk.Entry(placeholder_text=placeholder, hexpand=True)
        self.add_widget(key, label, self.w[key])

    def add_widget(self, key, label, widget):
        lbl = Gtk.Label(label=label, xalign=1)
        lbl.get_style_context().add_class("field-lbl")
        self.grid.attach(lbl, 0, self.row, 1, 1)
        widget.set_hexpand(True)
        self.grid.attach(widget, 1, self.row, 1, 1)
        err = Gtk.Label(xalign=0, width_chars=30, wrap=True, max_width_chars=30)
        err.get_style_context().add_class("error-text")
        self.grid.attach(err, 2, self.row, 1, 1)
        self.errors[key] = err
        self.rows[key] = (lbl, widget, err)
        self.row += 1

    # ─────────────── helpers ───────────────
    def val(self, key):
        w = self.w[key]
        if key == "manager":
            return w.get_active_id() or w.get_child().get_text().strip()
        if isinstance(w, Gtk.ComboBoxText):
            return (w.get_active_text() or "").strip()
        if isinstance(w, Gtk.TextView):
            b = w.get_buffer()
            return b.get_text(b.get_start_iter(), b.get_end_iter(), False).strip()
        return w.get_text() if key in ("password", "confirm") else w.get_text().strip()

    def is_temp(self):
        return self.val("emp_type") in TEMP_TYPES

    def target(self, key):
        w = self.w[key]
        if key == "ssh":
            return self.ssh_frame
        return w.get_child() if isinstance(w, Gtk.ComboBoxText) and w.get_has_entry() else w

    def open_calendar(self, entry, *_):
        pop = Gtk.Popover(relative_to=entry)
        cal = Gtk.Calendar()
        try:
            d = datetime.date.fromisoformat(entry.get_text())
            cal.select_month(d.month - 1, d.year); cal.select_day(d.day)
        except ValueError:
            pass

        def picked(c):
            y, m, d = c.get_date()
            entry.set_text(f"{y:04d}-{m + 1:02d}-{d:02d}")
            pop.popdown()
        cal.connect("day-selected-double-click", picked)
        lbl = Gtk.Label(label="Double-click a day")
        lbl.get_style_context().add_class("hint")
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4, margin=6)
        box.pack_start(cal, False, False, 0); box.pack_start(lbl, False, False, 0)
        pop.add(box); box.show_all(); pop.popup()

    def suggest_username(self, *_):
        if self.username_edited or self.loading:
            return
        base = re.sub(r"[^a-z]", "", (self.val("first")[:1] + self.val("last")).lower())
        cand, n, taken = base, 1, taken_usernames()
        while cand in taken:
            n += 1; cand = f"{base}{n}"
        self._auto = True
        self.w["username"].set_text(cand)
        self._auto = False

    def on_username_changed(self, e):
        if not getattr(self, "_auto", False) and not self.loading:
            self.username_edited = bool(e.get_text())
        u = e.get_text().strip()
        self.w["email"].set_text(f"{u}@company.local" if u else "")
        self.check_field("username")

    def on_password_changed(self, e):
        p = e.get_text()
        passed = [bool(f(p)) for _, f in PW_RULES]
        self.strength.set_value(sum(passed) + (len(p) >= 14))
        self.pw_rules.set_markup("   ".join(
            f"<span foreground='{G if ok else '#6A6A6A'}' size='small'>{'✓' if ok else '○'} {name}</span>"
            for (name, _), ok in zip(PW_RULES, passed)))
        if self.val("confirm"):
            self.check_field("confirm")

    def on_generate(self, *_):
        pw = generate_password()
        for k in ("password", "confirm"):
            self.w[k].set_text(pw)
            self.w[k].set_visibility(True)
        Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).set_text(pw, -1)
        self.status.set_markup(f"<span foreground='{G}'>Strong password generated and copied to clipboard.</span>")

    def on_dept_changed(self, combo):
        dept = combo.get_active_text()
        self.w["role"].remove_all()
        for r in DEPARTMENTS.get(dept, []):
            self.w["role"].append_text(r)
        self.w["role"].set_active(0)
        g = (dept or "").lower()
        try:
            grp.getgrnam(g); state = "exists"
        except KeyError:
            state = "will be created"
        self.dept_group_lbl.set_text(f"Department group '{g}' is added automatically ({state} on this computer).")

    def on_type_changed(self, *_):
        show = self.is_temp()
        for wd in self.rows["end"]:
            wd.set_visible(show)
            wd.set_no_show_all(not show)
        if not show:
            self.w["end"].set_text("")
        self.update_progress()

    # ─────────────── validation ───────────────
    def rule(self, key):
        v = self.val(key)
        if key in ("first", "last"):
            return "" if re.fullmatch(r"[A-Za-z][A-Za-z' -]{1,29}", v) else "English letters only (2-30)"
        if key == "phone":
            return "" if re.fullmatch(r"05\d{8}", re.sub(r"[\s-]", "", v)) else "Format: 05XXXXXXXX"
        if key == "username":
            if not re.fullmatch(r"[a-z][a-z0-9_-]{2,31}", v):
                return "a-z, 0-9, _ - (3-32 chars)"
            return "Already exists on this computer" if v in taken_usernames() else ""
        if key == "password":
            if not all(f(v) for _, f in PW_RULES):
                return "Does not meet all requirements"
            u = self.val("username")
            return "Must not contain the username" if u and u in v.lower() else ""
        if key == "confirm":
            return "" if v and v == self.val("password") else "Passwords do not match"
        if key in ("dept", "role", "emp_type"):
            return "" if v else "Required"
        if key == "manager":
            return "" if len(v) >= 2 else "Required"
        if key == "start":
            try:
                datetime.date.fromisoformat(v); return ""
            except ValueError:
                return "Use YYYY-MM-DD"
        if key == "end":
            if not self.is_temp():
                return ""
            try:
                end = datetime.date.fromisoformat(v)
            except ValueError:
                return "Required for contractors / interns"
            try:
                if end <= datetime.date.fromisoformat(self.val("start")):
                    return "Must be after the start date"
            except ValueError:
                pass
            return ""
        if key == "ssh":
            return "" if not v or SSH_RE.match(v) else "Not a valid OpenSSH public key"
        return ""

    def check_field(self, key):
        msg = self.rule(key)
        lbl = self.errors[key]
        ctx = lbl.get_style_context()
        if key == "username" and not msg and self.val("username"):
            ctx.remove_class("error-text"); ctx.add_class("ok-text"); lbl.set_text("✓ available")
        else:
            ctx.remove_class("ok-text"); ctx.add_class("error-text"); lbl.set_text(msg)
        sc = self.target(key).get_style_context()
        (sc.add_class if msg else sc.remove_class)("bad")
        return not msg

    def update_progress(self):
        req = [k for k in self.REQUIRED if k != "end" or self.is_temp()]
        done = sum(1 for k in req if not self.rule(k))
        self.progress.set_fraction(done / len(req))
        self.progress.set_text(f"{done} / {len(req)} required fields complete")

    def changed(self, *_):
        if self.loading:
            return
        self.update_progress()
        if self.draft_timer:
            GLib.source_remove(self.draft_timer)
        self.draft_timer = GLib.timeout_add(1500, self.save_draft)

    # ─────────────── draft (save & resume) ───────────────
    def draft_data(self):
        d = {k: self.val(k) for k in ("first", "last", "preferred", "phone", "username", "dept", "role",
                                     "emp_type", "manager", "start", "end", "ssh")}
        d["groups"] = [n for n, cb in self.group_checks.items() if cb.get_active()]
        d["equipment"] = [n for n, cb in self.equip_checks.items() if cb.get_active()]
        d["username_edited"] = self.username_edited
        return d                                    # passwords are never written to disk

    def save_draft(self, *_):
        self.draft_timer = None
        d = self.draft_data()
        if any(d[k] for k in ("first", "last", "phone", "preferred")):
            with open(os.open(DRAFT, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
                json.dump(d, f)
            self.status.set_markup(f"<span foreground='#8A8A8A' size='small'>Draft saved "
                                   f"{datetime.datetime.now():%H:%M:%S}</span>")
        return False

    def offer_draft(self):
        if not os.path.exists(DRAFT):
            return False
        try:
            with open(DRAFT) as f:
                d = json.load(f)
        except (OSError, ValueError):
            return False
        name = f"{d.get('first', '')} {d.get('last', '')}".strip() or "unnamed"
        dlg = Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.QUESTION,
                                buttons=Gtk.ButtonsType.YES_NO, text="Resume unfinished form?")
        dlg.format_secondary_text(f"A saved draft was found for: {name}\n(passwords are never saved)")
        resume = dlg.run() == Gtk.ResponseType.YES
        dlg.destroy()
        if not resume:
            os.remove(DRAFT)
            return False
        self.loading = True
        for k in ("first", "last", "preferred", "phone", "username", "start", "end"):
            self.w[k].set_text(d.get(k, ""))
        for k in ("dept", "emp_type"):
            set_combo(self.w[k], d.get(k, ""))
        set_combo(self.w["role"], d.get("role", ""))
        if not self.w["manager"].set_active_id(d.get("manager") or None):
            self.w["manager"].get_child().set_text(d.get("manager", ""))
        self.ssh_view.get_buffer().set_text(d.get("ssh", ""))
        for n, cb in self.group_checks.items():
            cb.set_active(n in d.get("groups", []))
        for n, cb in self.equip_checks.items():
            cb.set_active(n in d.get("equipment", []))
        self.username_edited = d.get("username_edited", False)
        self.loading = False
        self.on_type_changed()
        self.update_progress()
        self.w["password"].grab_focus()
        return False

    def drop_draft(self):
        if os.path.exists(DRAFT):
            os.remove(DRAFT)

    # ─────────────── keyboard ───────────────
    def on_key(self, _, ev):
        if ev.state & Gdk.ModifierType.CONTROL_MASK:
            if ev.keyval in (Gdk.KEY_Return, Gdk.KEY_KP_Enter):
                self.on_submit(); return True
            if ev.keyval in (Gdk.KEY_s, Gdk.KEY_S):
                self.save_draft(); return True
            if ev.keyval in (Gdk.KEY_g, Gdk.KEY_G):
                self.on_generate(); return True
        return False

    # ─────────────── submit ───────────────
    def on_submit(self, *_):
        self.nb.set_current_page(0)
        keys = [k for k in self.REQUIRED + ["ssh"] if k != "end" or self.is_temp()]
        bad = [k for k in keys if not self.check_field(k)]
        self.update_progress()
        if bad:
            self.status.set_markup(f"<span foreground='#FF5A5A'><b>Please fix {len(bad)} field(s) "
                                   f"marked in red.</b></span>")
            self.target(bad[0]).grab_focus()
            return

        dept = self.val("dept")
        groups = list(dict.fromkeys([dept.lower()] + [n for n, cb in self.group_checks.items()
                                                      if cb.get_active()]))
        rec = {
            "created": datetime.datetime.now().strftime("%F %T"),
            "username": self.val("username"), "first": self.val("first"), "last": self.val("last"),
            "preferred": self.val("preferred"), "phone": re.sub(r"[\s-]", "", self.val("phone")),
            "email": self.val("email"), "dept": dept, "role": self.val("role"),
            "emp_type": self.val("emp_type"), "groups": ",".join(groups), "manager": self.val("manager"),
            "start": self.val("start"), "end": self.val("end"),
            "equipment": ", ".join(n for n, cb in self.equip_checks.items() if cb.get_active()),
            "ssh_key": self.val("ssh"),
            "hostname": self.sys["Hostname"], "ip": self.sys["IP"], "mac": self.sys["MAC"],
            "registered_by": getpass.getuser(), "linux_user": "no",
            "pw_hash": hash_password(self.w["password"].get_text()),
        }
        if not self.confirm_dialog(rec):
            return

        extra = ""
        if self.create_user_cb.get_active():
            ok, err = self.create_linux_user(rec, groups)
            rec["linux_user"] = "yes" if ok else "failed"
            extra = ("\n\n✔ Linux account created on this computer." if ok
                     else f"\n\n✘ Linux account was NOT created:\n{err}")
        write_record(rec)
        self.drop_draft()
        self.refresh_list()
        name = rec["preferred"] or rec["first"]
        steps = ["Your details were sent to IT for review with your manager ({}).".format(rec["manager"]),
                 "Your start date is {}.".format(rec["start"]),
                 "Log in as '{}' – you will be asked to set a new password.".format(rec["username"])
                 if rec["linux_user"] == "yes" else "IT will create your account before your first day.",
                 f"Equipment requested: {rec['equipment'] or 'none'}."]
        if rec["end"]:
            steps.append(f"Your account expires automatically on {rec['end']}.")
        self.message(Gtk.MessageType.INFO, f"Welcome to the team, {name}!",
                     "Your onboarding form was saved.\n\nWhat happens next:\n• " + "\n• ".join(steps) + extra)
        self.reset_form(ask=False)

    def confirm_dialog(self, r):
        dlg = Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.QUESTION,
                                buttons=Gtk.ButtonsType.OK_CANCEL, text="Confirm employee details")
        rows = [("Name", f"{r['first']} {r['last']}" + (f"  ({r['preferred']})" if r["preferred"] else "")),
                ("Phone", r["phone"]), ("Username", r["username"]), ("Email", r["email"]),
                ("Department", r["dept"]), ("Role", r["role"]), ("Type", r["emp_type"]),
                ("Manager", r["manager"]), ("Start date", r["start"])]
        if r["end"]:
            rows.append(("Contract end", r["end"]))
        rows += [("Groups", r["groups"].replace(",", ", ")), ("Equipment", r["equipment"] or "-"),
                 ("SSH key", "provided" if r["ssh_key"] else "-"), ("Computer", r["hostname"]),
                 ("Linux account", "will be created" if self.create_user_cb.get_active() else "no")]
        dlg.format_secondary_markup("\n".join(
            f"<span foreground='{G}'><b>{k}:</b></span>  {GLib.markup_escape_text(v)}" for k, v in rows))
        ok = dlg.run() == Gtk.ResponseType.OK
        dlg.destroy()
        return ok

    def create_linux_user(self, rec, groups):
        payload = {"username": rec["username"], "hash": rec["pw_hash"], "groups": groups,
                   "gecos": f"{rec['first']} {rec['last']},{rec['dept']},{rec['role']}",
                   "expire": rec["end"], "ssh_key": rec["ssh_key"], "by": getpass.getuser()}
        tmpdir = tempfile.mkdtemp()
        path = os.path.join(tmpdir, "user.json")
        try:
            with open(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
                json.dump(payload, f)
            cmd = [sys.executable, os.path.abspath(__file__), "--create-user", path]
            if os.geteuid() != 0:
                cmd = ["pkexec"] + cmd
            r = subprocess.run(cmd, capture_output=True, text=True)
            return r.returncode == 0, (r.stderr.strip() or "Authentication cancelled")[-300:]
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def message(self, kind, title, text):
        d = Gtk.MessageDialog(transient_for=self, modal=True, message_type=kind,
                              buttons=Gtk.ButtonsType.OK, text=title)
        d.format_secondary_text(text)
        d.run(); d.destroy()

    def reset_form(self, ask=True):
        if ask and any(self.draft_data()[k] for k in ("first", "last", "phone")):
            dlg = Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.WARNING,
                                    buttons=Gtk.ButtonsType.OK_CANCEL, text="Clear the whole form?")
            dlg.format_secondary_text("All entered data and the saved draft will be removed.")
            ok = dlg.run() == Gtk.ResponseType.OK
            dlg.destroy()
            if not ok:
                return
        self.loading = True
        for k in ("first", "last", "preferred", "phone", "username", "password", "confirm", "end"):
            self.w[k].set_text("")
        for k in ("password", "confirm"):
            self.w[k].set_visibility(False)
        self.username_edited = False
        self.w["manager"].set_active(-1); self.w["manager"].get_child().set_text("")
        self.w["start"].set_text(datetime.date.today().isoformat())
        self.w["dept"].set_active(0); self.w["emp_type"].set_active(0)
        self.ssh_view.get_buffer().set_text("")
        for n, cb in self.group_checks.items():
            cb.set_active(n in DEFAULT_ON)
        for n, cb in self.equip_checks.items():
            cb.set_active(n == "Laptop")
        self.create_user_cb.set_active(False)
        self.loading = False
        for k, lbl in self.errors.items():
            lbl.set_text("")
            self.target(k).get_style_context().remove_class("bad")
        self.drop_draft()
        self.status.set_text("")
        self.update_progress()
        self.w["first"].grab_focus()

    # ─────────────── employees list page ───────────────
    def build_list_page(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, margin=18)
        top = Gtk.Box(spacing=8)
        self.search = Gtk.SearchEntry(placeholder_text="Search by name, username, department, group…")
        self.search.connect("search-changed", lambda *_: self.filter.refilter())
        top.pack_start(self.search, True, True, 0)
        rb = Gtk.Button.new_from_icon_name("view-refresh-symbolic", Gtk.IconSize.BUTTON)
        rb.set_tooltip_text("Reload")
        rb.connect("clicked", lambda *_: self.refresh_list())
        top.pack_start(rb, False, False, 0)
        ob = Gtk.Button(label="Open folder")
        ob.connect("clicked", lambda *_: subprocess.Popen(["xdg-open", DIR]))
        top.pack_start(ob, False, False, 0)
        box.pack_start(top, False, False, 0)

        self.cols = [("Created", "created"), ("Username", "username"), ("First", "first"),
                     ("Last", "last"), ("Department", "dept"), ("Role", "role"), ("Type", "emp_type"),
                     ("Groups", "groups"), ("Manager", "manager"), ("Start", "start"), ("End", "end"),
                     ("Equipment", "equipment"), ("Computer", "hostname"), ("Linux user", "linux_user")]
        self.store = Gtk.ListStore(*[str] * len(self.cols))
        self.filter = self.store.filter_new()
        self.filter.set_visible_func(self.match_row)
        tv = Gtk.TreeView(model=Gtk.TreeModelSort(model=self.filter))
        for i, (title, _) in enumerate(self.cols):
            c = Gtk.TreeViewColumn(title, Gtk.CellRendererText(), text=i)
            c.set_sort_column_id(i); c.set_resizable(True)
            tv.append_column(c)
        sw = Gtk.ScrolledWindow(); sw.add(tv)
        box.pack_start(sw, True, True, 0)
        self.count_lbl = Gtk.Label(xalign=0)
        self.count_lbl.get_style_context().add_class("hint")
        box.pack_start(self.count_lbl, False, False, 0)
        self.refresh_list()
        return box

    def match_row(self, model, it, _):
        q = self.search.get_text().lower()
        return not q or any(q in (model[it][i] or "").lower() for i in range(len(self.cols)))

    def refresh_list(self):
        self.store.clear()
        rows = read_db()
        for r in rows:
            self.store.append([r.get(k, "") or "" for _, k in self.cols])
        self.count_lbl.set_text(f"{len(rows)} employee(s)  ·  stored in {DB}")


def main():
    Gtk.Settings.get_default().set_property("gtk-application-prefer-dark-theme", True)
    prov = Gtk.CssProvider()
    prov.load_from_data(CSS)
    Gtk.StyleContext.add_provider_for_screen(Gdk.Screen.get_default(), prov,
                                             Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
    win = OnboardingWindow()
    win.show_all()
    win.on_type_changed()
    Gtk.main()


if __name__ == "__main__":
    main()
