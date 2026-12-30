#!/usr/bin/env python3
"""
Hikvision ISAPI CLI: read data from a Hikvision access control terminal.

Asks for the device IP, username and password, confirms the login
(GET /ISAPI/Security/userCheck + /ISAPI/System/deviceInfo), then offers a menu
of read-only commands. The ONLY write it can perform is a remote door open
(PUT /ISAPI/AccessControl/RemoteControl/door/<n>, cmd=open), and it asks you to
confirm first. A method allow-list in the client refuses anything else.

Standard library only (Python 3.8+). Digest auth (MD5 / SHA-256), Basic as fallback.

    python hikcli.py                      # prompts for everything
    python hikcli.py 192.168.1.64 -u admin
    python hikcli.py 192.168.1.64 --https --port 443
    HIK_PASSWORD=... python hikcli.py 192.168.1.64 -u admin   # non-interactive password
"""
import argparse
import datetime as dt
import getpass
import hashlib
import json
import os
import re
import socket
import ssl
import sys
import urllib.error
import urllib.request
import uuid
import xml.dom.minidom
import xml.etree.ElementTree as ET

# --------------------------------------------------------------------------------------
# Safety guard: what this tool is allowed to send
# --------------------------------------------------------------------------------------
# POST is only used for read-only searches (ISAPI uses POST bodies for search conditions).
READ_ONLY_POST = (
    "/ISAPI/AccessControl/UserInfo/Search",
    "/ISAPI/AccessControl/CardInfo/Search",
    "/ISAPI/AccessControl/AcsEvent",
    "/ISAPI/AccessControl/AcsEventTotalNum",
)
# The single write: remote door control, and only with cmd=open.
DOOR_PUT = re.compile(r"^/ISAPI/AccessControl/RemoteControl/door/\d{1,3}(\?format=json)?$")

# Access-control event minor codes (major 5), from the HCNetSDK MINOR_* definitions.
MINORS = {
    1: "Card OK", 9: "Card not registered", 38: "Fingerprint OK", 39: "Fingerprint mismatch",
    75: "Face OK", 76: "Face failed", 101: "Emp no + PIN OK", 102: "Emp no + PIN failed",
    21: "Door unlocked", 22: "Door locked", 23: "Exit button pressed", 24: "Exit button released",
    25: "Door opened", 26: "Door closed", 27: "Door opened abnormally", 28: "Door open too long",
}


class ISAPIError(Exception):
    pass


class Client:
    def __init__(self, host, user, password, https=False, port=None, verify_tls=False, timeout=15):
        scheme = "https" if https else "http"
        self.base = f"{scheme}://{host}" + (f":{port}" if port else "")
        self.user = user
        self.password = password
        self.timeout = timeout
        self.ctx = ssl.create_default_context()
        if not verify_tls:  # terminals ship with self-signed certificates
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE
        self._challenge = None
        self._basic = False
        self._nc = 0

    # ---- auth ---------------------------------------------------------------------------
    @staticmethod
    def _parse_challenge(header):
        _, _, rest = header.partition(" ")
        return {k.lower(): v.strip('"') for k, v in re.findall(r'(\w+)=("[^"]*"|[^,\s]+)', rest)}

    def _auth_header(self, method, uri):
        if self._basic:
            import base64
            return "Basic " + base64.b64encode(f"{self.user}:{self.password}".encode()).decode()
        c = self._challenge
        self._nc += 1
        algorithm = c.get("algorithm", "MD5")
        h = hashlib.sha256 if algorithm.upper().startswith("SHA-256") else hashlib.md5
        H = lambda s: h(s.encode()).hexdigest()  # noqa: E731
        cnonce, nc = uuid.uuid4().hex[:16], f"{self._nc:08x}"
        ha1 = H(f"{self.user}:{c['realm']}:{self.password}")
        if algorithm.upper().endswith("-SESS"):
            ha1 = H(f"{ha1}:{c['nonce']}:{cnonce}")
        ha2 = H(f"{method}:{uri}")
        qop = "auth" if "auth" in [q.strip() for q in c.get("qop", "").split(",")] else None
        response = H(f"{ha1}:{c['nonce']}:{nc}:{cnonce}:{qop}:{ha2}") if qop else H(f"{ha1}:{c['nonce']}:{ha2}")
        parts = [f'username="{self.user}"', f'realm="{c["realm"]}"', f'nonce="{c["nonce"]}"', f'uri="{uri}"',
                 f'response="{response}"', f"algorithm={algorithm}"]
        if "opaque" in c:
            parts.append(f'opaque="{c["opaque"]}"')
        if qop:
            parts += [f"qop={qop}", f"nc={nc}", f'cnonce="{cnonce}"']
        return "Digest " + ", ".join(parts)

    # ---- transport ----------------------------------------------------------------------
    def _guard(self, method, path):
        bare = path.split("?")[0]
        if method == "GET":
            return
        if method == "POST" and bare in READ_ONLY_POST:
            return
        if method == "PUT" and DOOR_PUT.match(path):
            return
        raise ISAPIError(f"Blocked: {method} {bare} is not allowed (this tool is read-only apart from remote door open).")

    def request(self, method, path, body=None, content_type=None, stream=False, timeout=None):
        self._guard(method, path)
        data = body.encode() if isinstance(body, str) else body
        for _ in range(2):
            headers = {"Accept": "*/*"}
            if content_type:
                headers["Content-Type"] = content_type
            sent_auth = bool(self._challenge or self._basic)
            if sent_auth:
                headers["Authorization"] = self._auth_header(method, path)
            req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
            try:
                resp = urllib.request.urlopen(req, timeout=timeout or self.timeout, context=self.ctx)
                if stream:
                    return resp
                return resp.status, resp.headers.get("Content-Type", ""), resp.read()
            except urllib.error.HTTPError as e:
                payload = e.read()
                e.close()
                if e.code == 401:
                    www = e.headers.get_all("WWW-Authenticate") or []
                    digest = next((w for w in www if w.lower().startswith("digest")), None)
                    if digest:
                        new = self._parse_challenge(digest)
                        # first contact, or an expired nonce: answer the challenge once.
                        # A plain 401 after sending credentials means they are wrong; don't
                        # retry (every failed attempt counts towards the device lockout).
                        if not sent_auth or new.get("stale", "").lower() == "true":
                            self._challenge, self._nc, self._basic = new, 0, False
                            continue
                    elif any(w.lower().startswith("basic") for w in www) and not sent_auth:
                        self._basic = True
                        continue
                return e.code, e.headers.get("Content-Type", ""), payload
            except (urllib.error.URLError, socket.timeout, ConnectionError) as e:
                reason = getattr(e, "reason", e)
                raise ISAPIError(f"Cannot reach {self.base}: {reason}") from None
        return 401, "", b""

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def post_json(self, path, obj):
        return self.request("POST", path, json.dumps(obj), "application/json")


# --------------------------------------------------------------------------------------
# Parsing / printing helpers
# --------------------------------------------------------------------------------------
def strip_ns(root):
    for el in root.iter():
        if "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    return root


def xml_fields(body):
    """Flat {tag: text} of an XML document (first occurrence wins)."""
    try:
        root = strip_ns(ET.fromstring(body))
    except ET.ParseError:
        return {}
    out = {}
    for el in root.iter():
        if el.text and el.text.strip() and el.tag not in out:
            out[el.tag] = el.text.strip()
    return out


def parse_body(ctype, body):
    text = body.decode("utf-8", "replace").strip()
    if "json" in ctype or text.startswith("{") or text.startswith("["):
        try:
            return "json", json.loads(text)
        except ValueError:
            pass
    if text.startswith("<"):
        return "xml", text
    return "text", text


def pretty(ctype, body):
    kind, val = parse_body(ctype, body)
    if kind == "json":
        return json.dumps(val, indent=2, ensure_ascii=False)
    if kind == "xml":
        try:
            s = xml.dom.minidom.parseString(val.encode()).toprettyxml(indent="  ")
            s = re.sub(r' xmlns="[^"]+"', "", s)
            return "\n".join(line for line in s.splitlines() if line.strip() and not line.startswith("<?xml"))
        except Exception:  # noqa: BLE001
            return val
    return val


def error_summary(status, ctype, body):
    kind, val = parse_body(ctype, body)
    if kind == "json" and isinstance(val, dict):
        return f"HTTP {status}: {val.get('statusString', '')} {val.get('subStatusCode', '')} {val.get('errorMsg', '')}".strip()
    if kind == "xml":
        f = xml_fields(val)
        return f"HTTP {status}: {f.get('statusString', '')} {f.get('subStatusCode', '')}".strip()
    return f"HTTP {status}"


def table(rows, cols):
    if not rows:
        print("  (no records)")
        return
    widths = [max(len(str(h)), *(len(str(r.get(k, ""))) for r in rows)) for k, h in cols]
    widths = [min(w, 40) for w in widths]
    line = lambda vals: "  " + "  ".join(str(v)[:w].ljust(w) for v, w in zip(vals, widths))  # noqa: E731
    print(line([h for _, h in cols]))
    print("  " + "  ".join("-" * w for w in widths))
    for r in rows:
        print(line([r.get(k, "") for k, _ in cols]))


def ask(prompt, default=None):
    suffix = f" [{default}]" if default not in (None, "") else ""
    val = input(f"{prompt}{suffix}: ").strip()
    return val if val else (default or "")


# --------------------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------------------
class App:
    def __init__(self, client):
        self.c = client
        self.last = None  # (path, ctype, body) for "save"

    def show(self, path, status, ctype, body, title=None):
        self.last = (path, ctype, body)
        if status >= 400:
            print(f"  ! {error_summary(status, ctype, body)}")
            if status == 404:
                print("    (this endpoint may not be supported by this model/firmware)")
            return False
        if title:
            print(f"  -- {title} --")
        print(pretty(ctype, body))
        return True

    def simple_get(self, path, title=None):
        status, ctype, body = self.c.get(path)
        return self.show(path, status, ctype, body, title)

    # ---- login ------------------------------------------------------------------------
    def login(self):
        status, ctype, body = self.c.get("/ISAPI/Security/userCheck")
        f = xml_fields(body) if body.strip().startswith(b"<") else {}
        if status == 401 or f.get("statusValue") == "401":
            if f.get("lockStatus") == "locked":
                raise ISAPIError(f"Account locked by the device. Try again in {f.get('unlockTime', '?')} s.")
            left = f.get("retryLoginTime")
            raise ISAPIError("Login failed: wrong username or password." + (f" {left} attempt(s) left before lockout." if left else ""))
        if status >= 400:
            raise ISAPIError(f"Login check failed: {error_summary(status, ctype, body)}")
        warnings = []
        if f.get("isDefaultPassword") == "true":
            warnings.append("the device is still using its default password")
        if f.get("isRiskPassword") == "true":
            warnings.append("the password is weak")
        status, ctype, body = self.c.get("/ISAPI/System/deviceInfo")
        info = xml_fields(body) if status < 400 else {}
        print("\n  Login OK")
        for key, label in [("deviceName", "Name"), ("model", "Model"), ("serialNumber", "Serial"), ("firmwareVersion", "Firmware"),
                           ("firmwareReleasedDate", "Released"), ("macAddress", "MAC"), ("deviceType", "Type")]:
            if info.get(key):
                print(f"  {label:<9} {info[key]}")
        for w in warnings:
            print(f"  ! Warning: {w}")
        return info

    # ---- access control -----------------------------------------------------------------
    def count(self, path, key):
        status, ctype, body = self.c.get(path)
        kind, val = parse_body(ctype, body)
        if status < 400 and kind == "json":
            n = val.get(key, {}).get("userNumber", val.get(key, {}).get("cardNumber", val.get(key, {}).get("number")))
            if n is not None:
                self.last = (path, ctype, body)
                print(f"  {n}")
                return
        self.show(path, status, ctype, body)

    def paged_search(self, path, cond_key, result_key, item_key, extra=None, limit=500, page=30):
        search_id = uuid.uuid4().hex[:16]  # short, constant for the whole search (some firmware limits its length)
        pos, items, raw = 0, [], None
        while len(items) < limit:
            cond = {"searchID": search_id, "searchResultPosition": pos, "maxResults": page, **(extra or {})}
            status, ctype, body = self.c.post_json(path + "?format=json", {cond_key: cond})
            if status >= 400:
                self.show(path, status, ctype, body)
                return None
            kind, val = parse_body(ctype, body)
            block = val.get(result_key, {}) if kind == "json" else {}
            raw = body
            got = block.get(item_key) or []
            items += got
            n = block.get("numOfMatches", len(got))
            if not n or block.get("responseStatusStrg") != "MORE":
                break
            pos += n
        self.last = (path, "application/json", json.dumps({item_key: items}, indent=2).encode() if raw else b"")
        return items[:limit]

    def persons(self):
        rows = self.paged_search("/ISAPI/AccessControl/UserInfo/Search", "UserInfoSearchCond", "UserInfoSearch", "UserInfo")
        if rows is None:
            return
        table([{
            "no": u.get("employeeNo", ""), "name": u.get("name", ""), "type": u.get("userType", ""),
            "valid": "yes" if (u.get("Valid") or {}).get("enable") else "no",
            "until": (u.get("Valid") or {}).get("endTime", ""), "cards": u.get("numOfCard", ""), "faces": u.get("numOfFace", ""),
        } for u in rows], [("no", "Emp no"), ("name", "Name"), ("type", "Type"), ("valid", "Valid"), ("until", "Valid until"), ("cards", "Cards"), ("faces", "Faces")])
        print(f"\n  {len(rows)} person(s)")

    def cards(self):
        rows = self.paged_search("/ISAPI/AccessControl/CardInfo/Search", "CardInfoSearchCond", "CardInfoSearch", "CardInfo")
        if rows is None:
            return
        table([{"card": c.get("cardNo", ""), "no": c.get("employeeNo", ""), "type": c.get("cardType", "")} for c in rows],
              [("card", "Card no"), ("no", "Emp no"), ("type", "Type")])
        print(f"\n  {len(rows)} card(s)")

    @staticmethod
    def _range():
        tz = dt.datetime.now().astimezone().strftime("%z")
        tz = f"{tz[:3]}:{tz[3:]}"
        day = ask("Date (YYYY-MM-DD)", dt.date.today().isoformat())
        to_day = ask("To date (YYYY-MM-DD)", day)
        dt.date.fromisoformat(day), dt.date.fromisoformat(to_day)  # validate
        return f"{day}T00:00:00{tz}", f"{to_day}T23:59:59{tz}"

    def events(self):
        try:
            start, end = self._range()
        except ValueError:
            print("  ! Dates must look like 2026-10-29")
            return
        emp = ask("Employee no (blank = everyone)")
        limit = int(ask("Max records", "200") or 200)
        cond = {"major": 5, "minor": 0, "startTime": start, "endTime": end}
        if emp:
            cond["employeeNoString"] = emp
        rows = self.paged_search("/ISAPI/AccessControl/AcsEvent", "AcsEventCond", "AcsEvent", "InfoList", cond, limit=limit)
        if rows is None:
            return
        table([{
            "time": (e.get("time", "") or "").replace("T", " ")[:19], "serial": e.get("serialNo", ""),
            "no": e.get("employeeNoString", ""), "name": e.get("name", ""),
            "event": MINORS.get(e.get("minor"), f"minor {e.get('minor')}"), "mode": e.get("currentVerifyMode", ""),
            "status": e.get("attendanceStatus", ""),
        } for e in rows], [("time", "Time"), ("serial", "Serial"), ("no", "Emp no"), ("name", "Name"), ("event", "Event"), ("mode", "Verify mode"), ("status", "Status key")])
        print(f"\n  {len(rows)} event(s) from {start} to {end}")

    def event_count(self):
        try:
            start, end = self._range()
        except ValueError:
            print("  ! Dates must look like 2026-10-29")
            return
        path = "/ISAPI/AccessControl/AcsEventTotalNum?format=json"
        status, ctype, body = self.c.post_json(path, {"AcsEventTotalNumCond": {"major": 5, "minor": 0, "startTime": start, "endTime": end}})
        kind, val = parse_body(ctype, body)
        if status < 400 and kind == "json" and "AcsEventTotalNum" in val:
            self.last = (path, ctype, body)
            print(f"  {val['AcsEventTotalNum'].get('totalNum')} access event(s)")
        else:
            self.show(path, status, ctype, body)

    # ---- live events ------------------------------------------------------------------
    def watch(self):
        print("  Listening for live events. Press Ctrl+C to stop.\n")
        try:
            resp = self.c.get("/ISAPI/Event/notification/alertStream", stream=True, timeout=120)
        except ISAPIError as e:
            print(f"  ! {e}")
            return
        if isinstance(resp, tuple):  # error response
            self.show("/ISAPI/Event/notification/alertStream", *resp)
            return
        buf, depth = [], 0
        try:
            while True:
                raw = resp.readline()
                if not raw:
                    print("  (stream closed by device)")
                    break
                line = raw.decode("utf-8", "replace")
                stripped = line.strip()
                if not buf and not (stripped.startswith("{") or stripped.startswith("<EventNotificationAlert")):
                    continue  # multipart boundary / part headers
                buf.append(line)
                if buf[0].lstrip().startswith("{"):
                    depth += line.count("{") - line.count("}")
                    if depth > 0:
                        continue
                    self._print_event("json", "".join(buf))
                elif "</EventNotificationAlert>" in line:
                    self._print_event("xml", "".join(buf))
                else:
                    continue
                buf, depth = [], 0
        except KeyboardInterrupt:
            print("\n  stopped")
        except (socket.timeout, TimeoutError):
            print("  (no data for 120 s, stopped)")
        finally:
            resp.close()

    @staticmethod
    def _print_event(kind, text):
        now = dt.datetime.now().strftime("%H:%M:%S")
        if kind == "json":
            try:
                ev = json.loads(text)
            except ValueError:
                return
            acs = ev.get("AccessControllerEvent") or {}
            et = ev.get("eventType", "?")
            if et == "heartBeat":
                return
            minor = acs.get("subEventType")
            label = MINORS.get(minor, f"minor {minor}") if acs else et
            who = acs.get("name") or acs.get("employeeNoString") or ""
            print(f"  {now}  {ev.get('dateTime', '')[:19]}  {label:<24} {who}")
        else:
            f = xml_fields(text)
            if f.get("eventType") in ("videoloss", "heartBeat") and f.get("eventState") == "inactive":
                return
            print(f"  {now}  {f.get('dateTime', '')[:19]}  {f.get('eventType', '?')} {f.get('eventDescription', '')}")

    # ---- the one write: remote door open -------------------------------------------------
    def open_door(self):
        door = ask("Door number", "1")
        if not door.isdigit():
            print("  ! Door number must be a number")
            return
        print(f"  This will physically unlock door {door} on the device.")
        if input("  Type OPEN to confirm: ").strip() != "OPEN":
            print("  cancelled")
            return
        path = f"/ISAPI/AccessControl/RemoteControl/door/{door}"
        status, ctype, body = self.c.request("PUT", path + "?format=json", json.dumps({"RemoteControlDoor": {"cmd": "open"}}), "application/json")
        if status >= 400:  # older firmware only takes the XML form; the failed request did not open the door
            status, ctype, body = self.c.request("PUT", path, "<RemoteControlDoor><cmd>open</cmd></RemoteControlDoor>", "application/xml")
        kind, val = parse_body(ctype, body)
        ok = status < 400 and (
            (kind == "json" and (val.get("statusCode") in (1, "1") or val.get("statusString") == "OK"))
            or (kind == "xml" and xml_fields(val).get("statusString") == "OK") or not body.strip())
        self.last = (path, ctype, body)
        print(f"  {'Door ' + door + ' open command accepted' if ok else '! ' + error_summary(status, ctype, body)}")

    # ---- misc ---------------------------------------------------------------------------
    def custom_get(self):
        path = ask("ISAPI path to GET (e.g. /ISAPI/System/deviceInfo)")
        if not path.startswith("/ISAPI/"):
            print("  ! Path must start with /ISAPI/")
            return
        self.simple_get(path)

    def save(self):
        if not self.last:
            print("  Nothing to save yet")
            return
        path, ctype, body = self.last
        ext = "json" if parse_body(ctype, body)[0] == "json" else "xml" if body.strip().startswith(b"<") else "txt"
        name = re.sub(r"[^A-Za-z0-9]+", "_", path.split("?")[0].replace("/ISAPI/", "")).strip("_")
        fname = ask("Save as", f"{name}_{dt.datetime.now():%Y%m%d_%H%M%S}.{ext}")
        with open(fname, "wb") as fh:
            fh.write(body)
        print(f"  saved {len(body)} bytes to {os.path.abspath(fname)}")


def menu(app):
    g = app.simple_get
    sections = [
        ("System & device", [
            ("1", "Device information", lambda: g("/ISAPI/System/deviceInfo")),
            ("2", "Device status (CPU, memory, uptime)", lambda: g("/ISAPI/System/status")),
            ("3", "Device time", lambda: g("/ISAPI/System/time")),
            ("4", "Network interfaces", lambda: g("/ISAPI/System/Network/interfaces")),
            ("5", "Device login accounts", lambda: g("/ISAPI/Security/users")),
            ("6", "System capabilities", lambda: g("/ISAPI/System/capabilities")),
        ]),
        ("Access control", [
            ("7", "Access control capabilities", lambda: g("/ISAPI/AccessControl/capabilities")),
            ("8", "Number of persons", lambda: app.count("/ISAPI/AccessControl/UserInfo/Count?format=json", "UserInfoCount")),
            ("9", "List persons", app.persons),
            ("10", "Number of cards", lambda: app.count("/ISAPI/AccessControl/CardInfo/Count?format=json", "CardInfoCount")),
            ("11", "List cards", app.cards),
            ("12", "Face libraries", lambda: g("/ISAPI/Intelligent/FDLib?format=json")),
            ("13", "Access events (check-ins) for a date range", app.events),
            ("14", "Number of access events", app.event_count),
            ("15", "Door / lock status", lambda: g("/ISAPI/AccessControl/AcsWorkStatus?format=json")),
            ("16", "Attendance status mode", lambda: g("/ISAPI/AccessControl/attendanceStatusModeCfg?format=json")),
        ]),
        ("Events", [
            ("17", "Event notification hosts (push targets)", lambda: g("/ISAPI/Event/notification/httpHosts")),
            ("18", "Watch live events (Ctrl+C to stop)", app.watch),
        ]),
        ("Remote door control", [
            ("19", "Open a door remotely  [the only write]", app.open_door),
        ]),
        ("Other", [
            ("20", "Custom GET of any /ISAPI path", app.custom_get),
            ("s", "Save the last response to a file", app.save),
            ("q", "Quit", None),
        ]),
    ]
    actions = {k: fn for _, items in sections for k, _, fn in items}

    def show_menu():
        print()
        for title, items in sections:
            print(f" {title}")
            for k, label, _ in items:
                print(f"   {k:>2}  {label}")

    show_menu()
    while True:
        choice = input("\nChoose a command (m = menu, q = quit): ").strip().lower()
        if choice in ("q", "quit", "exit"):
            return
        if choice in ("", "m", "menu", "?", "h", "help"):
            show_menu()
            continue
        fn = actions.get(choice)
        if not fn:
            print("  ! Unknown choice")
            continue
        print()
        try:
            fn()
        except ISAPIError as e:
            print(f"  ! {e}")
        except KeyboardInterrupt:
            print("\n  cancelled")


def main():
    ap = argparse.ArgumentParser(description="Read data from a Hikvision access control terminal over ISAPI.")
    ap.add_argument("host", nargs="?", help="device IP address or hostname")
    ap.add_argument("-u", "--user", help="username (default: admin)")
    ap.add_argument("--port", type=int, help="port (default 80, or 443 with --https)")
    ap.add_argument("--https", action="store_true", help="use HTTPS (self-signed certificates accepted)")
    ap.add_argument("--verify-tls", action="store_true", help="verify the HTTPS certificate")
    args = ap.parse_args()

    print("Hikvision ISAPI CLI: read-only, plus remote door open\n")
    try:
        host = args.host or ask("Device IP address")
        if not host:
            sys.exit("A device IP address is required.")
        user = args.user or ask("Username", "admin")
        env_password = os.environ.get("HIK_PASSWORD")
        for attempt in range(3):
            password = env_password or getpass.getpass("Password: ")
            client = Client(host, user, password, https=args.https, port=args.port, verify_tls=args.verify_tls)
            print(f"\nConnecting to {client.base} ...")
            app = App(client)
            try:
                app.login()
                break
            except ISAPIError as e:
                # stop on lockout, unreachable device, or a scripted password; otherwise let the user retry
                if env_password or attempt == 2 or "wrong username or password" not in str(e):
                    raise
                print(f"! {e}\n")
        menu(app)
    except ISAPIError as e:
        sys.exit(f"\n! {e}")
    except (KeyboardInterrupt, EOFError):
        print("\nbye")


if __name__ == "__main__":
    main()
