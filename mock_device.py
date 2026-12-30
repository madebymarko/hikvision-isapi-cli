#!/usr/bin/env python3
"""
Tiny mock of a Hikvision access control terminal's ISAPI, for testing hikcli.py
without hardware. Digest auth (MD5, qop=auth), user admin / password Test12345.

    python mock_device.py            # listens on 127.0.0.1:8099
    python hikcli.py 127.0.0.1 --port 8099 -u admin

Every request is logged to stderr; any write other than the remote door open is
rejected with 403 and logged as BLOCKED-WRITE so tests can prove the CLI never sends one.
"""
import datetime as dt
import hashlib
import json
import re
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USER, PASSWORD, REALM = "admin", "Test12345", "DS-K1T808MFWX-B"
NONCE = uuid.uuid4().hex
NS = 'xmlns="http://www.isapi.org/ver20/XMLSchema" version="2.0"'
FAILS = {"n": 0}
LOG = []

PERSONS = [{"employeeNo": f"{i:08d}" if i > 1 else "1", "name": n, "userType": "normal",
            "Valid": {"enable": True, "beginTime": "2026-01-01T00:00:00", "endTime": "2036-12-31T23:59:59"},
            "numOfCard": 1 if i % 3 else 0, "numOfFace": 1}
           for i, n in enumerate(["Mark", "Hwacha", "Chris", "Taku", "Morelet"] + [f"Staff {k}" for k in range(1, 41)], start=1)]
CARDS = [{"cardNo": str(4100000000 + i * 7919), "employeeNo": p["employeeNo"], "cardType": "normalCard"} for i, p in enumerate(PERSONS) if p["numOfCard"]]


def events_for(start, end):
    tz = start[19:] or "+02:00"
    day = start[:10]
    out, serial = [], 1000
    for i, p in enumerate(PERSONS[:12]):
        for hh, mm, minor in ((7, 20 + i, 75), (16, 35 + i % 20, 75 if i % 4 else 1)):
            serial += 1
            out.append({"major": 5, "minor": minor, "time": f"{day}T{hh:02d}:{mm:02d}:00{tz}", "cardNo": "", "name": p["name"],
                        "employeeNoString": p["employeeNo"], "serialNo": serial, "currentVerifyMode": "cardOrFace", "attendanceStatus": "undefined"})
    out.append({"major": 5, "minor": 76, "time": f"{day}T08:01:00{tz}", "name": "", "employeeNoString": "", "serialNo": serial + 1, "currentVerifyMode": "face"})
    out.append({"major": 5, "minor": 21, "time": f"{day}T12:00:00{tz}", "name": "", "employeeNoString": "", "serialNo": serial + 2})
    return sorted(out, key=lambda e: e["time"])


def xml(tag, inner):
    return f'<?xml version="1.0" encoding="UTF-8"?>\n<{tag} {NS}>{inner}</{tag}>'


GETS = {
    "/ISAPI/Security/userCheck": ("xml", xml("userCheck", "<statusValue>200</statusValue><statusString>OK</statusString><isDefaultPassword>false</isDefaultPassword><isRiskPassword>false</isRiskPassword><isActivated>true</isActivated>")),
    "/ISAPI/System/deviceInfo": ("xml", xml("DeviceInfo", "<deviceName>Main Entrance</deviceName><deviceID>88</deviceID><model>DS-K1T808MFWX-B</model><serialNumber>DS-K1T808MFWX-B20250101V0345FV2516770</serialNumber><macAddress>24:0f:9b:aa:bb:cc</macAddress><firmwareVersion>V3.4.5</firmwareVersion><firmwareReleasedDate>build 250310</firmwareReleasedDate><deviceType>ACS</deviceType>")),
    "/ISAPI/System/status": ("xml", xml("DeviceStatus", "<currentDeviceTime>2026-10-29T10:00:00+02:00</currentDeviceTime><deviceUpTime>864000</deviceUpTime><CPUList><CPU><cpuDescription>ARM</cpuDescription><cpuUtilization>12</cpuUtilization></CPU></CPUList><MemoryList><Memory><memoryDescription>DDR</memoryDescription><memoryUsage>48.5</memoryUsage><memoryAvailable>210.2</memoryAvailable></Memory></MemoryList>")),
    "/ISAPI/System/time": ("xml", xml("Time", "<timeMode>NTP</timeMode><localTime>2026-10-29T10:00:00+02:00</localTime><timeZone>CST-2:00:00</timeZone>")),
    "/ISAPI/System/Network/interfaces": ("xml", xml("NetworkInterfaceList", "<NetworkInterface><id>1</id><IPAddress><ipVersion>v4</ipVersion><addressingType>static</addressingType><ipAddress>192.168.10.21</ipAddress><subnetMask>255.255.255.0</subnetMask><DefaultGateway><ipAddress>192.168.10.1</ipAddress></DefaultGateway></IPAddress><Link><MACAddress>24:0f:9b:aa:bb:cc</MACAddress><speed>100</speed></Link></NetworkInterface>")),
    "/ISAPI/Security/users": ("xml", xml("UserList", "<User><id>1</id><userName>admin</userName><userLevel>Administrator</userLevel></User>")),
    "/ISAPI/System/capabilities": ("xml", xml("DeviceCap", "<isSupportAcsUpdate>true</isSupportAcsUpdate><isSupportSnapshot>true</isSupportSnapshot>")),
    "/ISAPI/AccessControl/capabilities": ("xml", xml("AccessControl", "<isSupportUserInfo>true</isSupportUserInfo><isSupportCardInfo>true</isSupportCardInfo><isSupportFDLib>true</isSupportFDLib><isSupportRemoteControlDoor>true</isSupportRemoteControlDoor><isSupportAcsEvent>true</isSupportAcsEvent>")),
    "/ISAPI/AccessControl/UserInfo/Count": ("json", {"UserInfoCount": {"userNumber": len(PERSONS)}}),
    "/ISAPI/AccessControl/CardInfo/Count": ("json", {"CardInfoCount": {"cardNumber": len(CARDS)}}),
    "/ISAPI/Intelligent/FDLib": ("json", {"FDLib": [{"FDID": "1", "faceLibType": "blackFD", "name": "Staff"}]}),
    "/ISAPI/AccessControl/AcsWorkStatus": ("json", {"AcsWorkStatus": {"doorLockStatus": [0], "doorStatus": [4], "magneticStatus": [0], "cardReaderOnlineStatus": [1], "netStatus": "connected"}}),
    "/ISAPI/AccessControl/attendanceStatusModeCfg": ("json", {"AttendanceStatusModeCfg": {"mode": "disable"}}),
    "/ISAPI/Event/notification/httpHosts": ("xml", xml("HttpHostNotificationList", "<HttpHostNotification><id>1</id><url>/</url><protocolType>HTTP</protocolType><ipAddress>0.0.0.0</ipAddress><portNo>80</portNo></HttpHostNotification>")),
}


def digest_ok(header, method, uri):
    if not header or not header.startswith("Digest "):
        return False
    f = {k.lower(): v.strip('"') for k, v in re.findall(r'(\w+)=("[^"]*"|[^,\s]+)', header[7:])}
    if f.get("username") != USER or f.get("nonce") != NONCE or f.get("uri") != uri:
        return False
    H = lambda s: hashlib.md5(s.encode()).hexdigest()  # noqa: E731
    ha1, ha2 = H(f"{USER}:{REALM}:{PASSWORD}"), H(f"{method}:{uri}")
    expect = H(f"{ha1}:{NONCE}:{f.get('nc')}:{f.get('cnonce')}:{f.get('qop')}:{ha2}")
    return f.get("response") == expect


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def send(self, code, kind, payload, extra=None):
        body = (json.dumps(payload) if kind == "json" else payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json" if kind == "json" else "application/xml")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def auth(self, method):
        self._raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)) if method != "GET" else b""
        if digest_ok(self.headers.get("Authorization"), method, self.path):
            FAILS["n"] = 0
            return True
        if self.headers.get("Authorization"):
            FAILS["n"] += 1
        left = max(0, 5 - FAILS["n"])
        locked = left == 0
        body = xml("userCheck", f"<statusValue>401</statusValue><statusString>Unauthorized</statusString><lockStatus>{'locked' if locked else 'unlock'}</lockStatus><unlockTime>{1800 if locked else 0}</unlockTime><retryLoginTime>{left}</retryLoginTime>")
        self.send(401, "xml", body, {"WWW-Authenticate": f'Digest qop="auth", realm="{REALM}", nonce="{NONCE}", stale="FALSE"'})
        return False

    def body_json(self):
        raw = getattr(self, "_raw", b"")
        try:
            return json.loads(raw or b"{}"), raw
        except ValueError:
            return None, raw

    def do_GET(self):
        if not self.auth("GET"):
            return
        LOG.append(("GET", self.path))
        bare = self.path.split("?")[0]
        if bare == "/ISAPI/Event/notification/alertStream":
            return self.stream()
        if bare in GETS:
            kind, payload = GETS[bare]
            return self.send(200, kind, payload)
        self.send(404, "xml", xml("ResponseStatus", f"<requestURL>{bare}</requestURL><statusCode>4</statusCode><statusString>Invalid Operation</statusString><subStatusCode>notSupport</subStatusCode>"))

    def do_POST(self):
        if not self.auth("POST"):
            return
        bare = self.path.split("?")[0]
        LOG.append(("POST", self.path))
        data, _ = self.body_json()
        if bare == "/ISAPI/AccessControl/UserInfo/Search":
            return self.page(data, "UserInfoSearchCond", "UserInfoSearch", "UserInfo", PERSONS)
        if bare == "/ISAPI/AccessControl/CardInfo/Search":
            return self.page(data, "CardInfoSearchCond", "CardInfoSearch", "CardInfo", CARDS)
        if bare == "/ISAPI/AccessControl/AcsEvent":
            cond = data.get("AcsEventCond", {})
            evs = events_for(cond.get("startTime", ""), cond.get("endTime", ""))
            if cond.get("employeeNoString"):
                evs = [e for e in evs if e.get("employeeNoString") == cond["employeeNoString"]]
            return self.page(data, "AcsEventCond", "AcsEvent", "InfoList", evs)
        if bare == "/ISAPI/AccessControl/AcsEventTotalNum":
            cond = data.get("AcsEventTotalNumCond", {})
            return self.send(200, "json", {"AcsEventTotalNum": {"totalNum": len(events_for(cond.get("startTime", ""), cond.get("endTime", "")))}})
        self.blocked("POST")

    def do_PUT(self):
        if not self.auth("PUT"):
            return
        LOG.append(("PUT", self.path))
        m = re.match(r"^/ISAPI/AccessControl/RemoteControl/door/(\d+)", self.path)
        data, raw = self.body_json()
        if m and ((data or {}).get("RemoteControlDoor", {}).get("cmd") == "open" or b"<cmd>open</cmd>" in raw):
            print(f"[mock] DOOR {m.group(1)} OPENED", file=sys.stderr, flush=True)
            return self.send(200, "json", {"statusCode": 1, "statusString": "OK", "subStatusCode": "ok"})
        self.blocked("PUT")

    def do_DELETE(self):
        self.blocked("DELETE")

    def blocked(self, method):
        print(f"[mock] BLOCKED-WRITE {method} {self.path}", file=sys.stderr, flush=True)
        self.send(403, "json", {"statusCode": 4, "statusString": "Invalid Operation", "subStatusCode": "notAllowedInMock"})

    def page(self, data, cond_key, result_key, item_key, items):
        cond = (data or {}).get(cond_key, {})
        pos, size = int(cond.get("searchResultPosition", 0)), min(int(cond.get("maxResults", 30)), 30)
        chunk = items[pos:pos + size]
        more = pos + len(chunk) < len(items)
        self.send(200, "json", {result_key: {"searchID": cond.get("searchID"), "responseStatusStrg": "MORE" if more else ("OK" if chunk else "NO MATCH"),
                                             "numOfMatches": len(chunk), "totalMatches": len(items), item_key: chunk}})

    def stream(self):
        boundary = "MIME_boundary"
        self.send_response(200)
        self.send_header("Content-Type", f"multipart/mixed; boundary={boundary}")
        self.send_header("Connection", "close")
        self.end_headers()
        now = dt.datetime.now().astimezone().isoformat(timespec="seconds")
        evs = [
            {"eventType": "heartBeat", "dateTime": now},
            {"eventType": "AccessControllerEvent", "dateTime": now, "AccessControllerEvent": {"majorEventType": 5, "subEventType": 75, "name": "Mark", "employeeNoString": "1"}},
            {"eventType": "AccessControllerEvent", "dateTime": now, "AccessControllerEvent": {"majorEventType": 5, "subEventType": 76}},
            {"eventType": "AccessControllerEvent", "dateTime": now, "AccessControllerEvent": {"majorEventType": 5, "subEventType": 1, "name": "Taku", "employeeNoString": "00000004"}},
        ]
        for ev in evs:
            body = json.dumps(ev, indent=2)
            part = f"--{boundary}\r\nContent-Type: application/json; charset=\"UTF-8\"\r\nContent-Length: {len(body)}\r\n\r\n{body}\r\n"
            self.wfile.write(part.encode())
            self.wfile.flush()
            time.sleep(0.3)
        self.close_connection = True


def main(port=8099):
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"[mock] Hikvision ISAPI mock on http://127.0.0.1:{port}  (admin / {PASSWORD})", file=sys.stderr, flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


def start_in_thread(port=8099):
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 8099)
