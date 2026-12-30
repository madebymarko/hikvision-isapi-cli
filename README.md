# Hikvision ISAPI CLI

A small Python command-line tool for reading data from a Hikvision access control terminal over ISAPI. It asks for the device IP, username and password, and confirms the login. It then shows a menu of commands: system and device information, access control data, live events and remote door open.

- **Read-only by design.** Every command is a `GET`, except the access-control searches. Those use `POST`, because ISAPI takes search conditions in the request body, but they only read.
- **One write:** the **remote door open** (`PUT /ISAPI/AccessControl/RemoteControl/door/<n>`, `cmd=open`), and only after you type `OPEN` to confirm.
- **Enforced in code.** A method allow-list in the HTTP client blocks every other write before it is sent, so the tool can't reboot, reset, add or delete anything.
- **No dependencies.** Python 3.8+ standard library only; Digest auth (MD5 / SHA-256), with Basic as a fallback.

## Run

```bash
python hikcli.py
```

It prompts for the IP address, username (default `admin`) and password. Options:

```bash
python hikcli.py 192.168.1.64 -u admin
python hikcli.py 192.168.1.64 --https            # self-signed certificate accepted
python hikcli.py 192.168.1.64 --https --verify-tls
python hikcli.py 192.168.1.64 --port 8080
```

You can set `HIK_PASSWORD` to skip the password prompt (for scripts).

### Login check
- The login is confirmed with `GET /ISAPI/Security/userCheck`, the documented login check in the ISAPI developer guide §15.7.48.
- The tool then shows name, model, serial, firmware and MAC from `GET /ISAPI/System/deviceInfo`. It warns if the device still uses its default password or a weak one.
- **A wrong password is never retried automatically.** Each failure counts towards the device lockout (typically 5 attempts, then 30 minutes). The tool shows the attempts left, and stops if the account is locked.

## Commands

| # | Command | Request |
|---|---|---|
| 1 | Device information | `GET /ISAPI/System/deviceInfo` |
| 2 | Device status (CPU, memory, uptime) | `GET /ISAPI/System/status` |
| 3 | Device time | `GET /ISAPI/System/time` |
| 4 | Network interfaces | `GET /ISAPI/System/Network/interfaces` |
| 5 | Device login accounts | `GET /ISAPI/Security/users` |
| 6 | System capabilities | `GET /ISAPI/System/capabilities` |
| 7 | Access control capabilities | `GET /ISAPI/AccessControl/capabilities` |
| 8 | Number of persons | `GET /ISAPI/AccessControl/UserInfo/Count?format=json` |
| 9 | List persons (paged) | `POST /ISAPI/AccessControl/UserInfo/Search?format=json` *(read)* |
| 10 | Number of cards | `GET /ISAPI/AccessControl/CardInfo/Count?format=json` |
| 11 | List cards (paged) | `POST /ISAPI/AccessControl/CardInfo/Search?format=json` *(read)* |
| 12 | Face libraries | `GET /ISAPI/Intelligent/FDLib?format=json` |
| 13 | Access events (check-ins) for a date range, optionally one employee | `POST /ISAPI/AccessControl/AcsEvent?format=json` *(read)* |
| 14 | Number of access events | `POST /ISAPI/AccessControl/AcsEventTotalNum?format=json` *(read)* |
| 15 | Door / lock status | `GET /ISAPI/AccessControl/AcsWorkStatus?format=json` |
| 16 | Attendance status mode | `GET /ISAPI/AccessControl/attendanceStatusModeCfg?format=json` |
| 17 | Event notification hosts | `GET /ISAPI/Event/notification/httpHosts` |
| 18 | Watch live events (Ctrl+C to stop) | `GET /ISAPI/Event/notification/alertStream` |
| 19 | **Open a door remotely** (confirm with `OPEN`) | `PUT /ISAPI/AccessControl/RemoteControl/door/<n>` |
| 20 | Custom GET of any `/ISAPI/...` path | `GET` only |
| s | Save the last response to a file | |

Notes:
- **Paged searches** use a constant short `searchID` and advance by `numOfMatches` while the device answers `MORE`.
- **Employee numbers** are shown as the device stores them, leading zeros included.
- **Events are decoded** with the HCNetSDK minor codes: 1 card, 9 unregistered card, 38/39 fingerprint, 75/76 face, 101 employee no + PIN, 21–28 door and lock states. The GitHub reference lists 38 as card and 113 as fingerprint; that is wrong.
- **Event search times** are sent with your computer's UTC offset (e.g. `2026-10-29T00:00:00+02:00`).
- **The door open** sends the JSON form first. If the device rejects it, it falls back to the XML form (`<RemoteControlDoor><cmd>open</cmd></RemoteControlDoor>`). A rejected request does not open the door, so it can't open twice.
- **Unsupported endpoints:** commands a model doesn't support show the device's error (e.g. `notSupport`) and are flagged as possibly unsupported.

Sources: the Hikvision *Intelligent Security API (General Application) Developer Guide*, used for the system, security and event endpoints, and [uchkunr/hikvision-best-practices](https://github.com/uchkunr/hikvision-best-practices) for the access control endpoints.

## Test without a device

`mock_device.py` is a small fake terminal: Digest auth, user `admin`, password `Test12345`. It rejects and logs any write other than the door open.

```bash
python mock_device.py              # terminal 1: listens on 127.0.0.1:8099
python hikcli.py 127.0.0.1 --port 8099
```

```bash
python -m unittest -v              # 12 tests: login, lockout counting, write guard, paging, events, door open, live stream, full session
```
