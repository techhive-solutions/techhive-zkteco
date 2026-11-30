# techhive-zkteco

A pure-Python client for ZKTeco and other ZK-protocol biometric attendance
devices (fingerprint, face and card time clocks). It talks the devices'
standalone "pull" protocol on port 4370, over TCP or UDP, and needs nothing
outside the Python standard library.

```bash
pip install techhive-zkteco
```

The import name is `th_zk`.

## Using Odoo? Skip the code

This client powers **ZKTeco Attendance Sync**, TechHive's app for Odoo. It
brings every punch from your ZKTeco devices into Odoo Attendances with no
code to write:

- **Every device, one timeline**: check in on one device and out on
  another, and get one attendance, not two.
- **Three pairing modes** per company: the device's own in/out state,
  alternate in and out, or first and last punch of the day.
- **Hand corrections stay**: once someone edits a device attendance, the
  sync never changes it again.
- **People mapped, nobody dropped**: device users are matched to employees,
  and punches from unmapped people wait for you to map them.
- **Enroll once, use everywhere**: copy users and fingerprint templates
  across devices, and remove leavers from every device on departure.
- **Offline alerts**, a time zone per device, a one-click clock sync, and a
  history of every sync.

Get it on the Odoo Apps store for
[Odoo 19.0](https://apps.odoo.com/apps/modules/19.0/th_biometric_attendance),
[18.0](https://apps.odoo.com/apps/modules/18.0/th_biometric_attendance),
[17.0](https://apps.odoo.com/apps/modules/17.0/th_biometric_attendance) or
[16.0](https://apps.odoo.com/apps/modules/16.0/th_biometric_attendance).
More on the app:
[github.com/techhive-solutions/zkteco-attendance-sync](https://github.com/techhive-solutions/zkteco-attendance-sync).

Built by [TechHive Solutions](https://techhivesolutions.com), Odoo developers
and integrators. Need ZKTeco devices connected to something else, or a custom
Odoo integration? [Get in touch](https://techhivesolutions.com).

## What it does

- **Session**: connect, with the numeric comm key (password) if the device
  has one set.
- **Attendance**: read and clear the attendance log, and receive punches in
  real time as people clock in (`live_capture`).
- **Users**: read, create, update and delete users.
- **Templates**: read, upload and delete fingerprint templates, and read,
  write and delete face templates.
- **Enrolment**: start fingerprint enrolment on the device for a user.
- **Clock**: read and set the device time, and daylight saving.
- **Device**: serial number, firmware, platform, capacity and record counts,
  options and network settings, operation logs, restart, power off, door
  unlock, voice test, enable/disable, and clearing individual tables.

User photos and file upload aren't implemented and raise
`ZKUnsupportedError`. No public description of those commands exists, and a
wrong file-write command can damage a device.

## Tested devices

Tested against a ZKTeco K40/ID (platform ZLM60_TFT, firmware Ver 6.60,
Sep 19 2019), reading 32,590 attendance records, uploading and deleting
users, and setting the clock. Other ZK-protocol devices that speak the pull
protocol should work. If yours doesn't, please open an issue with the model
and firmware version.

Push / ADMS / iclock devices (the ones that call out to a server over HTTP)
use a different protocol and aren't supported.

## Usage

```python
from datetime import datetime

from th_zk import ZkDriver, ZKError

with ZkDriver("192.0.2.10", port=4370, timeout=10, password=0) as device:
    info = device.info()
    print(info.serial, info.firmware, info.user_count, info.record_count)

    for user in device.get_users():
        print(user.uid, user.user_id, user.name)

    for record in device.get_attendance():
        # timestamp is naive, in the device's own clock and time zone
        print(record.user_id, record.timestamp, record.punch_type)

    device.set_time(datetime.now())
```

`ZkDriver(...)` takes:

| Argument    | Default | Meaning                                                    |
|-------------|---------|------------------------------------------------------------|
| `host`      |         | The device's IP address or host name                       |
| `port`      | `4370`  | The device's communication port                            |
| `timeout`   | `30`    | Socket timeout, in seconds                                 |
| `password`  | `0`     | The comm key set on the device (0 = none)                  |
| `protocol`  | `"tcp"` | `"tcp"` or `"udp"`                                         |
| `omit_ping` | `False` | Skip the TCP reachability check before connecting          |

Every failure raises a subclass of `ZKError`: `ZKNetworkError`,
`ZKTimeoutError`, `ZKAuthError` (wrong comm key), `ZKCommandError` (the device
refused a command), `ZKProtocolError` (a reply that couldn't be parsed),
`ZKUnsupportedError` (the firmware doesn't know the command) and
`ZKLogChangedError` (the log changed between counting and clearing it).

### Copying users and fingerprints between devices

```python
with ZkDriver("192.0.2.10") as source, ZkDriver("192.0.2.11") as target:
    fingers = source.get_templates()
    for user in source.get_users():
        target.set_user(user.uid, user.user_id, user.name, privilege=user.privilege)
        target.save_user_template(user, [f for f in fingers if f.uid == user.uid])
```

`save_user_template` re-stamps every finger with the target user's `uid`, so
templates read from one device land on the right user on another.

### Real-time punches

```python
with ZkDriver("192.0.2.10") as device:
    for record in device.live_capture(timeout=10):
        if record is None:  # no punch in the last 10 seconds
            if should_stop():
                break
            continue
        print(record.user_id, record.timestamp)
```

### Clearing the log safely

```python
with ZkDriver("192.0.2.10") as device:
    records = device.get_attendance()
    save(records)
    device.clear_attendance(expected_count=len(records))
```

With `expected_count`, the log is cleared only if it still holds that many
records; otherwise `ZKLogChangedError` is raised and nothing is lost.

## Testing without a device

`FakeDriver` has the same methods as `ZkDriver` and keeps the device in a
plain dict, so your own tests can run without a socket:

```python
from datetime import datetime

from th_zk import AttendanceRecord, FakeDriver, ZKNetworkError
from th_zk.fake import default_state

state = default_state()
state["attendance"].append(
    AttendanceRecord(uid=1, user_id="1001", timestamp=datetime(2026, 1, 5, 9, 0), status=1, punch=0)
)

with FakeDriver(state=state) as device:
    assert len(device.get_attendance()) == 1
    device.set_user(2, "1002", "Jane Doe")
assert state["users"][0].name == "Jane Doe"

# make an operation fail
offline = FakeDriver(fail_on={"connect": ZKNetworkError})
```

## Development

The tests are plain `unittest` and live next to the code, in
`src/th_zk/tests` (they aren't installed with the package):

```bash
cd src
python -m unittest discover -s th_zk/tests -t .
```

CI runs them on Python 3.7 to 3.15. The wheel installs on 3.7, but building
from the sdist needs Python 3.8 or later (the build backend's minimum).

## Releasing

1. Set `__version__` in `src/th_zk/__init__.py` and add the version to
   `CHANGELOG.md`.
2. Tag the commit `v<version>` and push the tag. The release workflow checks
   the tag against `__version__`, runs the tests, builds, and publishes to
   PyPI through trusted publishing.

## Licence

MIT. See [LICENSE](LICENSE).
