"""In-memory stand-in for ZkDriver. Same method signatures, so the Odoo
layer's tests can patch `th.attendance.device._driver()` to return a
FakeDriver and never touch a socket. Mutating calls mutate the shared
`state` dict so upload/delete/clear round-trip is observable in assertions.
"""

from datetime import datetime

from . import const
from .exceptions import (
    ZKAuthError,
    ZKLogChangedError,
    ZKNetworkError,
    ZKTimeoutError,
    ZKUnsupportedError,
)
from .parsers import DeviceInfo, DeviceUser, Finger


def default_state():
    return {
        "info": {
            "serial": "FAKE-0001",
            "firmware": "Ver 6.60",
            "platform": "FAKE-TFT",
            "record_capacity": 100000,
        },
        "users": [],
        "attendance": [],
        "templates": {},
        "time": None,
        "password": 0,
        "enabled": True,
        "options": {},
        "op_logs": [],
        "faces": {},
        "tz": {},
        # AttendanceRecords live_capture() hands out, oldest first
        "live_events": [],
        # template enroll_user() "captures", or None to time out
        "enroll_template": b"FAKE-TEMPLATE",
    }


class FakeDriver:
    def __init__(
        self,
        host=None,
        port=4370,
        timeout=30,
        password=0,
        protocol="tcp",
        omit_ping=False,
        state=None,
        fail_on=None,
    ):
        self.host = host
        self.port = port
        self.password = password
        self.protocol = protocol
        self.state = state if state is not None else default_state()
        self.fail_on = fail_on or {}
        self._connected = False

    def __enter__(self):
        return self.connect()

    def __exit__(self, exc_type, exc, tb):
        self.disconnect()

    def _maybe_fail(self, op):
        exc = self.fail_on.get(op)
        if exc:
            raise exc(f"FakeDriver: injected failure for {op!r}")

    def _require_connected(self):
        if not self._connected:
            raise ZKNetworkError("FakeDriver: not connected")

    # -- lifecycle ------------------------------------------------------

    def connect(self):
        self._maybe_fail("connect")
        if self.password and self.password != self.state.get("password", 0):
            raise ZKAuthError("FakeDriver: comm-key mismatch")
        self._connected = True
        return self

    def disconnect(self):
        self._connected = False

    def is_reachable(self):
        return "connect" not in self.fail_on

    def test_connection(self):
        self.connect()
        try:
            return self.info()
        finally:
            self.disconnect()

    # -- info / clock -----------------------------------------------------

    def info(self):
        self._require_connected()
        self._maybe_fail("info")
        info = self.state["info"]
        return DeviceInfo(
            serial=info.get("serial", ""),
            firmware=info.get("firmware", ""),
            platform=info.get("platform", ""),
            device_name=info.get("device_name", ""),
            user_count=len(self.state["users"]),
            record_count=len(self.state["attendance"]),
            record_capacity=info.get("record_capacity", 100000),
            fp_count=sum(len(v) for v in self.state["templates"].values()),
        )

    def get_time(self):
        self._require_connected()
        return self.state.get("time") or datetime.now()

    def set_time(self, dt):
        self._require_connected()
        self.state["time"] = dt

    def restart(self):
        self._require_connected()

    # -- attendance ---------------------------------------------------------

    def get_attendance(self):
        self._require_connected()
        self._maybe_fail("get_attendance")
        return list(self.state["attendance"])

    def clear_attendance(self, expected_count=None):
        self._require_connected()
        count = len(self.state["attendance"])
        if expected_count is not None and count != expected_count:
            raise ZKLogChangedError(expected_count, count)
        self.state["attendance"] = []
        return count

    # -- users ---------------------------------------------------------------

    def get_users(self):
        self._require_connected()
        self._maybe_fail("get_users")
        return list(self.state["users"])

    def set_user(self, uid, user_id, name, privilege=0, password="", group_id="", card=0):
        self._require_connected()
        users = self.state["users"]
        users[:] = [u for u in users if u.uid != uid]
        users.append(
            DeviceUser(
                uid=uid,
                user_id=str(user_id),
                name=name,
                privilege=privilege,
                password=password,
                group_id=group_id,
                card=card,
            )
        )

    def delete_user(self, user_id=None, uid=None):
        self._require_connected()
        users = self.state["users"]
        match = [
            u for u in users
            if (uid is not None and u.uid == uid)
            or (uid is None and u.user_id == str(user_id))
        ]
        if not match:
            return False
        users[:] = [u for u in users if u not in match]
        for user in match:
            self.state["templates"].pop(user.user_id, None)
            self.state["faces"].pop(user.uid, None)
        return True

    # -- biometrics -------------------------------------------------------

    def get_templates(self):
        self._require_connected()
        out = []
        for fingers in self.state["templates"].values():
            out.extend(fingers)
        return out

    def get_user_template(self, uid, finger):
        return [f for f in self.get_templates() if f.uid == uid and f.fid == finger]

    def save_user_template(self, user, fingers):
        self._require_connected()
        remapped = [
            Finger(uid=user.uid, fid=f.fid, valid=f.valid, template=f.template) for f in fingers
        ]
        existing = self.state["templates"].setdefault(user.user_id, [])
        incoming_fids = {f.fid for f in remapped}
        existing[:] = [f for f in existing if f.fid not in incoming_fids]
        existing.extend(remapped)

    def delete_user_template(self, uid, fid):
        self._require_connected()
        if fid == const.FACE_TEMPLATE_FID:
            self.state["faces"].pop(uid, None)
            return
        for fingers in self.state["templates"].values():
            fingers[:] = [f for f in fingers if not (f.uid == uid and f.fid == fid)]

    def get_user_face(self, uid):
        self._require_connected()
        return self.state["faces"].get(uid)

    def set_user_face(self, uid, template):
        self._require_connected()
        self.state["faces"][uid] = Finger(
            uid=uid, fid=const.FACE_TEMPLATE_FID, valid=True, template=template
        )

    def delete_user_face(self, uid):
        self.delete_user_template(uid, const.FACE_TEMPLATE_FID)

    def get_user_pic(self, user_id):
        raise ZKUnsupportedError("user photos are not supported by this driver")

    def set_user_pic(self, user_id, data):
        raise ZKUnsupportedError("user photos are not supported by this driver")

    def delete_user_pic(self, user_id):
        raise ZKUnsupportedError("user photos are not supported by this driver")

    def send_file(self, file_name, data):
        raise ZKUnsupportedError("file upload is not supported by this driver")

    # -- device control / options -------------------------------------------

    def enable_device(self):
        self._require_connected()
        self.state["enabled"] = True

    def disable_device(self, timeout=0):
        self._require_connected()
        self.state["enabled"] = False

    def refresh_data(self):
        self._require_connected()

    def free_data(self):
        self._require_connected()

    def poweroff(self):
        self._require_connected()

    def unlock(self, seconds=3):
        self._require_connected()
        self.state["unlocked_for"] = seconds

    def test_voice(self, index=0):
        self._require_connected()

    def get_state(self):
        self._require_connected()
        return 0

    def get_options(self, names):
        self._require_connected()
        info = self.state["info"]
        known = {
            const.OPT_SERIAL: info.get("serial", ""),
            const.OPT_PLATFORM: info.get("platform", ""),
            const.OPT_DEVICE_NAME: info.get("device_name", ""),
            **self.state["options"],
        }
        return {name: known[name] for name in names if name in known}

    def get_option(self, name, default=""):
        return self.get_options([name]).get(name, default)

    def set_option(self, name, value):
        self._require_connected()
        self.state["options"][name] = str(value)

    def get_firmware_version(self):
        return self.state["info"].get("firmware", "")

    def get_serialnumber(self):
        return self.get_option(const.OPT_SERIAL)

    def get_platform(self):
        return self.get_option(const.OPT_PLATFORM)

    def get_device_name(self):
        return self.get_option(const.OPT_DEVICE_NAME)

    def get_mac(self):
        return self.get_option(const.OPT_MAC)

    def get_fp_version(self):
        return self.get_option(const.OPT_FP_VERSION)

    def get_face_version(self):
        return self.get_option(const.OPT_FACE_VERSION)

    def get_face_fun_on(self):
        return self.get_option(const.OPT_FACE_FUN_ON) == "1"

    def get_extend_fmt(self):
        return self.get_option(const.OPT_EXTEND_FMT)

    def get_user_extend_fmt(self):
        return self.get_option(const.OPT_USER_EXTEND_FMT)

    def get_compat_old_firmware(self):
        return self.get_option(const.OPT_COMPAT_OLD_FIRMWARE)

    def get_pin_width(self):
        value = self.get_option(const.OPT_PIN_WIDTH)
        return int(value) if value.isdigit() else 0

    def get_network_params(self):
        return {
            "ip": self.get_option(const.OPT_IP),
            "mask": self.get_option(const.OPT_NETMASK),
            "gateway": self.get_option(const.OPT_GATEWAY),
        }

    def set_sdk_build_1(self):
        self.set_option(const.OPT_SDK_BUILD, 1)

    def get_dst(self):
        return {
            "enabled": self.get_option(const.OPT_DST_ON, "0") == "1",
            "start": self.get_option(const.OPT_DST_START),
            "end": self.get_option(const.OPT_DST_END),
        }

    def set_dst(self, enabled, start=None, end=None):
        self.set_option(const.OPT_DST_ON, 1 if enabled else 0)
        if start is not None:
            self.set_option(const.OPT_DST_START, start)
        if end is not None:
            self.set_option(const.OPT_DST_END, end)

    def get_tz_info(self, index):
        self._require_connected()
        return self.state["tz"].get(index, b"")

    def set_tz_info(self, index, data):
        self._require_connected()
        self.state["tz"][index] = bytes(data)

    def read_sizes(self):
        info = self.info()
        return {
            "user_count": info.user_count,
            "fp_count": info.fp_count,
            "record_count": info.record_count,
            "record_capacity": info.record_capacity,
            "face_count": len(self.state["faces"]),
        }

    # -- logs / bulk clears ---------------------------------------------------

    def get_op_logs(self):
        self._require_connected()
        return list(self.state["op_logs"])

    def clear_op_logs(self):
        self._require_connected()
        self.state["op_logs"] = []

    def clear_data(self, table=None):
        self._require_connected()
        if table in (None, const.FCT_USER):
            self.state["users"] = []
        if table in (None, const.FCT_FINGERTMP):
            self.state["templates"] = {}
            self.state["faces"] = {}
        if table in (None, const.FCT_ATTLOG):
            self.state["attendance"] = []
        if table in (None, const.FCT_OPLOG):
            self.state["op_logs"] = []

    def clear_users(self):
        self.clear_data(const.FCT_USER)

    def clear_templates(self):
        self.clear_data(const.FCT_FINGERTMP)

    def clear_admins(self):
        self._require_connected()
        for user in self.state["users"]:
            user.privilege = 0

    # -- capture ----------------------------------------------------------------

    def reg_event(self, flags):
        self._require_connected()

    def cancel_capture(self):
        self._require_connected()

    def verify_user(self):
        self._require_connected()

    def enroll_user(self, uid, fid=0, user_id=None, timeout=60):
        self._require_connected()
        template = self.state["enroll_template"]
        if template is None:
            raise ZKTimeoutError("FakeDriver: no finger enrolled before the timeout")
        user = next((u for u in self.state["users"] if u.uid == uid), None)
        key = user.user_id if user else str(user_id if user_id is not None else uid)
        finger = Finger(uid=uid, fid=fid, valid=True, template=template)
        fingers = self.state["templates"].setdefault(key, [])
        fingers[:] = [f for f in fingers if f.fid != fid] + [finger]
        return finger

    def live_capture(self, timeout=10):
        self._require_connected()
        while self.state["live_events"]:
            yield self.state["live_events"].pop(0)
        yield None
