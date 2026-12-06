"""The C engine's host ABI from Python (``zbrt.h``, P4.3d).

The same shape as be-bc's ``zuspec.be.bc.interp.host`` (host ABI 2): a call
runs until it needs its host; on ``REQS`` the host takes each new
:class:`Request` (an API call: a memory access, a user import) with
:meth:`NativeCall.take`, answers it with :meth:`NativeCall.complete` (its
``req_id``) and runs the call on with :meth:`NativeCall.run`. The C engine
keeps one request outstanding (several at once: M14)::

    eng = Engine(lib, image)
    call = eng.call("entry", [arg])
    value = run_sync(call, memory, import_provider)

so a Python memory or import mock written for the Python VM answers the C
engine too. ``lib`` is the engine library (a ``ctypes.CDLL`` or its path),
built with :func:`zuspec.rt.eng.build.build_shared_lib`.

A call whose threads all wait on something only the host can change returns
WAIT on ``"EVENT"``; :meth:`NativeCall.notify` (an interrupt, started as the
handler :meth:`Engine.set_irq` names) lets it go on (P4.4e), as does a put on
a host-fed channel (``N_CHAN``, its EVENT row id; F5.5b). Not here yet:
constructing a root other than the image's own.
"""
from __future__ import annotations

import ctypes
import json
import struct
import weakref
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple, Union

#: run status (``zbrt_run``), as be-bc's host.py (2, the old IMPORT, is unused)
DONE, REQS, WAIT, STOP, ERROR = 0, 1, 3, 4, -1
STATUS_NAMES = {DONE: "DONE", REQS: "REQS", WAIT: "WAIT", STOP: "STOP",
                ERROR: "ERROR"}
#: request APIs and mem functions (``zbrt_req_t.api`` / ``fn``)
API_MEM, API_CONFIG, API_SEQ, API_USER = 0, 1, 2, 16
FN_READ, FN_WRITE = 0, 1
NO_EXECUTOR = 0xFFFFFFFF

ZBRT_OK, ZBRT_E_STATE = 0, -2
#: a linked handler's answer: it completes the request later (A6a2)
DEFER = object()
ZBRT_DEFER = 1
#: Engine.link: any API / any executor / no executor
API_ANY, CTX_ANY, CTX_NONE = -1, -1, -2
#: notify kinds (``zbrt_notify``), as be-bc's host.py
N_IRQ, N_CHAN = 1, 2
_ON = {1: "TIME", 2: "EVENT", 3: "REQS", 4: "TURN"}
_NONE32 = 0xFFFFFFFF


PEND_READY, PEND_REQS, PEND_TIME = 1, 2, 4


@dataclass
class Pending:
    """``Engine.pending``, as pyvm's ``CallTable.pending``: calls that can
    run now, requests outstanding (issued, not completed) and the earliest
    timer (engine ticks; None: none); ``flags`` is the ``PEND_*`` mask."""
    ready: int = 0
    reqs: int = 0
    next_time: Optional[int] = None
    flags: int = 0

    def __bool__(self) -> bool:
        return bool(self.flags)


class HostStateError(RuntimeError):
    """A call made in the wrong state (``ZBRT_E_STATE``)."""


class NativeError(RuntimeError):
    """An engine error; ``error`` is the ``zbrt_error`` JSON."""

    def __init__(self, error: dict):
        super().__init__(error.get("message", "engine error"))
        self.error = error


@dataclass
class Request:
    """What :meth:`NativeCall.run` returned (``status``; for WAIT, ``on`` and
    ``delay``), or a request :meth:`NativeCall.take` gave: the fields of
    be-bc's ``host.Request``."""
    status: int
    req_id: int = 0
    api: int = API_MEM
    fn: int = 0
    thread: int = 0
    executor: int = NO_EXECUTOR
    kind: str = ""
    addr: int = 0
    size: int = 0
    data: Optional[int] = None
    reg_id: Optional[int] = None
    src_ref: int = 0
    name: Optional[str] = None
    args: List[int] = field(default_factory=list)
    blocking: bool = False
    has_ret: bool = False
    nret: int = 0         # user API: values the answer holds (n: a struct's leaves)
    on: str = ""
    delay: int = 0
    error: Optional[dict] = None
    exc: Optional[BaseException] = None
    bound: bool = False   # user API: a call of an Engine.bind function (fn: its coroutine)
    stim_id: Optional[str] = None  # the action in flight that made the request

    @property
    def status_name(self) -> str:
        return STATUS_NAMES[self.status]

    @property
    def fn_id(self) -> int:
        return self.fn


class _Req(ctypes.Structure):
    """Mirror of ``zbrt_req_t``."""
    _fields_ = [
        ("status", ctypes.c_int32), ("req_id", ctypes.c_uint32),
        ("api", ctypes.c_uint32), ("fn", ctypes.c_uint32),
        ("thread", ctypes.c_uint32), ("executor", ctypes.c_uint32),
        ("kind", ctypes.c_uint32),
        ("addr", ctypes.c_uint64), ("size", ctypes.c_uint32),
        ("data", ctypes.c_uint64), ("reg_id", ctypes.c_uint32),
        ("src_ref", ctypes.c_uint32),
        ("name", ctypes.c_char_p), ("args", ctypes.POINTER(ctypes.c_uint8)),
        ("args_len", ctypes.c_size_t), ("blocking", ctypes.c_uint32),
        ("has_ret", ctypes.c_uint32), ("on", ctypes.c_uint32),
        ("delay", ctypes.c_uint64), ("bound", ctypes.c_uint32),
        ("nret", ctypes.c_uint32), ("stim_id", ctypes.c_char_p),
    ]


#: C ``zbrt_handler_f``: (ud, request, *ret) -> ZBRT_OK / ZBRT_DEFER / other
HANDLER_FN = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p,
                              ctypes.POINTER(_Req), ctypes.POINTER(ctypes.c_uint64))


class _Event(ctypes.Structure):
    _fields_ = [("sev", ctypes.c_int32), ("call_id", ctypes.c_uint32),
                ("entry", ctypes.c_char_p), ("comp_path", ctypes.c_char_p),
                ("error", ctypes.c_char_p)]


#: C ``zbrt_listener_f``: (ud, event)
LISTENER_FN = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.POINTER(_Event))
#: ``zbrt_done_f``: (ud, call, status) (A8a1)
DONE_FN = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int)

#: listener severities (``HostEvent.sev``)
SEV_ERROR, SEV_FATAL = 1, 2


@dataclass
class HostEvent:
    """What a listener hears (``Engine.add_listener``), as be-bc's
    ``HostEvent``: ``sev``, the message, the call (0: no one call's), its
    entry, the instance it ran in and the PSS location. ``error`` is the
    call's ERROR JSON."""
    sev: int
    msg: str
    call_id: int = 0
    entry: str = ""
    comp_path: str = ""
    file: Optional[str] = None
    line: Optional[int] = None
    col: Optional[int] = None
    src_ref: int = 0
    error: Optional[dict] = None

    @property
    def located(self) -> str:
        if self.file and self.line:
            return f"{self.file}:{self.line}: {self.msg}"
        return self.msg


#: C ``zbc_message_f``: (ctx, severity, level, text, len).
MSG_FN = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint64,
                          ctypes.c_char_p, ctypes.c_uint32)
IRQ_DONE_FN = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint64)

#: zbc_interp.h ``ZBC_MSG_SEV_*``: on_message's severity.
MSG_INFO, MSG_ERROR, MSG_FATAL, MSG_RUNTIME = range(4)

#: C ``zbc_ev_out_f``: (ctx, bytes, len), a binary trace's next bytes.
EV_OUT_FN = ctypes.CFUNCTYPE(None, ctypes.c_void_p,
                             ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t)


#: zbrt_dbg_stop's reasons and zbrt_dbg_resume's kinds (zbrt.h)
STOP_REASONS = {1: "pause", 2: "step", 3: "breakpoint", 4: "watch", 5: "error"}
RESUME, STEP_STMT, STEP_INTO, STEP_OUT = 0, 1, 2, 3


class _Stop(ctypes.Structure):
    """zbrt_stop_t (zbc_interp.h zbc_dbg_stop_t)."""
    _fields_ = [(n, ctypes.c_uint32) for n in
                ("reason", "thread_id", "frame_id", "coro", "pc", "src_ref",
                 "depth", "n_hits")] + [
        ("hits", ctypes.c_uint32 * 16), ("thread", ctypes.c_void_p),
        ("frame", ctypes.c_void_p), ("is_write", ctypes.c_uint32),
        ("size", ctypes.c_uint32), ("addr", ctypes.c_uint64),
        ("data", ctypes.c_uint64), ("status", ctypes.c_int32),
        ("op", ctypes.c_int32), ("message", ctypes.c_char_p)]


def _stop_detail(s) -> dict:
    """A stop's detail, as the debug stub's ``stopped`` event has it."""
    if s.reason == 4:
        return {"rw": "w" if s.is_write else "r", "width": 8 * s.size,
                "addr": s.addr, "data": s.data}
    if s.reason == 5:
        name = (s.message or b"error").decode()
        return {"error": f"{name} ({s.status})", "status": s.status,
                "halted_op": s.op}
    return {}


class _Watch(ctypes.Structure):
    """zbrt_watch_t (zbc_interp.h zbc_dbg_watch_t)."""
    _fields_ = [("id", ctypes.c_uint32), ("rw", ctypes.c_uint32),
                ("addr", ctypes.c_uint64), ("size", ctypes.c_uint64),
                ("has_value", ctypes.c_uint32), ("value", ctypes.c_uint64),
                ("mask", ctypes.c_uint64)]


#: zbrt_dbg_set_watches' rw (zbrt.h ZBRT_WATCH_*)
_WATCH_RW = {"r": 1, "w": 2, "rw": 3}


#: zbrt_frame_t's thread states (zbc_interp.h ZBC_DBG_RUNNING..WAITING)
THREAD_STATES = {0: "running", 1: "ready", 2: "waiting"}
#: zbc_interp.h ZBC_CALL_MAX_ARGS (a frame carries its nregs / nlocals)
_N_ARGS = 32


class _Frame(ctypes.Structure):
    """zbrt_frame_t (zbc_interp.h zbc_dbg_frame_t)."""
    _fields_ = [(n, ctypes.c_uint32) for n in
                ("id", "thread_id", "coro", "pc", "depth", "call_depth",
                 "state", "base")] + [
        ("regs", ctypes.POINTER(ctypes.c_uint64)),
        ("locals", ctypes.POINTER(ctypes.c_uint64)),
        ("args", ctypes.POINTER(ctypes.c_uint64)),
        ("frame", ctypes.c_void_p), ("thread", ctypes.c_void_p),
        ("nregs", ctypes.c_uint32), ("nlocals", ctypes.c_uint32)]

    def info(self) -> dict:
        return {"id": self.id, "thread": self.thread_id, "coro": self.coro,
                "pc": self.pc, "depth": self.depth, "call_depth": self.call_depth,
                "state": THREAD_STATES.get(self.state, str(self.state))}


def bind(lib) -> ctypes.CDLL:
    """Set the ``zbrt_*`` signatures on ``lib`` (a CDLL or a path)."""
    if not isinstance(lib, ctypes.CDLL):
        lib = ctypes.CDLL(str(lib))
    if getattr(lib, "_zbrt_bound", False):
        return lib
    vp, sz, u8p = ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p
    sigs = {
        "zbrt_abi_version": ([], ctypes.c_int),
        "zbrt_load": ([u8p, sz, ctypes.c_char_p], vp),
        "zbrt_construct": ([vp, ctypes.c_char_p, u8p, sz], ctypes.c_int),
        "zbrt_call_start": ([vp, ctypes.c_char_p, ctypes.c_char_p, u8p, sz,
                              ctypes.c_uint64], vp),
        "zbrt_call_start_obj": ([vp, ctypes.c_char_p, ctypes.c_char_p, u8p, sz,
                                  ctypes.c_uint64, vp, ctypes.c_uint32], vp),
        "zbrt_run": ([vp], ctypes.c_int),
        "zbrt_result": ([vp, vp, sz], sz),
        "zbrt_call_end": ([vp], None),
        "zbrt_call_inside": ([vp, vp, ctypes.c_uint32], ctypes.c_int),
        "zbrt_error": ([vp, vp], ctypes.c_char_p),
        "zbrt_free": ([vp], None),
        "zbrt_exec_id": ([vp, ctypes.c_char_p], ctypes.c_int),
        "zbrt_exec_path": ([vp, ctypes.c_uint32], ctypes.c_char_p),
        "zbrt_string": ([vp, ctypes.c_uint32], ctypes.c_char_p),
        "zbrt_root_candidate": ([vp, ctypes.c_uint32], ctypes.c_char_p),
        "zbrt_action_name": ([vp, ctypes.c_uint32], ctypes.c_char_p),
        "zbrt_action_field": ([vp, ctypes.c_char_p, ctypes.c_uint32], ctypes.c_char_p),
        "zbrt_instance_path": ([vp, ctypes.c_uint32], ctypes.c_char_p),
        "zbrt_instance_type": ([vp, ctypes.c_uint32], ctypes.c_char_p),
        "zbrt_set_host_apis": ([vp, ctypes.c_char_p], None),
        "zbrt_new_obj": ([vp, ctypes.c_char_p, ctypes.c_int64, ctypes.c_uint64],
                          ctypes.c_int),
        "zbrt_sub": ([vp, ctypes.c_int64, ctypes.c_char_p], ctypes.c_int),
        "zbrt_call_obj": ([vp, ctypes.c_int64, ctypes.c_char_p, u8p, sz], vp),
        "zbrt_release_obj": ([vp, ctypes.c_int64], ctypes.c_int),
        "zbrt_obj_field": ([vp, ctypes.c_int64, ctypes.c_char_p,
                             ctypes.POINTER(ctypes.c_uint64)], ctypes.c_int),
        "zbrt_pin": ([vp, ctypes.c_int64, ctypes.c_char_p, ctypes.c_char_p],
                     ctypes.c_int),
        "zbrt_api_hash": ([vp], ctypes.c_char_p),
        "zbrt_import_hash": ([vp], ctypes.c_char_p),
        "zbrt_import_sigs": ([vp], ctypes.c_char_p),
        "zbrt_entry_hash": ([vp, ctypes.c_char_p], ctypes.c_char_p),
        "zbrt_api_id": ([vp, ctypes.c_char_p], ctypes.c_int),
        "zbrt_api_check": ([vp, ctypes.c_char_p], ctypes.c_char_p),
        "zbrt_missing_links": ([vp, ctypes.c_char_p], ctypes.c_int),
        "zbrt_link": ([vp, ctypes.c_int64, ctypes.c_int64, HANDLER_FN, vp],
                      ctypes.c_int),
        "zbrt_add_listener": ([vp, LISTENER_FN, vp], ctypes.c_int),
        "zbrt_remove_listener": ([vp, LISTENER_FN, vp], ctypes.c_int),
        "zbrt_call_id": ([vp], ctypes.c_uint32),
        "zbrt_fail": ([vp, ctypes.c_uint32, ctypes.c_char_p], ctypes.c_int),
        "zbrt_fatal": ([vp], ctypes.c_char_p),
        "zbrt_fatal_error": ([vp], ctypes.c_char_p),
        "zbrt_done": ([vp], ctypes.c_int),
        "zbrt_end_status": ([vp], ctypes.c_int),
        "zbrt_on_done": ([vp, vp, vp], ctypes.c_int),
        "zbrt_set_clock": ([vp, ctypes.c_uint64], ctypes.c_int),
        "zbrt_pending": ([vp, ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32),
                          ctypes.POINTER(ctypes.c_int64)], ctypes.c_uint32),
        "zbrt_step": ([vp, ctypes.c_uint32], ctypes.c_int),
        "zbrt_deadlock": ([vp, ctypes.POINTER(vp), ctypes.c_uint32], ctypes.c_int),
        "zbrt_event_id": ([vp, ctypes.c_char_p], ctypes.c_int),
        "zbrt_time_exp": ([vp], ctypes.c_int),
        "zbrt_call_field": ([vp, ctypes.c_char_p, ctypes.POINTER(ctypes.c_uint64)],
                             ctypes.c_int),
        "zbrt_call_status": ([vp, ctypes.POINTER(ctypes.c_int),
                               ctypes.POINTER(ctypes.c_uint64)], ctypes.c_int),
        "zbrt_request": ([vp], ctypes.POINTER(_Req)),
        "zbrt_take": ([vp], ctypes.POINTER(_Req)),
        "zbrt_complete": ([vp, ctypes.c_uint32, u8p, sz], ctypes.c_int),
        "zbrt_comp_read": ([vp, vp, sz], sz),
        "zbrt_comp_write": ([vp, vp, sz], sz),
        "zbrt_reload": ([vp, u8p, sz, ctypes.c_uint32], ctypes.c_int),
        "zbrt_generation": ([vp], ctypes.c_uint64),
        "zbrt_progress": ([vp], ctypes.c_uint64),
        "zbrt_in_flight": ([vp, ctypes.c_char_p, ctypes.c_size_t], ctypes.c_size_t),
        "zbrt_report": ([vp, ctypes.c_char_p, ctypes.c_uint64, ctypes.c_char_p,
                         ctypes.c_char_p, ctypes.c_size_t], ctypes.c_int),
        "zbrt_bench_failed": ([vp], ctypes.c_long),
        "zbrt_set_events": ([vp, vp], None),
        "zbrt_set_message": ([vp, MSG_FN, vp], None),
        "zbrt_notify": ([vp, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint64],
                         ctypes.c_int),
        "zbrt_set_irq": ([vp, ctypes.c_char_p], ctypes.c_int),
        "zbrt_on_irq_done": ([vp, IRQ_DONE_FN, vp], None),
        "zbrt_bind": ([vp, ctypes.c_uint32, ctypes.c_int], ctypes.c_int),
        "zbrt_dbg_enable": ([vp, ctypes.c_int], ctypes.c_int),
        "zbrt_dbg_set_breaks": ([vp, vp, ctypes.c_uint32, vp], ctypes.c_int),
        "zbrt_dbg_pause": ([vp], ctypes.c_int),
        "zbrt_dbg_set_watches": ([vp, vp, ctypes.c_uint32], ctypes.c_int),
        "zbrt_dbg_set_stop_on": ([vp, ctypes.c_uint32], ctypes.c_int),
        "zbrt_dbg_resume": ([vp, ctypes.c_int], ctypes.c_int),
        "zbrt_dbg_stop": ([vp], ctypes.POINTER(_Stop)),
        "zbrt_dbg_threads": ([vp, vp, ctypes.c_uint32], ctypes.c_uint32),
        "zbrt_dbg_frames": ([vp, ctypes.c_uint32, vp, ctypes.c_uint32],
                             ctypes.c_uint32),
        "zbrt_dbg_frame": ([vp, ctypes.c_uint32, ctypes.POINTER(_Frame)],
                            ctypes.c_int),
        "zbrt_stub_new": ([vp], vp),
        "zbrt_stub_free": ([vp], None),
        "zbrt_stub_request": ([vp, ctypes.c_char_p], ctypes.c_char_p),
        "zbrt_stub_wait_attached": ([vp, ctypes.c_int], ctypes.c_int),
        "zbrt_stub_on_stop": ([vp, vp], ctypes.c_int),
        "zbrt_stub_exited": ([vp, ctypes.c_char_p, ctypes.c_char_p], None),
        "zbrt_stub_next_event": ([vp, ctypes.c_int], ctypes.c_char_p),
        "zbrt_stub_state": ([vp], ctypes.c_char_p),
        "zbrt_stub_set_backdoor": ([vp, PEEK_FN, vp], None),
        "zbc_ev_new": ([EV_OUT_FN, vp], vp),
        "zbc_ev_delete": ([vp], None),
        "zbc_ev_watch": ([vp, ctypes.c_uint32, ctypes.c_int32], None),
        "zbc_ev_header": ([vp, ctypes.POINTER(ctypes.c_char_p),
                           ctypes.POINTER(ctypes.c_char_p), ctypes.c_uint32],
                          ctypes.c_int),
    }
    for name, (args, res) in sigs.items():
        fn = getattr(lib, name)
        fn.argtypes, fn.restype = args, res
    lib._zbrt_bound = True
    return lib


def _error(lib, e, h) -> dict:
    raw = lib.zbrt_error(e, h)
    try:
        return json.loads(raw) if raw else {"message": "engine error"}
    except ValueError:
        return {"message": raw.decode(errors="replace")}


#: zbrt_peek_f: (ctx, addr, n, *out) -> 0 / non-zero
PEEK_FN = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_uint64,
                           ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint64))


class CStub:
    """The debug stub in C (zbrt_stub.c) on ``engine``: requests and events
    as dicts, NativeStub's interface. A successful ``attach`` starts the run
    thread: ``runs`` calls of the image's entry under :func:`run_sync` with
    ``memory`` and ``import_provider`` (``memory`` also serves
    ``backdoor_read``), stops going to ``zbrt_stub_on_stop``."""

    def __init__(self, engine: "Engine", memory=None, import_provider=None, runs: int = 1):
        import threading
        self.engine, self.lib = engine, engine.lib
        self._h = self.lib.zbrt_stub_new(engine._h)
        if not self._h:
            raise NativeError({"message": "zbrt_stub_new failed"})
        self.memory, self.import_provider, self.runs = memory, import_provider, runs
        self._thread: Optional["threading.Thread"] = None
        self.root_thread: Optional[int] = None
        self._peek = None
        if memory is not None:
            from .debug import backdoor_read

            def _peek(_ctx, addr, n, out):
                try:
                    out[0] = backdoor_read(memory, addr, n) & (2**64 - 1)
                    return 0
                except Exception:
                    return 1
            self._peek = PEEK_FN(_peek)
            self.lib.zbrt_stub_set_backdoor(self._h, self._peek, None)

    @property
    def state(self) -> str:
        return self.lib.zbrt_stub_state(self._h).decode()

    def request(self, msg: dict) -> dict:
        import json
        import threading
        start = (isinstance(msg, dict) and msg.get("cmd") == "attach"
                 and self._thread is None and self.state == "detached")
        if start:       # the run thread waits for the attach, then runs
            self._thread = threading.Thread(target=self._main, name="pssvm-cstub",
                                            daemon=True)
            self._thread.start()
        rep = json.loads(self.lib.zbrt_stub_request(
            self._h, json.dumps(msg, separators=(",", ":")).encode()))
        if start and rep.get("ok"):
            self.root_thread = self._root()
        return rep

    def _root(self):
        """The entry's thread (the only one at the entry stop), or None."""
        import json
        if self.state != "stopped":
            return None
        rep = json.loads(self.lib.zbrt_stub_request(self._h, b'{"cmd":"threads"}'))
        ts = rep.get("body", {}).get("threads", []) if rep.get("ok") else []
        return ts[0]["id"] if ts else None

    def next_event(self, timeout: Optional[float] = 5.0) -> Optional[dict]:
        import json
        ms = -1 if timeout is None else int(timeout * 1000)
        p = self.lib.zbrt_stub_next_event(self._h, ms)
        return None if p is None else json.loads(p)

    def join(self, timeout: Optional[float] = 5.0) -> None:
        if self._thread is not None:
            self._thread.join(timeout)

    def free(self) -> None:
        if self._h:
            self.join()
            self.lib.zbrt_stub_free(self._h)
            self._h = None

    def _on_stop(self, call) -> None:
        from .debug import Terminated
        if self.lib.zbrt_stub_on_stop(self._h, call._h) == 1:
            raise Terminated()

    def _main(self):
        from .debug import Terminated
        if self.lib.zbrt_stub_wait_attached(self._h, 10000) != 1:
            self._thread = None
            return
        status, message = "ok", None
        try:
            for _ in range(self.runs):
                run_sync(self.engine.call(), self.memory, self.import_provider,
                         on_stop=self._on_stop)
        except Terminated:
            status = "terminated"
        except Exception as e:
            err = getattr(e, "error", None)
            status = "error"
            message = err.get("message") if isinstance(err, dict) and err.get("message") \
                else f"{type(e).__name__}: {e}"
        self.lib.zbrt_stub_exited(self._h, status.encode(),
                                   message.encode() if message else None)


class Engine:
    """A loaded image (``zbrt_load``); its component tree is built at the
    first call and lives as long as the engine."""

    def __init__(self, lib: Union[ctypes.CDLL, str], image: bytes,
                 opts: Optional[str] = None):
        self.lib = bind(lib)
        self._image = bytes(image)    # the engine may keep pointers into it
        self._h = self.lib.zbrt_load(self._image, len(self._image),
                                      opts.encode() if opts else None)
        if not self._h:
            raise NativeError(_error(self.lib, None, None))
        self._sink = None
        self._out = None
        self._msg = None
        self._links = {}              # (api, ctx) -> HANDLER_FN, kept alive
        self._listeners = {}          # id(listener) -> LISTENER_FN, kept alive
        self._calls = weakref.WeakValueDictionary()   # id -> NativeCall (step)

    def trace(self, out: Callable[[bytes], None], mask: Optional[int] = None,
              header: Optional[Dict[str, str]] = None) -> None:
        """Write the debug events ``mask`` selects (all, by default) of
        every later call as a binary trace (be-bc ``trace/binary.py``),
        passing its bytes to ``out`` as they come; ``header``: the trace
        header's keys (string values: a test's name, the image's path)."""
        if not self._h:
            raise HostStateError("the engine is freed")
        if self._sink is not None:
            raise HostStateError("the engine already writes a trace")
        if mask is None:
            from zuspec.be.bc.trace.events import EV_ALL
            mask = EV_ALL

        @EV_OUT_FN
        def _out(_ctx, p, n):
            out(ctypes.string_at(p, n))

        self._out = _out              # keep the callback alive
        self._sink = self.lib.zbc_ev_new(_out, None)
        if not self._sink:
            raise NativeError({"message": "out of memory (event sink)"})
        self.lib.zbc_ev_watch(self._sink, mask & 0xFFFFFFFF, -1)
        if header:
            ks = sorted(header)
            keys = (ctypes.c_char_p * len(ks))(*(k.encode() for k in ks))
            vals = (ctypes.c_char_p * len(ks))(
                *(str(header[k]).encode() for k in ks))
            self.lib.zbc_ev_header(self._sink, keys, vals, len(ks))
        self.lib.zbrt_set_events(self._h, self._sink)

    def on_message(self, fn: Optional[Callable[[int, int, str], None]]) -> None:
        """Give ``fn(severity, level, text)`` the text of every later call's
        message(), print(), error() and fatal() as it is formatted (None:
        none); severity is a ``MSG_*``. message() comes only at or below the
        run's verbosity (``opts`` ``verbosity=N``; default 0, NONE)."""
        if not self._h:
            raise HostStateError("the engine is freed")
        if fn is None:
            self._msg = None
            self.lib.zbrt_set_message(self._h, MSG_FN(), None)
            return

        @MSG_FN
        def _msg(_ctx, sev, level, text, n):
            fn(sev, level, ctypes.string_at(text, n).decode(errors="replace"))

        self._msg = _msg              # keep the callback alive
        self.lib.zbrt_set_message(self._h, _msg, None)

    def call(self, entry: str = "", args: Sequence[int] = (),
             comp_path: str = "", seed: int = 0,
             obj_slots: int = 0) -> "NativeCall":
        """Start a call of ``entry`` (``""``: the image's entry coroutine)
        with u64 ``args``; ``obj_slots``: an action entry's object of that
        many fields, zeroed (``NativeCall.obj`` after the run)."""
        if not self._h:
            raise HostStateError("the engine is freed")
        a = b"".join(struct.pack("<Q", int(v) & (2**64 - 1)) for v in args)
        slots = (ctypes.c_uint64 * obj_slots)() if obj_slots else None
        h = self.lib.zbrt_call_start_obj(self._h, entry.encode(), comp_path.encode(),
                                          a, len(a), seed, slots, obj_slots)
        if not h:
            raise NativeError(_error(self.lib, self._h, None))
        call = NativeCall(self, h)
        call._slots = slots
        return call

    def set_irq(self, entry: Optional[str]) -> None:
        """The function entry an ``N_IRQ`` notification starts, in the root
        component (None: none)."""
        if not self._h:
            raise HostStateError("the engine is freed")
        if self.lib.zbrt_set_irq(self._h, (entry or "").encode()) != ZBRT_OK:
            raise NativeError(_error(self.lib, self._h, None))
        self._irq_on = bool(entry)

    def raise_irq(self, irq: int = 0) -> Optional["IrqCall"]:
        """``notify(N_IRQ, irq)``, and the handler call it starts at the
        next :meth:`NativeCall.run` (its ``on_done`` runs when the handler
        returns; pyvm ``HostCall``), or None with no :meth:`set_irq`
        handler (the run then ends in ERROR, as notify's does)."""
        if not getattr(self, "_irq_on", False):
            self.notify(N_IRQ, irq)
            return None
        if getattr(self, "_irq_cb", None) is None:
            self._irq_calls = {}

            @IRQ_DONE_FN
            def _done(_ud, line, seq):
                c = self._irq_calls.pop(seq, None)
                if c is not None:
                    c._ended()

            self._irq_cb = _done          # keep the callback alive
            self.lib.zbrt_on_irq_done(self._h, _done, None)
        self.notify(N_IRQ, irq)
        self._irq_sent = getattr(self, "_irq_sent", 0) + 1
        call = IrqCall(irq)
        self._irq_calls[self._irq_sent] = call
        return call

    def bind(self, coro: int, on: bool = True) -> None:
        """From the next call on, each CALL of coroutine ``coro`` is an
        user-API request with ``bound`` set (``fn``: ``coro``, ``args``: the
        call's), answered with the function's result in place of its body,
        as be-bc's ``VM.bind`` does; ``on=False`` unbinds it."""
        if not self._h:
            raise HostStateError("the engine is freed")
        if self.lib.zbrt_bind(self._h, int(coro), 1 if on else 0) != ZBRT_OK:
            raise NativeError(_error(self.lib, self._h, None))

    def notify(self, kind: int, id: int = 0, value: int = 0) -> None:
        """A host event; the next :meth:`NativeCall.run` of any call takes it."""
        if not self._h:
            raise HostStateError("the engine is freed")
        if self.lib.zbrt_notify(self._h, kind, id, value & (2**64 - 1)) != ZBRT_OK:
            raise HostStateError(_error(self.lib, self._h, None)
                                 .get("message", "zbrt_notify refused"))

    def stub(self, memory=None, import_provider=None, runs: int = 1) -> CStub:
        """A debug session on this engine served by the C stub (zbrt_stub.c)."""
        return CStub(self, memory, import_provider, runs)

    def dbg_enable(self, on: bool = True) -> None:
        """Debug stops (breakpoints, pause, steps) in later calls."""
        self.lib.zbrt_dbg_enable(self._h, 1 if on else 0)

    def dbg_set_breaks(self, breaks) -> List[bool]:
        """Replace the breakpoints with ``breaks``, (id, coro, pc) triples
        (pc in the coroutine); returns whether each names an instruction."""
        n = len(breaks)
        flat = (ctypes.c_uint32 * max(3 * n, 1))(*[v for b in breaks for v in b])
        ok = (ctypes.c_uint8 * max(n, 1))()
        if self.lib.zbrt_dbg_set_breaks(self._h, flat, n, ok) != ZBRT_OK:
            raise NativeError(_error(self.lib, self._h, None))
        return [bool(v) for v in ok[:n]]

    def dbg_set_watches(self, watches) -> List[bool]:
        """Replace the access watches with ``watches``, dicts as the debug
        stub's ``set_access_watch`` (id, addr, size, rw "r"/"w"/"rw",
        optional value and mask); returns whether each is valid (only those
        are set)."""
        ok, good = [], []
        for w in watches:
            rw = _WATCH_RW.get(w.get("rw", "rw"))
            v = (isinstance(w.get("id"), int) and isinstance(w.get("addr"), int)
                 and isinstance(w.get("size"), int) and w["size"] > 0 and rw)
            ok.append(bool(v))
            if v:
                value = w.get("value")
                good.append(_Watch(w["id"], rw, w["addr"], w["size"],
                                   value is not None, (value or 0) & (2**64 - 1),
                                   w.get("mask", 2**64 - 1) & (2**64 - 1)))
        arr = (_Watch * max(len(good), 1))(*good)
        if self.lib.zbrt_dbg_set_watches(self._h, arr, len(good)) != ZBRT_OK:
            raise NativeError(_error(self.lib, self._h, None))
        return ok

    def dbg_set_stop_on(self, kinds) -> List[str]:
        """Stop on these kinds (the C engine knows "error"); returns those set."""
        on = sorted(k for k in kinds if k == "error")
        self.lib.zbrt_dbg_set_stop_on(self._h, 1 if on else 0)
        return on

    def dbg_pause(self) -> None:
        """The next instruction of any thread stops (STOP, reason pause)."""
        self.lib.zbrt_dbg_pause(self._h)

    def comp_slots(self) -> List[int]:
        """The component object's slots (field i of the image's component
        tree), as left by the last call; [] before the first."""
        if not self._h:
            raise HostStateError("the engine is freed")
        n = self.lib.zbrt_comp_read(self._h, None, 0)
        buf = (ctypes.c_uint64 * max(n, 1))()
        self.lib.zbrt_comp_read(self._h, buf, n)
        return list(buf[:n])

    def exec_id(self, path: str) -> int:
        """The executor id (EXEC row) of the executor instance at ``path``,
        or -1 (F5.4a)."""
        return self.lib.zbrt_exec_id(self._h, path.encode()) if self._h else -1

    def event_id(self, path: str) -> int:
        """The event id (EVENT row; ``notify(N_CHAN, id, v)``) of the
        host-fed channel at ``path``, or -1 (F5.5a)."""
        return self.lib.zbrt_event_id(self._h, path.encode()) if self._h else -1

    def time_exp(self) -> int:
        """One WAIT TIME tick is ``10**time_exp`` s (IDENT; -12 default, F5.7)."""
        return self.lib.zbrt_time_exp(self._h) if self._h else -12

    def exec_path(self, id: int) -> str:
        """The path of executor ``id``; "" for none (F5.4a)."""
        if not self._h or id < 0:
            return ""
        p = self.lib.zbrt_exec_path(self._h, id)
        return p.decode() if p else ""

    def string(self, idx: int) -> Optional[str]:
        """The text of model string ``idx`` (an import's string argument
        arrives as this index); None out of range (F6.3a)."""
        if not self._h or idx < 0:
            return None
        p = self.lib.zbrt_string(self._h, idx)
        return p.decode() if p is not None else None

    def _catalog(self, fn: str, i: int) -> str:
        if not self._h or i < 0:
            return ""
        return getattr(self.lib, fn)(self._h, i).decode()

    def root_candidate(self, i: int) -> str:
        """Root candidate ``i`` of the image, by type; "" past the last (A2)."""
        return self._catalog("zbrt_root_candidate", i)

    def action_name(self, i: int) -> str:
        """Exported action ``i`` by qualified name, in name order; "" past
        the last (A2)."""
        return self._catalog("zbrt_action_name", i)

    def action_field(self, action: str, i: int) -> str:
        """Field ``i`` of exported action ``action`` an override can fix, as
        ``"<path> <type>"``; "" past the last. KeyError when ``action`` is
        not exported (A2)."""
        if not self._h:
            return ""
        p = self.lib.zbrt_action_field(self._h, action.encode(),
                                       i if i >= 0 else 0xFFFFFFFF)
        if p is None:
            raise KeyError(_error(self.lib, self._h, None).get("message", ""))
        return p.decode()

    def instance_path(self, i: int) -> str:
        """Component instance ``i``'s path, in pre-order (0 is the root,
        ""); "" past the last (A2)."""
        return self._catalog("zbrt_instance_path", i)

    def instance_type(self, i: int) -> str:
        """Component instance ``i``'s type; "" past the last (A2)."""
        return self._catalog("zbrt_instance_type", i)

    def _query(self, fn: str, *args: str) -> str:
        if not self._h:
            return ""
        return getattr(self.lib, fn)(self._h, *(a.encode() for a in args)).decode()

    def _obj_check(self, rc: int) -> int:
        if rc <= 0:
            raise NativeError(_error(self.lib, self._h, None))
        return rc

    def new_obj(self, type: str, parent: int = 0, seed: int = 0) -> int:
        """A new object handle (A3, be-bc ``Handles.new_obj``): ``parent``
        0 builds the root component ``type``'s tree; else an action object
        ``type`` under component handle ``parent``, seeded by ``seed``."""
        if not self._h:
            raise HostStateError("the engine is freed")
        return self._obj_check(self.lib.zbrt_new_obj(
            self._h, type.encode(), int(parent), int(seed) & (2**64 - 1)))

    def sub(self, parent: int, path: str) -> int:
        """The handle of component ``path`` under component handle ``parent`` (A3)."""
        if not self._h:
            raise HostStateError("the engine is freed")
        return self._obj_check(self.lib.zbrt_sub(self._h, int(parent), path.encode()))

    def call_obj(self, obj: int, method: str = "",
                 args: Sequence[int] = ()) -> "NativeCall":
        """Start a call on handle ``obj`` (A3): an action object traverses
        (``method`` "" or its type); a component calls function ``method``."""
        if not self._h:
            raise HostStateError("the engine is freed")
        a = b"".join(struct.pack("<Q", int(v) & (2**64 - 1)) for v in args)
        h = self.lib.zbrt_call_obj(self._h, int(obj), method.encode(), a, len(a))
        if not h:
            raise NativeError(_error(self.lib, self._h, None))
        return NativeCall(self, h)

    def release_obj(self, h: int) -> None:
        """Release handle ``h`` (A3); a root's release frees its tree."""
        if not self._h:
            raise HostStateError("the engine is freed")
        if self.lib.zbrt_release_obj(self._h, int(h)) != ZBRT_OK:
            raise NativeError(_error(self.lib, self._h, None))

    def obj_field(self, obj: int, name: str) -> int:
        """Field ``name`` of action object ``obj`` after its call (A3)."""
        if not self._h:
            raise HostStateError("the engine is freed")
        out = ctypes.c_uint64()
        if self.lib.zbrt_obj_field(self._h, int(obj), name.encode(),
                                   ctypes.byref(out)) != ZBRT_OK:
            raise NativeError(_error(self.lib, self._h, None))
        return out.value

    def pin(self, obj: int, path: str, value: str) -> None:
        """Fix field ``path`` of action object ``obj`` to the value text
        ``value`` names in its later calls (A4, ``Handles.pin``)."""
        if not self._h:
            raise HostStateError("the engine is freed")
        if self.lib.zbrt_pin(self._h, int(obj), path.encode(),
                             str(value).encode()) != ZBRT_OK:
            raise NativeError(_error(self.lib, self._h, None))

    def set_host_apis(self, names) -> None:
        """APIs whose imports the host serves itself (pssc's HOST_APIS):
        left out of import_hash/import_sigs (A2c)."""
        if self._h:
            self.lib.zbrt_set_host_apis(self._h, ",".join(names).encode())

    def api_hash(self) -> str:
        """The image's API hash as 16 hex digits; "" when unset (A2)."""
        return self._query("zbrt_api_hash")

    def import_hash(self) -> str:
        """The import API's hash; "" without import signatures (A2)."""
        return self._query("zbrt_import_hash")

    def import_sigs(self) -> str:
        """Each import as ``"<qname> <hash>"``, joined by ``;`` (A2)."""
        return self._query("zbrt_import_sigs")

    def entry_hash(self, sym: str) -> str:
        """Entry ``sym``'s signature hash; "" when there is none (A2)."""
        return self._query("zbrt_entry_hash", sym)

    def api_id(self, name: str) -> int:
        """API ``name``'s id; -1 for "*" or no such API (A2)."""
        return self.lib.zbrt_api_id(self._h, name.encode()) if self._h else -1

    def api_check(self, spec: str) -> str:
        """"" when the image has every function of ``spec`` as given, else
        what differs (A2)."""
        return self._query("zbrt_api_check", spec)

    def missing_links(self, linked: str = "") -> List[str]:
        """What a link check names, given the host's links ``linked``
        (``api:ctx;...``; -1 any API or context, -2 no executor): each
        API a reachable coroutine calls with no handler for every
        executor, as ``api: import, ...`` (A6; pyvm
        ``CallTable.missing_links``). NativeError on a bad list."""
        if not self._h:
            return []
        n = self.lib.zbrt_missing_links(self._h, linked.encode())
        if n < 0:
            raise NativeError(_error(self.lib, self._h, None))
        if n == 0:
            return []
        msg = _error(self.lib, self._h, None).get("message", "")
        return msg[len("no handler linked for "):].split("; ")

    def add_listener(self, listener) -> None:
        """``zbrt_add_listener``: ``listener.on_error(ev)`` hears each call
        that ends in ERROR (``HostEvent``), synchronously, from the run that
        ends it; ``listener.on_fatal(ev)`` a fatal (:meth:`fatal`). pyvm:
        ``CallTable.add_listener`` (A7)."""
        if not self._h:
            raise HostStateError("the engine is freed")

        def fn(_ud, p, listener=listener):
            q = p.contents
            err = {}
            if q.error:
                try:
                    err = json.loads(q.error)
                except ValueError:
                    err = {"message": q.error.decode(errors="replace")}
            ev = HostEvent(sev=q.sev, msg=err.get("message", ""), call_id=q.call_id,
                           entry=(q.entry or b"").decode(),
                           comp_path=(q.comp_path or b"").decode(),
                           file=err.get("file"), line=err.get("line"),
                           col=err.get("col"), src_ref=err.get("src_ref") or 0,
                           error=err)
            f = getattr(listener, "on_error" if q.sev == SEV_ERROR else "on_fatal", None)
            if f is not None:
                f(ev)
        fn = LISTENER_FN(fn)
        if self.lib.zbrt_add_listener(self._h, fn, None) != ZBRT_OK:
            raise NativeError({"message": "zbrt_add_listener refused"})
        self._listeners[id(listener)] = fn

    def fatal(self) -> Optional[str]:
        """``zbrt_fatal``: the message of the fatal error the engine stopped
        on, or None. Until :meth:`new_obj` builds a new tree, a call not yet
        run ends in ERROR "refused: the engine stopped on a fatal error: ..."
        (pyvm ``CallTable.fatal_exc``; A7a2)."""
        if not self._h:
            raise HostStateError("the engine is freed")
        m = self.lib.zbrt_fatal(self._h)
        return m.decode(errors="replace") if m else None

    def remove_listener(self, listener) -> None:
        fn = self._listeners.pop(id(listener), None)
        if fn is not None and self._h:
            self.lib.zbrt_remove_listener(self._h, fn, None)

    def link(self, api, handler, ctx: int = CTX_ANY) -> None:
        """``zbrt_link``: ``handler`` serves API ``api`` (id, name, or
        "*"/API_ANY) for executor ``ctx`` (an EXEC id; CTX_ANY all;
        CTX_NONE no executor). A non-blocking import of that API is
        then called synchronously, with no request (also while
        constructing): ``handler(Request)`` returns the value (a list
        for a struct's leaves), or DEFER, which fails the import. A
        blocking import is still a request. None unlinks. pyvm:
        ``CallTable.link`` (A6a2)."""
        if not self._h:
            raise HostStateError("the engine is freed")
        if isinstance(api, str) and api != "*":
            api = self.api_id(api)
            if api < 0:
                raise ValueError("no such API")
        elif isinstance(api, str):
            api = API_ANY
        fn = None
        if handler is not None:
            def fn(_ud, q, ret, handler=handler):
                try:
                    v = handler(NativeCall._request(None, q.contents))
                except Exception:
                    return -1
                if v is DEFER:
                    return ZBRT_DEFER
                vals = list(v) if isinstance(v, (list, tuple)) else [v or 0]
                for i, x in enumerate(vals[:max(1, q.contents.nret)]):
                    ret[i] = int(x) & (2**64 - 1)
                return ZBRT_OK
            fn = HANDLER_FN(fn)
        if self.lib.zbrt_link(self._h, api, ctx, fn, None) != ZBRT_OK:
            raise NativeError({"message": "zbrt_link refused"})
        if fn is None:
            self._links.pop((api, ctx), None)
        else:
            self._links[(api, ctx)] = fn

    def construct(self) -> None:
        """Build the component tree now (``zbrt_construct``) rather than at
        the first call. Construction must not need the host: a memory access
        or import there raises :class:`NativeError` (message
        ``construct-yield: ...``) and leaves no tree."""
        if not self._h:
            raise HostStateError("the engine is freed")
        if self.lib.zbrt_construct(self._h, None, None, 0) != ZBRT_OK:
            raise NativeError(_error(self.lib, self._h, None))

    def comp_write(self, slots: Sequence[int]) -> int:
        """Overwrite the constructed component object's first ``len(slots)``
        slots (``zbrt_comp_write``, for a reload's migration); returns the
        number written, 0 before construction. Call with no call live."""
        if not self._h:
            raise HostStateError("the engine is freed")
        buf = (ctypes.c_uint64 * max(len(slots), 1))(
            *[int(v) & (2**64 - 1) for v in slots])
        return self.lib.zbrt_comp_write(self._h, buf, len(slots))

    def reload(self, image: bytes, strict: bool = False) -> None:
        """Load ``image`` as the next generation in place, in C
        (``zbrt_reload``; call with no call live). A refusal raises
        :class:`NativeError` whose message starts with the reason (``api``,
        ``structure``, ``bus``, ``construct``) and leaves this generation."""
        if not self._h:
            raise HostStateError("the engine is freed")
        if self.lib.zbrt_reload(self._h, bytes(image), len(image), 1 if strict else 0) != ZBRT_OK:
            raise NativeError(_error(self.lib, self._h, None))

    @property
    def generation(self) -> int:
        """1 at load, one more for each :meth:`reload`."""
        return int(self.lib.zbrt_generation(self._h)) if self._h else 0

    def set_time(self, now: int) -> None:
        """``zbrt_set_clock``: the host's clock, in ticks, for every call; a
        call waiting on a timer due by ``now`` can run. Never backwards
        (:class:`HostStateError`, as pyvm ``CallTable.set_time``)."""
        if not self._h:
            raise HostStateError("the engine is freed")
        if self.lib.zbrt_set_clock(self._h, now) != ZBRT_OK:
            raise HostStateError(_error(self.lib, self._h, None)["message"])

    def pending(self) -> Pending:
        """``zbrt_pending``: what is left to do across every call."""
        if not self._h:
            raise HostStateError("the engine is freed")
        r, q, t = ctypes.c_uint32(), ctypes.c_uint32(), ctypes.c_int64()
        f = self.lib.zbrt_pending(self._h, ctypes.byref(r), ctypes.byref(q), ctypes.byref(t))
        return Pending(r.value, q.value, None if t.value < 0 else t.value, int(f))

    def step(self, budget: int = 0) -> int:
        """``zbrt_step``: run every call that can run, one slice each, in
        the order they were made, round after round until none can or
        ``budget`` slices ran (0: no limit); returns the slices run. A
        request with a linked handler (:meth:`link`) is answered at once
        (DEFER: the host completes it later); the rest wait for ``take``.
        pyvm: ``CallTable.step`` (A8a3)."""
        if not self._h:
            raise HostStateError("the engine is freed")
        n = self.lib.zbrt_step(self._h, budget)
        if n < 0:
            raise HostStateError(_error(self.lib, self._h, None)["message"])
        for c in list(self._calls.values()):
            c._sync()
        return n

    def deadlock(self, calls=None) -> None:
        """``zbrt_deadlock``: the host loop driving ``calls`` (None: every
        live call) has nothing left to do for them: a fatal naming what each
        waits on; the listeners hear it, every live call ends in ERROR with
        it, and with no listener it is raised. pyvm: ``run_calls`` (A8a4)."""
        if not self._h:
            raise HostStateError("the engine is freed")
        hs = [c._h for c in calls] if calls is not None else []
        arr = (ctypes.c_void_p * max(len(hs), 1))(*hs)
        self.lib.zbrt_deadlock(self._h, arr if calls is not None else None, len(hs))
        for c in list(self._calls.values()):
            c._sync()
        if not self._listeners:
            raise NativeError(json.loads(self.lib.zbrt_fatal_error(self._h).decode()))

    def progress(self) -> int:
        """A count that grows whenever a call makes progress (pyvm's
        ``VM.progress``); compare it for change only."""
        return int(self.lib.zbrt_progress(self._h)) if self._h else -1

    def in_flight(self) -> List[str]:
        """The stimulus ids of the action runs in flight, oldest first
        (pyvm ``VM.in_flight``)."""
        if not self._h:
            return []
        n = int(self.lib.zbrt_in_flight(self._h, None, 0))
        buf = ctypes.create_string_buffer(n + 1)
        self.lib.zbrt_in_flight(self._h, buf, n + 1)
        return json.loads(buf.value.decode())

    def report(self, kind: str, t_fs: int, js: str) -> Tuple[int, str]:
        """A bench report (pyvm ``VM.bench_report`` through the shim's
        ``report``): 1 (fails the test) and its attribution line, 0
        (recorded), -1 (not a JSON object)."""
        if not self._h:
            return -1, ""
        line = ctypes.create_string_buffer(2048)
        r = int(self.lib.zbrt_report(self._h, kind.encode(), t_fs, js.encode(),
                                     line, len(line)))
        return r, line.value.decode()

    def bench_failed(self) -> int:
        """Bench reports so far that fail a test."""
        return int(self.lib.zbrt_bench_failed(self._h)) if self._h else 0

    def free(self) -> None:
        if self._h:
            self.lib.zbrt_free(self._h)
            self._h = None
        if self._sink is not None:
            self.lib.zbc_ev_delete(self._sink)
            self._sink = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.free()


class IrqCall:
    """The interrupt handler call :meth:`Engine.raise_irq` starts: ``done``
    once it returned, ``on_done(fn)`` runs ``fn(call, request)`` then (at
    once if it has), as pyvm's ``HostCall.on_done``. A handler that fails
    ends its whole call in ERROR, so only DONE is reported here."""

    def __init__(self, irq: int):
        self.irq = irq
        self.done = False
        self._fns: List[Callable] = []

    def on_done(self, fn: Callable) -> None:
        if self.done:
            fn(self, Request(DONE))
        else:
            self._fns.append(fn)

    def _ended(self) -> None:
        self.done = True
        fns, self._fns = self._fns, []
        for fn in fns:
            fn(self, Request(DONE))


class NativeCall:
    """One call on the C engine, with be-bc's ``HostCall`` interface."""

    def __init__(self, engine: Engine, h):
        self.engine = engine
        self.lib = engine.lib
        self._h = h
        self._new: List[Request] = []           # taken from C, not yet by the host
        self._out: Dict[int, Request] = {}      # outstanding, by req_id
        self._failed: Optional[BaseException] = None
        self._last: Optional[Request] = None
        self._result: Optional[int] = None
        self._slots = None                 # the action object's fields (Engine.call)
        self.over = False
        engine._calls[id(self)] = self

    @property
    def id(self) -> int:
        """The call's id in events (``HostEvent.call_id``), from 1."""
        return self.lib.zbrt_call_id(self._h)

    def run(self) -> Request:
        """Run the call until it needs the host; the request says why."""
        if self.over:
            raise HostStateError("the call is over")
        if self._failed is not None:
            # the host's answer was an error: the call ends with it (C ends
            # it too, zbrt_fail, so its listeners hear it)
            exc, self._failed = self._failed, None
            self.lib.zbrt_run(self._h)
            r = Request(ERROR, error={"message": str(exc)}, exc=exc)
            self._finish(r)
            return r
        st = self.lib.zbrt_run(self._h)
        if st in (DONE, ERROR):
            r = self._ended(st)
        elif st == STOP:
            r = Request(STOP, src_ref=self.lib.zbrt_request(self._h).contents.src_ref)
        elif st == REQS:
            while (p := self.lib.zbrt_take(self._h)):
                q = self._request(p.contents)
                self._new.append(q)
                self._out[q.req_id] = q
            r = Request(REQS)
        elif st == WAIT:
            q = self.lib.zbrt_request(self._h).contents
            r = Request(WAIT, on=_ON.get(q.on, ""), delay=q.delay)
        else:
            raise HostStateError(f"zbrt_run gave {st}")
        self._last = r
        return r

    def dbg_stop(self) -> Optional[dict]:
        """Where the call is stopped (after a STOP), or None."""
        p = self.lib.zbrt_dbg_stop(self._h)
        if not p:
            return None
        s = p.contents
        return {"reason": STOP_REASONS.get(s.reason, str(s.reason)),
                "thread": s.thread_id, "frame": s.frame_id, "coro": s.coro,
                "pc": s.pc, "src_ref": s.src_ref, "depth": s.depth,
                "hits": list(s.hits[:s.n_hits]), "detail": _stop_detail(s)}

    def dbg_threads(self) -> List[dict]:
        """The live threads of a stopped call (ids ascending): ``id`` (its
        bottom frame's), ``coro``, ``state`` running/ready/waiting."""
        n = self.lib.zbrt_dbg_threads(self._h, None, 0)
        ids = (ctypes.c_uint32 * max(n, 1))()
        n = min(n, self.lib.zbrt_dbg_threads(self._h, ids, n))
        out = []
        for tid in ids[:n]:
            f = self.dbg_frames(tid)
            if f:
                out.append({"id": tid, "coro": f[-1]["coro"], "state": f[-1]["state"]})
        return out

    def dbg_frames(self, thread: int) -> List[dict]:
        """A stopped call's thread's frames, innermost first ([] if none):
        ``id``, ``coro``, ``pc``, ``depth`` (on the thread), ``call_depth``."""
        n = self.lib.zbrt_dbg_frames(self._h, thread, None, 0)
        if n == 0:
            return []
        buf = (_Frame * n)()
        n = min(n, self.lib.zbrt_dbg_frames(self._h, thread, buf, n))
        return [buf[i].info() for i in range(n)]

    def dbg_read_frame(self, frame: int) -> Optional[dict]:
        """A stopped call's frame (None if not live): :meth:`dbg_frames`'s
        keys plus its ``regs``, ``locals`` (the slots) and call ``args``."""
        f = _Frame()
        if self.lib.zbrt_dbg_frame(self._h, frame, ctypes.byref(f)) != ZBRT_OK:
            return None
        d = f.info()
        d["base"] = f.base
        d["regs"] = list(f.regs[:f.nregs])
        d["locals"] = list(f.locals[:f.nlocals])
        d["args"] = list(f.args[:_N_ARGS])
        return d

    def dbg_resume(self, kind: int = RESUME) -> None:
        """Resume a stopped call: continue, or step (STEP_STMT/INTO/OUT) the
        stopped thread; the next :meth:`run` runs it."""
        if self.lib.zbrt_dbg_resume(self._h, kind) != ZBRT_OK:
            raise HostStateError("the call is not stopped")

    def _request(self, q) -> Request:
        """A request ``zbrt_take`` gave, copied out of the call."""
        ids = dict(req_id=q.req_id, api=q.api, fn=q.fn, thread=q.thread,
                   executor=q.executor,
                   src_ref=0 if q.src_ref == _NONE32 else q.src_ref,
                   stim_id=q.stim_id.decode() if q.stim_id else None)
        if q.api == API_MEM:
            return Request(REQS, kind="w" if q.kind else "r", addr=q.addr,
                           size=q.size, data=q.data if q.kind else None,
                           reg_id=None if q.reg_id == _NONE32 else q.reg_id,
                           blocking=True, **ids)
        raw = bytes(q.args[:q.args_len]) if q.args_len else b""
        return Request(REQS, name=q.name.decode() if q.name else None,
                       args=list(struct.unpack("<%dQ" % (len(raw) // 8), raw)),
                       blocking=bool(q.blocking), has_ret=bool(q.has_ret),
                       nret=q.nret, bound=bool(q.bound), **ids)

    def take(self) -> Optional[Request]:
        """The next new request, in issue order (None: none)."""
        return self._new.pop(0) if self._new else None

    def _req(self, req_id: int) -> Request:
        try:
            return self._out[req_id]
        except KeyError:
            raise HostStateError(f"request {req_id} is not outstanding") from None

    def complete(self, req_id: int, value: Optional[int] = None) -> None:
        """Answer outstanding request ``req_id``: the read value, the
        import's result (None: none; a sequence of ``nret`` values for a
        struct result), nothing for a write."""
        r = self._req(req_id)
        if r.api == API_MEM:
            if r.kind == "r":
                if value is None:
                    raise HostStateError("a read completes with its value")
                data = (int(value) & ((1 << (8 * r.size)) - 1)).to_bytes(r.size, "little")
            elif value is not None:
                raise HostStateError("a write completes with no value")
            else:
                data = b""
        else:
            # an import without a result drops what the mock returned
            vals = (list(value) if isinstance(value, (list, tuple))
                    else [value or 0])
            data = (struct.pack("<%dQ" % len(vals),
                                *(int(v) & (2**64 - 1) for v in vals))
                    if r.has_ret else b"")
        if self.lib.zbrt_complete(self._h, req_id, data or None, len(data)) != ZBRT_OK:
            raise HostStateError(_error(self.lib, self.engine._h, self._h)
                                 .get("message", "zbrt_complete refused"))
        del self._out[req_id]

    def fail(self, req_id: int, exc: BaseException) -> None:
        """Answer request ``req_id`` with an error: the next :meth:`run` is
        ERROR with ``exc`` (the C engine cannot raise it where the access was
        made, so a model cannot catch it)."""
        self._req(req_id)
        del self._out[req_id]
        if self.lib.zbrt_fail(self._h, req_id, str(exc).encode()) != ZBRT_OK:
            raise NativeError(_error(self.lib, self.engine._h, self._h))
        self._failed = exc

    def notify(self, kind: int, id: int = 0, value: int = 0) -> None:
        """A host event; it takes effect at the next :meth:`run`."""
        self.engine.notify(kind, id, value)

    @property
    def request(self) -> Optional[Request]:
        return self._last

    @property
    def obj(self) -> List[int]:
        """The action object's fields as the call left them (Engine.call
        ``obj_slots``; empty: none)."""
        return list(self._slots) if self._slots is not None else []

    @property
    def result(self):
        """The entry's return value after DONE (None: none)."""
        if self._last is None or self._last.status != DONE:
            raise HostStateError("the call is not DONE")
        return self._result

    def field(self, name: str) -> int:
        """Field ``name`` of an action entry's object after DONE (F5.6)."""
        if not self._h:
            raise HostStateError("the call is ended")
        v = ctypes.c_uint64()
        rc = self.lib.zbrt_call_field(self._h, name.encode(), ctypes.byref(v))
        if rc == -2:
            raise HostStateError("the call is not DONE")
        if rc != 0:
            raise NativeError(_error(self.lib, self.engine._h, self._h))
        return v.value

    def status(self):
        """(ZBC status, halting op, engine time) of the call."""
        halted, now = ctypes.c_int(), ctypes.c_uint64()
        st = self.lib.zbrt_call_status(self._h, ctypes.byref(halted),
                                        ctypes.byref(now))
        return st, halted.value, now.value

    def _sync(self) -> None:
        """After :meth:`Engine.step` ran this call in C: its end, its new
        request, and a deferred one (handler-taken) as outstanding."""
        if self.over:
            return
        if self.lib.zbrt_done(self._h):
            self._ended(self.lib.zbrt_end_status(self._h))
            return
        p = self.lib.zbrt_request(self._h)
        q = p.contents if p else None
        cur = q.req_id if q is not None and q.status == REQS else None
        for rid in [r for r in self._out if r != cur]:      # answered by a handler
            del self._out[rid]
        self._new = [r for r in self._new if r.req_id in self._out]
        while (t := self.lib.zbrt_take(self._h)):
            r = self._request(t.contents)
            self._new.append(r)
            self._out[r.req_id] = r
        if cur is not None and cur not in self._out:        # DEFER: the host's later
            self._out[cur] = self._request(q)
        if q is None:
            return
        if q.status == REQS:
            self._last = Request(REQS)
        elif q.status == WAIT:
            self._last = Request(WAIT, on=_ON.get(q.on, ""), delay=q.delay)

    def _finish(self, r: Request) -> None:
        self._last = r
        self.over = True

    def _ended(self, st: int) -> Request:
        """The call ended in ``st`` (DONE or ERROR): its last request."""
        if self.over and self._last is not None and self._last.status == st:
            return self._last
        if st == DONE:
            buf = (ctypes.c_uint8 * 8)()
            n = self.lib.zbrt_result(self._h, buf, 8)
            self._result = struct.unpack("<Q", bytes(buf))[0] if n == 8 else None
            r = Request(DONE)
        else:
            err = _error(self.lib, self.engine._h, self._h)
            r = Request(ERROR, error=err, exc=NativeError(err))
        self._finish(r)
        return r

    def done(self) -> bool:
        """``zbrt_done``: the call ended (DONE or ERROR; a fatal's release
        too). The completion object (host-abi.md "Completion"; A8a1)."""
        return bool(self.lib.zbrt_done(self._h))

    def end_status(self) -> Optional[int]:
        """``zbrt_end_status``: DONE or ERROR once over; None before (pyvm
        ``HostCall.status``)."""
        st = self.lib.zbrt_end_status(self._h)
        return st if st in (DONE, ERROR) else None

    def on_done(self, fn: Callable) -> None:
        """``zbrt_on_done``: ``fn(call, request)`` once, when the call ends in
        DONE or ERROR (at once if it has), before that :meth:`run` returns
        (pyvm ``HostCall.on_done``)."""
        def cb(_ud, _h, st, fn=fn):
            fn(self, self._ended(st))
        cb = DONE_FN(cb)
        self._done_cbs = getattr(self, "_done_cbs", []) + [cb]
        self.lib.zbrt_on_done(self._h, cb, None)

    def inside(self, outer: "NativeCall", req_id: int) -> None:
        """This call was started inside request ``req_id`` of call ``outer``
        (``zbrt_call_inside``): a traversal so started that would queue
        behind ``outer`` ends in ERROR (self-wait) at its next run."""
        self.lib.zbrt_call_inside(self._h, outer._h, req_id)

    def end(self) -> None:
        """Free the call; one not DONE is dropped."""
        if self._h:
            self.lib.zbrt_call_end(self._h)
            self._h = None
        self.over = True


def _serve(q: Request, memory, import_provider, bound, note):
    """Answer one request from run_sync's providers (None: no value)."""
    if q.api != API_MEM and q.bound:
        fn = (bound or {}).get(q.fn)
        if fn is None:
            raise NativeError({"message": f"no host function bound to coroutine {q.fn}"})
        return fn(*q.args)
    if q.api != API_MEM:
        if import_provider is None:
            raise NativeError({"message": f"no import provider for fn {q.fn}"})
        return import_provider.call(q.fn, q.args)
    if memory is None:
        raise NativeError({"message": f"no memory for access at {q.addr:#x}"})
    if note is not None:
        note(q.reg_id, q.src_ref)
    if q.kind == "r":
        return memory.read(q.addr, q.size)
    memory.write(q.addr, q.size, q.data)
    return None


def run_sync(call: NativeCall, memory=None, import_provider=None,
             on_stop: Optional[Callable[[NativeCall], None]] = None,
             bound: Optional[Dict[int, Callable]] = None):
    """Run ``call`` to DONE, answering from ``memory`` (``read(addr, n)``,
    ``write(addr, n, value)``) and ``import_provider`` (``call(fn_id,
    args)``), as be-bc's ``host.run_sync`` does, with no clock: a WAIT TIME
    runs on at once. A debug STOP goes to ``on_stop(call)``, which returns
    once it has resumed the call (none: the call resumes at once). Returns
    the entry's return value; an engine error or an error from ``memory`` /
    ``import_provider`` is raised. The call is ended either way. A
    ``memory`` with ``note_access(reg_id, src_ref)`` (pssc's register fake)
    is told each access's register and statement first, as the Python VM
    tells it. ``bound`` answers the calls of :meth:`Engine.bind` functions:
    ``bound[coro](*args)`` is the result (None: 0)."""
    note = getattr(memory, "note_access", None)
    try:
        while True:
            r = call.run()
            if r.status == DONE:
                return call.result
            if r.status == REQS:
                while (q := call.take()) is not None:
                    try:
                        v = _serve(q, memory, import_provider, bound, note)
                    except BaseException as e:
                        call.fail(q.req_id, e)
                        continue
                    call.complete(q.req_id, v)
            elif r.status == WAIT and r.on == "REQS":
                raise HostStateError("run_sync left a request unanswered")
            elif r.status == WAIT:
                if r.on == "EVENT":
                    raise NativeError({"message": "deadlock: the call waits on an "
                                       "event nothing here can notify"})
            elif r.status == STOP:
                if on_stop is not None:
                    on_stop(call)
                else:
                    call.dbg_resume(RESUME)
            elif r.status == ERROR:
                raise r.exc
            else:
                raise HostStateError(f"run_sync cannot serve {r.status_name}")
    finally:
        call.end()
