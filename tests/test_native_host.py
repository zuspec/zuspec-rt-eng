"""P4.3d: the C engine driven from Python like the Python VM.

``zuspec.rt.eng.host`` has be-bc's ``HostCall`` / ``run_sync`` shape over
``zbrt_*``, so the same Python memory and import mocks answer both engines
and give the same result and the same sequence of host calls.
"""

import pytest

pytest.importorskip("zuspec.be.bc")

from zuspec.be.bc.interp import host as pyhost
from zuspec.be.bc.interp.extern import Memory, ImportProvider
from zuspec.be.bc.interp.vm import VM
from zuspec.be.bc.model import (BUILTIN_READ, BUILTIN_WRITE, INSTR_F_BLOCKING,
                                INSTR_F_HAS_RET, Instr, Op)

from zuspec.rt.eng import host as nhost
from test_engine_call import _fact
from test_engine_components import C
from test_zbrt_host import _code_model, _with_fact_entry, _VOID


class _LogMemory:
    def __init__(self, log):
        self.mem = Memory()
        self.log = log

    def read(self, addr, n):
        v = self.mem.read(addr, n)
        self.log.append(("r", addr, n, v))
        return v

    def write(self, addr, n, value):
        self.log.append(("w", addr, n, value))
        self.mem.write(addr, n, value)


class _Mock(ImportProvider):
    """A Python mock: fn 42 adds 1000 to its first argument, others log."""

    def __init__(self, log):
        self.log = log

    def call(self, fn_id, args):
        self.log.append(("i", fn_id, tuple(args)))
        if fn_id == 99:
            raise ValueError("mock refused")
        return args[0] + 1000 if fn_id == 42 else None


def _both(lib, model, entry="", args=()):
    """(result or exception type, host log) on pyvm and on the C engine."""
    out = []
    for engine in ("py", "c"):
        log = []
        mem, prov = _LogMemory(log), _Mock(log)
        try:
            if engine == "py":
                vm = VM(model, memory=mem, import_provider=prov, out=lambda l: None)
                coro = model.entries[entry].coro if entry else model.entry_coro
                root = vm.root_frame(coro, 0)
                root.args = list(args)
                res = pyhost.run_sync(pyhost.HostCall(vm, root), mem, prov)
            else:
                with nhost.Engine(lib, model.to_bytes()) as eng:
                    res = nhost.run_sync(eng.call(entry, args), mem, prov)
        except Exception as e:      # noqa: BLE001 - compared by type
            res = type(e)
        out.append((res, log))
    return out


_IO = [C(1, 0x1000), C(2, 0x1234ABCD),
       Instr(Op.IMPORT, args=(BUILTIN_WRITE[32], _VOID, 1, 2)),
       Instr(Op.IMPORT, args=(BUILTIN_READ[16], 3, 1), flags=INSTR_F_HAS_RET),
       Instr(Op.IMPORT, args=(42, 4, 3), flags=INSTR_F_BLOCKING | INSTR_F_HAS_RET),
       Instr(Op.WAIT, imm=5),
       Instr(Op.IMPORT, args=(7, _VOID, 4)),
       Instr(Op.RET, args=(4,))]


def test_python_mocks_answer_both_engines_alike(_rawlib):
    py, c = _both(_rawlib, _code_model(_IO))
    assert py == c
    assert c[0] == 0xABCD + 1000
    assert [e[0] for e in c[1]] == ["w", "r", "i", "i"]


def test_an_entry_with_arguments_runs_alike(_rawlib):
    py, c = _both(_rawlib, _with_fact_entry(3), "fact", [6])
    assert py == c and c[0] == 720


def test_a_failing_mock_is_an_error_on_both(_rawlib):
    code = [C(1, 5), Instr(Op.IMPORT, args=(99, _VOID, 1)), Instr(Op.RET, args=(1,))]
    py, c = _both(_rawlib, _code_model(code))
    assert py[0] is ValueError and c[0] is ValueError
    assert py[1] == c[1] == [("i", 99, (5,))]


def test_an_engine_error_raises_a_located_native_error(_rawlib):
    from test_engine_call import CALL_MAX_DEPTH, _deep_model
    with nhost.Engine(_rawlib, _deep_model(CALL_MAX_DEPTH + 5).to_bytes()) as eng:
        with pytest.raises(nhost.NativeError) as ei:
            nhost.run_sync(eng.call())
    assert "call depth" in str(ei.value) and isinstance(ei.value.error["pc"], int)


def test_the_call_reports_each_request_like_hostcall(_rawlib):
    with nhost.Engine(_rawlib, _code_model(_IO).to_bytes()) as eng:
        call = eng.call()
        seen = []
        while (r := call.run()).status != nhost.DONE:
            if r.status != nhost.REQS:
                seen.append((r.status_name, None, "", 0, r.on, r.delay))
                continue
            q = call.take()
            assert call.take() is None            # one request at a time
            seen.append((q.status_name, q.api, q.kind, q.fn, q.on, q.delay))
            if q.api == nhost.API_MEM:
                w = call.run()                    # taken, unanswered: waits on it
                assert (w.status, w.on) == (nhost.WAIT, "REQS")
                call.complete(q.req_id, 0xBEEF if q.kind == "r" else None)
            else:
                call.complete(q.req_id, 1 if q.has_ret else None)
        assert call.result == 1 and call.over
        call.end()
    M, U = nhost.API_MEM, nhost.API_USER
    assert seen == [("REQS", M, "w", nhost.FN_WRITE, "", 0),
                    ("REQS", M, "r", nhost.FN_READ, "", 0),
                    ("REQS", U, "", 42, "", 0), ("WAIT", None, "", 0, "TIME", 5),
                    ("REQS", U, "", 7, "", 0)]


def test_a_taken_request_waits_until_it_is_answered_by_its_id(_rawlib):
    code = [C(1, 5), Instr(Op.IMPORT, args=(42, 2, 1),
                           flags=INSTR_F_BLOCKING | INSTR_F_HAS_RET),
            Instr(Op.RET, args=(2,))]
    with nhost.Engine(_rawlib, _code_model(code).to_bytes()) as eng:
        call = eng.call()
        assert call.run().status == nhost.REQS
        q = call.take()
        assert (q.api, q.fn, q.args) == (nhost.API_USER, 42, [5])
        assert call.take() is None
        for _ in range(2):                         # taken, unanswered
            r = call.run()
            assert (r.status, r.on) == (nhost.WAIT, "REQS")
        with pytest.raises(nhost.HostStateError):
            call.complete(q.req_id + 1, 7)         # not outstanding
        with pytest.raises(nhost.HostStateError):
            call.fail(q.req_id + 1, ValueError())
        call.complete(q.req_id, 1005)
        with pytest.raises(nhost.HostStateError):
            call.complete(q.req_id, 1005)          # answered already
        assert call.run().status == nhost.DONE
        assert call.result == 1005
        call.end()


def test_a_bad_image_or_entry_is_a_native_error(_rawlib):
    with pytest.raises(nhost.NativeError):
        nhost.Engine(_rawlib, b"not an image")
    with nhost.Engine(_rawlib, _fact(3).to_bytes()) as eng:
        with pytest.raises(nhost.NativeError):
            eng.call("nope")


# P4.4e: WAIT EVENT and zbrt_notify. root spins until a0 is set, which
# only the interrupt handler `irq` does (a0 = a2 + 5); it returns a0.
def _irq_model():
    from zuspec.be.bc.model import INSTR_F_SPIN, EntryPoint
    from test_engine_components import _with_comps
    model = _with_comps([
        ("root", [Instr(Op.LD_COMP, args=(0, 0)),            # @0
                  Instr(Op.BRZ, args=(0, 3)),
                  Instr(Op.RET, args=(0,)),
                  Instr(Op.YIELD, flags=INSTR_F_SPIN),        # @3
                  Instr(Op.BR, args=(0,))]),
        ("$comp_init", [C(0, 7), Instr(Op.ST_COMP, args=(0, 2)), Instr(Op.RET)]),
        ("irq", [Instr(Op.LD_COMP, args=(0, 2)), C(1, 5),
                 Instr(Op.ADD, args=(2, 0, 1)), Instr(Op.ST_COMP, args=(2, 0)),
                 Instr(Op.RET)]),
    ])
    model.entries = {"irq": EntryPoint(coro=2, kind="function")}
    return model


def _irq_c(call):
    call.notify(nhost.N_IRQ, 3)


def _irq_py(call):
    # pyvm: an interrupt is a call of the handler, an exported function
    # (be-bc host-abi.md "Concurrent calls"); the C engine keeps N_IRQ
    pyhost.run_sync(call.start_function("irq"))


def _steps(call, irq=_irq_c):
    """Run `call` to its end: each status, and an interrupt at the first
    WAIT EVENT."""
    seen = []
    while True:
        r = call.run()
        seen.append((r.status_name, r.on if r.status == nhost.WAIT else None))
        if r.status == nhost.WAIT and r.on == "EVENT" and len(seen) == 1:
            irq(call)
            continue
        if r.status != nhost.WAIT:
            return seen, (call.result if r.status == nhost.DONE else r.error)


def test_an_irq_wakes_a_call_waiting_on_an_event_alike(_rawlib):
    model = _irq_model()
    vm = VM(model, out=lambda l: None)
    py = pyhost.HostCall(vm, vm.root_frame(model.entry_coro, 0))
    want = _steps(py, _irq_py)
    py.end()
    assert want == ([("WAIT", "EVENT"), ("DONE", None)], 12)
    with nhost.Engine(_rawlib, model.to_bytes()) as eng:
        eng.set_irq("irq")
        call = eng.call()
        got = _steps(call)
        call.end()
    assert got == want


def test_raise_irq_gives_the_handler_call_whose_on_done_runs_when_it_returns(_rawlib):
    # pyvm's ctx.raise_irq returns the handler's HostCall; Engine.raise_irq
    # the same handle on C, ended once the handler thread returns
    with nhost.Engine(_rawlib, _irq_model().to_bytes()) as eng:
        assert eng.raise_irq(3) is None             # no handler: no call
    with nhost.Engine(_rawlib, _irq_model().to_bytes()) as eng:
        eng.set_irq("irq")
        call = eng.call()
        assert call.run().status_name == "WAIT"
        seen = []
        h = eng.raise_irq(3)
        h.on_done(lambda c, r: seen.append((c.irq, r.status_name)))
        assert not h.done and seen == []
        r = call.run()
        while r.status == nhost.WAIT:
            r = call.run()
        assert (r.status_name, call.result) == ("DONE", 12)
        assert h.done and seen == [(3, "DONE")]
        h.on_done(lambda c, r: seen.append("late"))
        assert seen[-1] == "late"
        call.end()


def test_an_irq_raised_as_a_handler_ends_is_taken_in_the_same_run(_rawlib):
    # a double re-raises a line still high from on_done: the call must not
    # stop on WAIT EVENT with that notification still queued
    from zuspec.be.bc.model import INSTR_F_SPIN, EntryPoint
    from test_engine_components import _with_comps
    model = _with_comps([           # the root wakes on the second interrupt
        ("root", [Instr(Op.LD_COMP, args=(0, 0)),            # @0
                  Instr(Op.BRZ, args=(0, 3)),
                  Instr(Op.RET, args=(0,)),
                  Instr(Op.YIELD, flags=INSTR_F_SPIN),        # @3
                  Instr(Op.BR, args=(0,))]),
        ("$comp_init", [C(0, 7), Instr(Op.ST_COMP, args=(0, 2)), Instr(Op.RET)]),
        ("irq", [Instr(Op.LD_COMP, args=(0, 1)),             # @0
                 Instr(Op.BRZ, args=(0, 5)),
                 C(1, 12), Instr(Op.ST_COMP, args=(1, 0)), Instr(Op.RET),
                 C(1, 1), Instr(Op.ST_COMP, args=(1, 1)),    # @5
                 Instr(Op.RET)]),
    ])
    model.entries = {"irq": EntryPoint(coro=2, kind="function")}
    with nhost.Engine(_rawlib, model.to_bytes()) as eng:
        eng.set_irq("irq")
        call = eng.call()
        assert call.run().status_name == "WAIT"
        ends = []

        def again(c, r):
            ends.append(c.irq)
            if len(ends) == 1:
                eng.raise_irq(4).on_done(again)

        eng.raise_irq(3).on_done(again)
        assert nhost.run_sync(call, None, None) == 12
        assert ends == [3, 4]
        call.end()


def test_a_call_waiting_on_an_event_with_no_notify_stays_waiting(_rawlib):
    with nhost.Engine(_rawlib, _irq_model().to_bytes()) as eng:
        call = eng.call()
        assert [(call.run().status_name, call.request.on) for _ in range(2)] \
            == [("WAIT", "EVENT")] * 2
        call.end()
        with pytest.raises(nhost.NativeError, match="deadlock"):
            nhost.run_sync(eng.call(), None, None)


def test_an_irq_without_a_handler_or_a_bad_handler_is_an_error(_rawlib):
    with nhost.Engine(_rawlib, _irq_model().to_bytes()) as eng:
        with pytest.raises(nhost.NativeError, match="no entry named"):
            eng.set_irq("nope")
        call = eng.call()
        assert call.run().status_name == "WAIT"
        with pytest.raises(nhost.HostStateError, match="no host-fed channel 1"):
            call.notify(nhost.N_CHAN, 1, 9)    # F5.5b: no EVENT row 1
        call.notify(7, 1, 9)
        r = call.run()
        assert r.status_name == "ERROR"
        assert "notify kind 7 has no handler" in r.error["message"]
        call.end()


def _platform(engine, lib, model, drive, mem=None, prov=None, irq=False):
    """The platform side (be-bc ``events.platform_side``) of a run of
    `model` on `engine`, recorded under the ``platform`` mask; `drive`
    runs the call."""
    from zuspec.be.bc.trace import binary, events as ev
    from zuspec.be.bc.trace.sink import MemorySink
    if engine == "py":
        sink = MemorySink()
        vm = VM(model, memory=mem, import_provider=prov, out=lambda l: None,
                events=sink)
        vm.watch(ev.EV_PLATFORM)
        call = pyhost.HostCall(vm, vm.root_frame(model.entry_coro, 0))
        drive(call)
        return ev.platform_side(sink.events)
    buf = []
    with nhost.Engine(lib, model.to_bytes()) as eng:
        eng.trace(buf.append, ev.EV_PLATFORM)
        if irq:
            eng.set_irq("irq")
        drive(eng.call())
    return ev.platform_side(binary.read(b"".join(buf))[2])


def test_both_engines_record_the_same_platform_side(_rawlib):
    """P4.4f: read data, import returns and notifications are in the
    trace, the same on both engines, and nothing else is."""
    model = _code_model(_IO)
    sides = []
    for engine in ("py", "c"):
        log = []
        mem, prov = _LogMemory(log), _Mock(log)

        def drive(call):
            (pyhost if engine == "py" else nhost).run_sync(call, mem, prov)
        sides.append(_platform(engine, _rawlib, model, drive, mem, prov))
    assert sides[0] == sides[1]
    assert [s[0] for s in sides[0]] == ["read", "import", "import"]
    assert sides[0][0] == ("read", 0x1000, 16, 0xABCD)
    assert sides[0][1] == ("import", 42, 0xABCD + 1000)
    assert sides[0][2] == ("import", 7, None)

    # an interrupt: a notification on the C engine; on pyvm a call of the
    # handler, which is no notification (the C engine may lag; pssvm-plan)
    irq = []
    for engine in ("py", "c"):
        def drive(call):
            _steps(call, _irq_py if engine == "py" else _irq_c)
            call.end()
        irq.append(_platform(engine, _rawlib, _irq_model(), drive, irq=True))
    assert irq[0] == []
    assert irq[1] == [("notify", {"irq": 3, "value": 0, "delivered": True})]


def test_a_notification_with_no_handler_is_recorded_undelivered(_rawlib):
    def drive(call):
        assert call.run().status_name == "WAIT"
        call.notify(7, 1, 9)
        try:
            call.run()
        except Exception:   # noqa: BLE001 - pyvm raises, C returns ERROR
            pass
        call.end()
    sides = [_platform(e, _rawlib, _irq_model(), drive) for e in ("py", "c")]
    assert sides[0] == sides[1] == [
        ("notify", {"kind": 7, "value": 9, "delivered": False})]


def test_an_action_entry_reads_and_writes_its_own_object(_rawlib):
    # P4.8d2: an action entry runs on an object of its fields
    # (zbrt_call_start_obj), as pyvm's root_frame(coro, obj=...) does.
    from zuspec.be.bc.model import EntryPoint
    model = _code_model([Instr(Op.LD_FIELD, args=(0, 1)),
                         Instr(Op.CONST, args=(1,), imm=10),
                         Instr(Op.ADD, args=(2, 0, 1)),
                         Instr(Op.ST_FIELD, args=(2, 0)),
                         Instr(Op.RET)])
    model.entries = {"act": EntryPoint(coro=0, kind="action")}
    with nhost.Engine(_rawlib, model.to_bytes()) as eng:
        call = eng.call("act", obj_slots=2)
        nhost.run_sync(call)
        assert call.obj == [10, 0]
        with pytest.raises(nhost.NativeError):
            nhost.run_sync(eng.call("act"))       # no object: LD_FIELD fails


def test_a_second_traversal_queues_while_one_is_active(_rawlib):
    # A5 (host-abi.md "Concurrent calls"): one traversal at a time; a second
    # waits its TURN, running nothing, until the first ends; the queue is
    # FIFO by first run and ending a queued call drops it. A function call
    # never queues.
    from zuspec.be.bc.model import EntryPoint
    model = _code_model([Instr(Op.WAIT, imm=10), Instr(Op.RET)])
    model.entries = {"act": EntryPoint(coro=0, kind="action"),
                     "fn": EntryPoint(coro=0, kind="function")}
    with nhost.Engine(_rawlib, model.to_bytes()) as eng:
        a = eng.call("act")
        assert a.run().on == "TIME"
        b, c, d = eng.call("act"), eng.call("act"), eng.call("act")
        assert (b.run().on, c.run().on, d.run().on) == ("TURN",) * 3
        f = eng.call("fn")                         # a function call runs
        assert f.run().on == "TIME"
        f.end()
        nhost.run_sync(a, None, None)              # DONE frees the slot
        assert c.run().on == "TURN"                # b queued first
        b.end()                                    # dropped: c is next
        assert d.run().on == "TURN"
        assert c.run().on == "TIME"
        c.end()                                    # ended while active
        assert d.run().on == "TIME"
        a.end()
        d.end()


def test_two_dpi_engines_keep_their_own_argument_stage(_rawlib, tmp_path):
    """A1: zbrt_dpi_load loads a second engine in one process, and each
    engine stages its own call arguments (and seed and messages), so
    interleaved pushes do not mix."""
    import ctypes
    vp, cp, u64 = ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint64
    lib = _rawlib
    for name, args, res in [("zbrt_dpi_load", [cp, cp], vp),
                            ("zbrt_dpi_arg_push", [vp, u64], None),
                            ("zbrt_dpi_call_start", [vp, cp, cp], vp),
                            ("zbrt_dpi_run", [vp], ctypes.c_int),
                            ("zbrt_dpi_result", [vp], u64),
                            ("zbrt_dpi_error", [vp, vp], cp),
                            ("zbrt_dpi_msg_next", [vp], cp)]:
        fn = getattr(lib, name)
        fn.argtypes, fn.restype = args, res
    img = tmp_path / "fact.zbc"
    img.write_bytes(_with_fact_entry(3).to_bytes())
    e1 = lib.zbrt_dpi_load(str(img).encode(), b"seed=1")
    assert e1, lib.zbrt_dpi_error(None, None)
    e2 = lib.zbrt_dpi_load(str(img).encode(), b"seed=2")
    assert e2, lib.zbrt_dpi_error(None, None)
    lib.zbrt_dpi_arg_push(e1, 5)
    lib.zbrt_dpi_arg_push(e2, 3)
    h1 = lib.zbrt_dpi_call_start(e1, b"fact", b"")
    h2 = lib.zbrt_dpi_call_start(e2, b"fact", b"")
    assert h1 and h2, lib.zbrt_dpi_error(None, None)
    assert lib.zbrt_dpi_run(h1) == nhost.DONE and lib.zbrt_dpi_run(h2) == nhost.DONE
    assert (lib.zbrt_dpi_result(h1), lib.zbrt_dpi_result(h2)) == (120, 6)
    assert lib.zbrt_dpi_msg_next(e1) == b"" and lib.zbrt_dpi_msg_next(e2) == b""
