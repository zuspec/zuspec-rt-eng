"""P4.3a: the host ABI in C (be-bc docs/spec/host-abi.md), load / start / run.

A host loads an image, starts an entry by its ``ENTRY`` name (or the image's
entry coroutine for ``""``) and runs it to DONE; the result is the one
``zbc_run`` gives for the same coroutine. Component state lives as long as the
engine, so it carries from call to call. A bad entry is ``ZBRT_E_ARGS`` and a
bad image is NULL, each with a JSON ``zbrt_error``.
"""

import ctypes
import json
import struct

import pytest

pytest.importorskip("zuspec.be.bc")

from zuspec.be.bc.model import ZbcModel, EntryPoint, Instr, Op
from zuspec.be.bc.interp import run_model

from conftest import run_image
from test_engine_call import _fact, _deep_model
from test_engine_components import _counter, _with_comps, C

ZBRT_DONE, ZBRT_ERROR = 0, -1
ZBRT_E_ARGS, ZBRT_E_IMAGE = -3, -5
ZBC_ERR_CALL_DEPTH = -24

_U64 = {"kind": "int", "width": 64, "signed": False}


class ZbrtReq(ctypes.Structure):
    """Mirror of zbrt_req_t."""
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


@pytest.fixture()
def vm(_rawlib):
    lib = _rawlib
    vp, sz, u8p = ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p
    sigs = {
        "zbrt_abi_version": ([], ctypes.c_int),
        "zbrt_load": ([u8p, sz, ctypes.c_char_p], vp),
        "zbrt_construct": ([vp, ctypes.c_char_p, u8p, sz], ctypes.c_int),
        "zbrt_call_start": ([vp, ctypes.c_char_p, ctypes.c_char_p, u8p, sz,
                              ctypes.c_uint64], vp),
        "zbrt_run": ([vp], ctypes.c_int),
        "zbrt_result": ([vp, ctypes.c_void_p, sz], sz),
        "zbrt_call_end": ([vp], None),
        "zbrt_error": ([vp, vp], ctypes.c_char_p),
        "zbrt_free": ([vp], None),
        "zbrt_call_status": ([vp, ctypes.POINTER(ctypes.c_int),
                               ctypes.POINTER(ctypes.c_uint64)], ctypes.c_int),
        "zbrt_request": ([vp], ctypes.POINTER(ZbrtReq)),
        "zbrt_take": ([vp], ctypes.POINTER(ZbrtReq)),
        "zbrt_complete": ([vp, ctypes.c_uint32, u8p, sz], ctypes.c_int),
    }
    for name, (args, res) in sigs.items():
        fn = getattr(lib, name)
        fn.argtypes, fn.restype = args, res
    return lib


def _call(vm, e, entry="", args=(), comp=""):
    """Start and run one call; return (status, result or None, zbc status, now)."""
    a = b"".join(struct.pack("<Q", v) for v in args)
    h = vm.zbrt_call_start(e, entry.encode(), comp.encode(), a, len(a), 0)
    assert h, vm.zbrt_error(e, None)
    st = vm.zbrt_run(h)
    buf = (ctypes.c_uint8 * 8)()
    n = vm.zbrt_result(h, buf, 8)
    halted, now = ctypes.c_int(), ctypes.c_uint64()
    zst = vm.zbrt_call_status(h, ctypes.byref(halted), ctypes.byref(now))
    vm.zbrt_call_end(h)
    return st, (struct.unpack("<Q", bytes(buf))[0] if n == 8 else None), zst, now.value


def _load(vm, model):
    data = model.to_bytes()
    e = vm.zbrt_load(data, len(data), None)
    assert e, vm.zbrt_error(None, None)
    return e


def test_the_abi_version_is_2(vm):
    assert vm.zbrt_abi_version() == 2


@pytest.mark.parametrize("model", [_fact(5), _fact(12), _counter()],
                         ids=["fact5", "fact12", "counter"])
def test_the_default_entry_gives_what_zbc_run_gives(vm, eng, model):
    ref = run_image(eng, model.to_bytes())
    e = _load(vm, model)
    st, ret, zst, now = _call(vm, e)
    vm.zbrt_free(e)
    assert (st, ret, zst, now) == (ZBRT_DONE, ref.retval, ref.status, ref.now)


def test_an_engine_error_is_a_located_json_error(vm, eng):
    from test_engine_call import CALL_MAX_DEPTH
    model = _deep_model(CALL_MAX_DEPTH + 5)
    assert run_image(eng, model.to_bytes()).status == ZBC_ERR_CALL_DEPTH
    e = _load(vm, model)
    h = vm.zbrt_call_start(e, b"", b"", None, 0, 0)
    assert vm.zbrt_run(h) == ZBRT_ERROR
    err = json.loads(vm.zbrt_error(e, h))
    assert "call depth" in err["message"]
    # P4.3c: located at the frame that failed; P4.4b: no PROV, so no source.
    assert err["call"] == "" and isinstance(err["coro"], int) and isinstance(err["pc"], int)
    assert err["line"] is None and err["src_ref"] is None
    assert vm.zbrt_result(h, None, 0) == 0
    vm.zbrt_call_end(h)
    # The engine stays usable after an error.
    st, _, _, _ = _call(vm, e)
    assert st == ZBRT_ERROR
    vm.zbrt_free(e)


def _with_fact_entry(n):
    model = _fact(n)
    model.entries = {"fact": EntryPoint(coro=1, kind="function",
                                        params=[("k", _U64)], returns=_U64)}
    return model


@pytest.mark.parametrize("k,want", [(1, 1), (5, 120), (10, 3628800)])
def test_an_entry_by_name_takes_its_arguments(vm, k, want):
    e = _load(vm, _with_fact_entry(3))
    assert _call(vm, e, "fact", [k])[:2] == (ZBRT_DONE, want)
    assert _call(vm, e, "", [])[:2] == (ZBRT_DONE, 6)
    vm.zbrt_free(e)


def test_an_entry_without_a_result_returns_none(vm):
    model = _fact(3)
    model.entries = {"root": EntryPoint(coro=0, kind="action")}
    e = _load(vm, model)
    assert _call(vm, e, "root")[:2] == (ZBRT_DONE, None)
    vm.zbrt_free(e)


def test_component_state_carries_from_call_to_call(vm):
    """bump: a0 = a0 + a2 ($comp_init sets a2 = 7), returns a0."""
    model = _with_comps([
        ("bump", [Instr(Op.LD_COMP, args=(0, 0)), Instr(Op.LD_COMP, args=(1, 2)),
                  Instr(Op.ADD, args=(2, 0, 1)), Instr(Op.ST_COMP, args=(2, 0)),
                  Instr(Op.RET, args=(2,))]),
        ("$comp_init", [C(0, 7), Instr(Op.ST_COMP, args=(0, 2)), Instr(Op.RET)]),
    ])
    assert run_model(model).retval == 7
    e = _load(vm, model)
    assert vm.zbrt_construct(e, None, None, 0) == 0
    assert [_call(vm, e)[1] for _ in range(3)] == [7, 14, 21]
    vm.zbrt_free(e)


@pytest.mark.parametrize("entry,comp_path,nargs", [
    (b"nope", b"", 0), (b"fact", b"top.x", 0), (b"fact", b"", 33)])
def test_a_bad_entry_path_or_argument_size_is_refused(vm, entry, comp_path, nargs):
    e = _load(vm, _with_fact_entry(3))
    a = bytes(8 * nargs)
    assert not vm.zbrt_call_start(e, entry, comp_path, a, len(a), 0)
    err = json.loads(vm.zbrt_error(e, None))
    assert err["status"] == ZBRT_E_ARGS
    assert not vm.zbrt_call_start(e, b"fact", b"", b"\0" * 5, 5, 0)
    vm.zbrt_free(e)


@pytest.mark.parametrize("data", [b"", b"ZBC?" + bytes(60)], ids=["empty", "magic"])
def test_a_bad_image_is_null_with_an_error(vm, data):
    assert not vm.zbrt_load(data, len(data), None)
    err = json.loads(vm.zbrt_error(None, None))
    assert err["status"] == ZBRT_E_IMAGE
    assert err["message"].startswith("bad image")


def test_an_image_with_heap_ops_is_refused_naming_the_heap(vm):
    # F6.9c (be-bc heap.md s.9): the C engine has no heap until M14; the
    # refusal comes before anything runs and says what is missing.
    from zuspec.be.bc.model import CoroDescriptor, heap_imm, HEAP_SIZE
    model = ZbcModel(coros=[CoroDescriptor(name="main", blocks=[], code=[
        Instr(Op.HEAP, args=(0, 0, 0), imm=heap_imm(HEAP_SIZE, 0, 0, 0)),
        Instr(Op.RET, args=(0,))])], entry_coro=0)
    e = _load(vm, model)
    assert vm.zbrt_construct(e, None, None, 0) == ZBRT_E_IMAGE
    err = json.loads(vm.zbrt_error(e, None))
    assert err["halted_op"] == int(Op.HEAP)
    assert "heap ops" in err["message"] and "C engine" in err["message"]
    vm.zbrt_free(e)

def test_a_debug_image_with_identity_and_entries_loads(vm):
    model = _with_fact_entry(4)
    model.profile = "debug"
    model.api_hash, model.generation = 0x1234, 3
    e = _load(vm, model)
    assert _call(vm, e, "fact", [4])[:2] == (ZBRT_DONE, 24)
    vm.zbrt_free(e)


# --- P4.3b: bus accesses and imports yield to the host ----------------------

ZBRT_REQS, ZBRT_WAIT, ZBRT_E_STATE = 1, 3, -2
ZBRT_API_MEM, ZBRT_API_USER = 0, 16
ZBRT_ON_REQS = 3
_VOID = 0xFFFFFFFF


def _code_model(code):
    from zuspec.be.bc.model import CoroDescriptor
    return ZbcModel(coros=[CoroDescriptor(name="root", code=code, blocks=[],
                                          frame_locals=[])], entry_coro=0)


def _args(r):
    return struct.unpack("<%dQ" % (r.args_len // 8), bytes(r.args[:r.args_len]))


def _req(vm, h):
    """What a WAIT or STOP waits on (zbrt_request)."""
    r = vm.zbrt_request(h)
    assert r, "no request"
    r = r.contents
    return r, _args(r)


def _take(vm, h):
    """The new request after a REQS (zbrt_take; taken once)."""
    r = vm.zbrt_take(h)
    assert r, "no request"
    return r.contents, _args(r.contents)


def test_an_import_stops_the_run_until_the_host_answers(vm):
    from zuspec.be.bc.model import INSTR_F_BLOCKING, INSTR_F_HAS_RET
    e = _load(vm, _code_model([
        C(1, 5), C(2, 7),
        Instr(Op.IMPORT, args=(42, 3, 1, 2), flags=INSTR_F_BLOCKING | INSTR_F_HAS_RET),
        Instr(Op.ADD, args=(4, 3, 1)), Instr(Op.RET, args=(4,))]))
    h = vm.zbrt_call_start(e, b"", b"", None, 0, 0)
    assert vm.zbrt_request(h) is None or not vm.zbrt_request(h)
    assert vm.zbrt_take(h) is None or not vm.zbrt_take(h)
    assert vm.zbrt_run(h) == ZBRT_REQS
    assert vm.zbrt_run(h) == ZBRT_REQS            # untaken: still new
    r, args = _take(vm, h)
    assert (r.status, r.api, r.fn, args, r.blocking, r.has_ret) == \
        (ZBRT_REQS, ZBRT_API_USER, 42, (5, 7), 1, 1)
    rid = r.req_id
    assert vm.zbrt_run(h) == ZBRT_WAIT            # taken, unanswered: waits on it
    assert _req(vm, h)[0].on == ZBRT_ON_REQS
    assert vm.zbrt_complete(h, rid, b"", 0) == ZBRT_E_STATE   # wants 8 bytes
    assert vm.zbrt_complete(h, rid + 1, struct.pack("<Q", 100), 8) == ZBRT_E_STATE
    assert vm.zbrt_complete(h, rid, struct.pack("<Q", 100), 8) == 0
    assert vm.zbrt_complete(h, rid, struct.pack("<Q", 100), 8) == ZBRT_E_STATE
    assert vm.zbrt_run(h) == ZBRT_DONE
    buf = (ctypes.c_uint8 * 8)()
    assert vm.zbrt_result(h, buf, 8) == 8
    assert struct.unpack("<Q", bytes(buf))[0] == 105
    vm.zbrt_call_end(h)
    vm.zbrt_free(e)


def test_bus_writes_and_reads_stop_the_run_with_their_access(vm):
    from zuspec.be.bc.model import BUILTIN_READ, BUILTIN_WRITE, INSTR_F_HAS_RET
    e = _load(vm, _code_model([
        C(1, 0x1000), C(2, 0x1234ABCD),
        Instr(Op.IMPORT, args=(BUILTIN_WRITE[16], _VOID, 1, 2)),
        Instr(Op.IMPORT, args=(BUILTIN_READ[32], 3, 1), flags=INSTR_F_HAS_RET),
        Instr(Op.RET, args=(3,))]))
    h = vm.zbrt_call_start(e, b"", b"", None, 0, 0)
    assert vm.zbrt_run(h) == ZBRT_REQS
    r, _ = _take(vm, h)
    assert (r.api, r.fn, r.kind, r.addr, r.size, r.data) == (ZBRT_API_MEM, 1, 1, 0x1000, 2, 0xABCD)
    assert vm.zbrt_complete(h, r.req_id, struct.pack("<Q", 1), 8) == ZBRT_E_STATE  # a write takes nothing
    assert vm.zbrt_complete(h, r.req_id, None, 0) == 0
    assert vm.zbrt_run(h) == ZBRT_REQS
    r, _ = _take(vm, h)
    assert (r.api, r.fn, r.kind, r.addr, r.size) == (ZBRT_API_MEM, 0, 0, 0x1000, 4)
    assert vm.zbrt_complete(h, r.req_id, struct.pack("<I", 0xFEEDF00D), 4) == 0
    assert vm.zbrt_run(h) == ZBRT_DONE
    buf = (ctypes.c_uint8 * 8)()
    vm.zbrt_result(h, buf, 8)
    assert struct.unpack("<Q", bytes(buf))[0] == 0xFEEDF00D
    vm.zbrt_call_end(h)
    vm.zbrt_free(e)


def test_completing_with_nothing_pending_is_a_state_error(vm):
    e = _load(vm, _fact(3))
    h = vm.zbrt_call_start(e, b"", b"", None, 0, 0)
    assert vm.zbrt_complete(h, 0, None, 0) == ZBRT_E_STATE
    assert vm.zbrt_run(h) == ZBRT_DONE
    assert vm.zbrt_complete(h, 0, None, 0) == ZBRT_E_STATE
    vm.zbrt_call_end(h)
    vm.zbrt_free(e)


def test_a_call_ended_while_it_waits_is_dropped(vm):
    e = _load(vm, _code_model([
        C(1, 9), Instr(Op.IMPORT, args=(7, _VOID, 1)), Instr(Op.RET, args=(1,))]))
    h = vm.zbrt_call_start(e, b"", b"", None, 0, 0)
    assert vm.zbrt_run(h) == ZBRT_REQS
    vm.zbrt_call_end(h)
    h = vm.zbrt_call_start(e, b"", b"", None, 0, 0)
    assert vm.zbrt_run(h) == ZBRT_REQS
    r, _ = _take(vm, h)
    assert vm.zbrt_complete(h, r.req_id, None, 0) == 0
    assert vm.zbrt_run(h) == ZBRT_DONE
    vm.zbrt_call_end(h)
    vm.zbrt_free(e)


def test_spawned_threads_ask_together_in_scheduling_order(vm):
    # main spawns A and B; A makes two imports, B one. A request blocks only
    # its thread (A10b2, as pyvm): B asks while A's first is open, each
    # request is taken once, and A's second comes after its first's answer.
    from zuspec.be.bc.model import CoroDescriptor
    SP = lambda t: Instr(Op.SPAWN, args=(t,))
    coros = [("main", [SP(1), SP(2), Instr(Op.JOIN, imm=0), Instr(Op.RET)]),
             ("A", [C(0, 100), Instr(Op.IMPORT, args=(1, _VOID, 0)),
                    Instr(Op.IMPORT, args=(3, _VOID, 0)), Instr(Op.RET)]),
             ("B", [C(0, 200), Instr(Op.IMPORT, args=(2, _VOID, 0)),
                    Instr(Op.RET)])]
    e = _load(vm, ZbcModel(coros=[CoroDescriptor(name=n, code=c, blocks=[], frame_locals=[])
                                  for n, c in coros], entry_coro=0))
    h = vm.zbrt_call_start(e, b"", b"", None, 0, 0)
    seen = []
    assert vm.zbrt_run(h) == ZBRT_REQS
    r1, a1 = _take(vm, h)
    r2, a2 = _take(vm, h)
    assert not vm.zbrt_take(h)
    seen += [(r1.fn, a1), (r2.fn, a2)]
    assert vm.zbrt_complete(h, r2.req_id, None, 0) == 0
    assert vm.zbrt_complete(h, r1.req_id, None, 0) == 0
    while (st := vm.zbrt_run(h)) == ZBRT_REQS:
        r, args = _take(vm, h)
        assert r.api == ZBRT_API_USER
        seen.append((r.fn, args))
        assert vm.zbrt_complete(h, r.req_id, None, 0) == 0
    assert st == ZBRT_DONE
    assert seen == [(1, (100,)), (2, (200,)), (3, (100,))]
    vm.zbrt_call_end(h)
    vm.zbrt_free(e)


# --- P4.3c: a call waits on time through the host ----------------------------

ZBRT_ON_TIME = 1


def _waits(vm, h):
    """Run `h` to its end, answering each WAIT at once; the delays seen."""
    delays = []
    while (st := vm.zbrt_run(h)) == ZBRT_WAIT:
        r, _ = _req(vm, h)
        assert (r.status, r.on) == (ZBRT_WAIT, ZBRT_ON_TIME)
        assert vm.zbrt_complete(h, r.req_id, None, 0) == ZBRT_E_STATE   # a WAIT takes no answer
        delays.append(r.delay)
    return st, delays


def test_a_timed_wait_returns_wait_with_its_delay(vm, eng):
    model = _code_model([Instr(Op.WAIT, imm=5), Instr(Op.WAIT, imm=7),
                         C(1, 3), Instr(Op.RET, args=(1,))])
    ref = run_image(eng, model.to_bytes())
    e = _load(vm, model)
    h = vm.zbrt_call_start(e, b"", b"", None, 0, 0)
    st, delays = _waits(vm, h)
    halted, now = ctypes.c_int(), ctypes.c_uint64()
    vm.zbrt_call_status(h, ctypes.byref(halted), ctypes.byref(now))
    assert (st, delays, now.value) == (ZBRT_DONE, [5, 7], ref.now)
    vm.zbrt_call_end(h)
    vm.zbrt_free(e)


def test_parallel_waits_give_the_gaps_between_wake_times(vm, eng):
    from zuspec.be.bc.model import CoroDescriptor
    SP = lambda t: Instr(Op.SPAWN, args=(t,))
    coros = [("main", [SP(1), SP(2), Instr(Op.JOIN, imm=0), Instr(Op.RET)]),
             ("A", [Instr(Op.WAIT, imm=4), Instr(Op.IMPORT, args=(1, _VOID)), Instr(Op.RET)]),
             ("B", [Instr(Op.WAIT, imm=9), Instr(Op.RET)])]
    model = ZbcModel(coros=[CoroDescriptor(name=n, code=c, blocks=[], frame_locals=[])
                            for n, c in coros], entry_coro=0)
    e = _load(vm, model)
    h = vm.zbrt_call_start(e, b"", b"", None, 0, 0)
    assert vm.zbrt_run(h) == ZBRT_WAIT and _req(vm, h)[0].delay == 4
    assert vm.zbrt_run(h) == ZBRT_REQS                # A, woken at 4
    r, _ = _take(vm, h)
    assert (r.api, r.fn) == (ZBRT_API_USER, 1)
    assert vm.zbrt_complete(h, r.req_id, None, 0) == 0
    assert vm.zbrt_run(h) == ZBRT_WAIT and _req(vm, h)[0].delay == 5
    assert vm.zbrt_run(h) == ZBRT_DONE
    halted, now = ctypes.c_int(), ctypes.c_uint64()
    vm.zbrt_call_status(h, ctypes.byref(halted), ctypes.byref(now))
    assert now.value == 9
    vm.zbrt_call_end(h)
    vm.zbrt_free(e)


@pytest.mark.parametrize("model", [_fact(5), _counter()], ids=["fact5", "counter"])
def test_a_call_without_timed_waits_never_waits(vm, model):
    e = _load(vm, model)
    h = vm.zbrt_call_start(e, b"", b"", None, 0, 0)
    assert _waits(vm, h) == (ZBRT_DONE, [])
    vm.zbrt_call_end(h)
    vm.zbrt_free(e)


def test_a_call_by_instance_path_reads_that_instances_fields(vm):
    """`comp_path` picks the instance (pssc.native `inst` lines, in the
    image's instance order): its fields are at that instance's base."""
    from zuspec.be.bc.model import EntryPoint
    from test_engine_components import _with_comps
    model = _with_comps([
        ("get", [Instr(Op.LD_COMP, args=(0, 0)), Instr(Op.RET, args=(0,))]),
        ("$comp_init", [C(0, 11), Instr(Op.ST_COMP, args=(0, 0)),
                        C(0, 22), Instr(Op.ST_COMP, args=(0, 2)), Instr(Op.RET)]),
    ])
    model.entries = {"sub_c::get": EntryPoint(coro=0, kind="function", returns=_U64)}
    model.profile = "debug"   # META is written in debug images only
    model.meta["pssc.native"] ="inst\t\ninst\tch[0]\n"
    e = _load(vm, model)
    assert _call(vm, e, "sub_c::get")[:2] == (ZBRT_DONE, 11)
    assert _call(vm, e, "sub_c::get", comp="ch[0]")[:2] == (ZBRT_DONE, 22)
    h = vm.zbrt_call_start(e, b"sub_c::get", b"ch[1]", b"", 0, 0)
    assert not h
    assert "no component instance 'ch[1]'" in json.loads(vm.zbrt_error(e, None))["message"]
    vm.zbrt_free(e)
