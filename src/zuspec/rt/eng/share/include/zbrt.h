/*
 * zbrt.h -- the engine's host ABI (be-bc docs/spec/host-abi.md).
 *
 * A host loads an image once (zbrt_load), builds its component tree
 * (zbrt_construct), then starts calls by entry name (zbrt_call_start) and
 * runs each to a status (zbrt_run).
 *
 * ABI 2 (F5.2b): zbrt_run runs a call to DONE or ERROR, or returns REQS
 * when a thread made a request of an API (mem: a register or memory access;
 * user: an import); zbrt_take gives it (once) and zbrt_complete(req_id)
 * answers it, and the next zbrt_run goes on from there. The C engine keeps
 * one request outstanding (several at once: M14); a run with it unanswered
 * returns WAIT on REQS. zbrt_request shows a WAIT's `on`/`delay` and a STOP.
 * message / error / fatal do not yield.
 * P4.3c: when no thread of a call is ready and one waits on time, zbrt_run
 * returns WAIT (on TIME, `delay` ticks); the host waits, then zbrt_run goes
 * on at that time. An ERROR's JSON says where it happened (coroutine, pc).
 * P4.4e: a call whose threads all wait on something only the host can change
 * returns WAIT (on EVENT) and keeps them; zbrt_notify queues a host event
 * that the next zbrt_run of any call takes (IRQ: start the handler named by
 * zbrt_set_irq; a kind with no handler ends that call in ERROR). A host with
 * nothing to notify reports the deadlock itself (rt-eng host.run_sync).
 *
 * Value ABI, as far as P4.3a needs it: arguments are `len / 8` little-endian
 * u64 leaves in `sig` order (the root frame's LD_ARG slots); a result is one
 * little-endian u64.
 */
#ifndef ZUSPEC_ZBRT_H
#define ZUSPEC_ZBRT_H

#include <stddef.h>
#include <stdint.h>
#include "zbc_interp.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ZBRT_ABI_VERSION 2

/* zbrt_run status */
enum {
    ZBRT_DONE   =  0,
    ZBRT_REQS   =  1,   /* 2, the old IMPORT, is unused */
    ZBRT_WAIT   =  3,
    ZBRT_STOP   =  4,
    ZBRT_ERROR  = -1
};

/* Return codes */
enum {
    ZBRT_OK      =  0,
    ZBRT_E_STATE = -2,   /* call made in the wrong state */
    ZBRT_E_ARGS  = -3,   /* bad entry, path or argument size */
    ZBRT_E_API   = -4,   /* reload refused */
    ZBRT_E_IMAGE = -5    /* bad image */
};
/* A6a2: a linked handler (zbrt_link) answers later, with zbrt_complete */
#define ZBRT_DEFER 1

/* zbrt_req_t.on, for WAIT */
/* TURN: a traversal queued behind the active one (host-abi.md "Concurrent
 * calls"); nothing ran */
enum { ZBRT_ON_TIME = 1, ZBRT_ON_EVENT = 2, ZBRT_ON_REQS = 3, ZBRT_ON_TURN = 4 };

/* zbrt_req_t.api; mem's fn is 0 read, 1 write; a user API's, the fn_id */
enum { ZBRT_API_MEM = 0, ZBRT_API_CONFIG = 1, ZBRT_API_SEQ = 2, ZBRT_API_USER = 16 };
#define ZBRT_NO_EXECUTOR 0xFFFFFFFFu

/* zbrt_notify kinds; host-fed channels (CHAN) have no handler yet */
enum { ZBRT_N_IRQ = 1, ZBRT_N_CHAN = 2 };
#define ZBRT_NOTES_MAX 64

/* A request (zbrt_take), or what a WAIT or STOP waits on (zbrt_request).
 * Its pointers are valid until it is completed or the call ends. */
typedef struct {
    int32_t        status;     /* ZBRT_REQS / ZBRT_WAIT / ZBRT_STOP */
    uint32_t       req_id;     /* REQS: unique among the call's outstanding */
    uint32_t       api;        /* ZBRT_API_* */
    uint32_t       fn;         /* mem: 0 read, 1 write; user: the import's fn_id */
    uint32_t       thread;     /* engine thread id (the debug stub's) */
    uint32_t       executor;   /* ZBRT_NO_EXECUTOR: none */
    uint32_t       kind;       /* mem: 0 read, 1 write */
    uint64_t       addr;
    uint32_t       size;       /* bytes: 1, 2, 4, 8 */
    uint64_t       data;       /* write data, little-endian u64 */
    uint32_t       reg_id;     /* 0xFFFFFFFF: not a register access / unknown */
    uint32_t       src_ref;    /* 0xFFFFFFFF: unknown */
    const char    *name;       /* the import's name (image IMPORT table), else NULL */
    const uint8_t *args;       /* value ABI: u64 leaves */
    size_t         args_len;
    uint32_t       blocking;
    uint32_t       has_ret;    /* the answer is one u64 (else empty) */
    uint32_t       on;         /* WAIT: ZBRT_ON_TIME / ZBRT_ON_EVENT */
    uint64_t       delay;      /* WAIT TIME: engine ticks (ps) */
    uint32_t       bound;      /* user: 1 = a call of a zbrt_bind function;
                                * fn is its coroutine, args its arguments */
    uint32_t       nret;       /* user: values the answer holds, 8 bytes each
                                * (0 none, 1 a scalar, n a struct's leaves) */
    const char    *stim_id;    /* A10c2: the asking action run's stimulus id ("" none) */
} zbrt_req_t;

typedef struct zbrt_s      zbrt_t;
typedef struct zbrt_call_s zbrt_call_t;

int           zbrt_abi_version(void);
zbrt_t      *zbrt_load(const uint8_t *img, size_t len, const char *opts);
int           zbrt_construct(zbrt_t *e, const char *root_type,
                              const uint8_t *args, size_t len);
/* Drop the component tree and build it again: a clean model for the next
 * test (call it with no call running). Constructs when nothing was. */
int           zbrt_fresh(zbrt_t *e, const char *root_type);
/* The text of the image's host metadata document `name` (debug images;
 * pssc writes them), or NULL. Valid while `e` is. */
const char   *zbrt_meta(zbrt_t *e, const char *name);
/* F5.4a: the executor id (EXEC row) of the executor instance at `path`, or
 * -1; and the path of executor `id` (NULL: none). Valid while `e` is. */
int           zbrt_exec_id(zbrt_t *e, const char *path);
const char   *zbrt_exec_path(zbrt_t *e, uint32_t id);
/* A2: the image catalog, the strings the Python engine gives. Each is ""
 * past the last. root_candidate: ROOT row i's type (the tree's root type
 * without ROOT); action_name: exported action i by qualified name, in name
 * order; action_field: field i of exported action `action` an override can
 * fix, as "<path> <type>" (NULL, with zbrt_error, when `action` is not
 * exported); instance_path/type: component instance i in pre-order (0 is
 * the root, path ""). Valid until the next of these calls on `e`. */
const char   *zbrt_root_candidate(zbrt_t *e, uint32_t i);
const char   *zbrt_action_name(zbrt_t *e, uint32_t i);
const char   *zbrt_action_field(zbrt_t *e, const char *action, uint32_t i);
const char   *zbrt_instance_path(zbrt_t *e, uint32_t i);
const char   *zbrt_instance_type(zbrt_t *e, uint32_t i);
/* A2: the API hashes as 16 hex digits, as pyvm gives them. api_hash: the
 * image's ("" if unset); import_hash: its import API's, less builtin APIs
 * ("" when the image lacks import signatures); import_sigs: each import as
 * "<qname> <hash>", ';'-joined; entry_hash: entry `sym`'s ("" if none).
 * api_id: an API's id by name (-1 for "*"; -1 with zbrt_error if none).
 * api_check: "" when the image has every function of `spec` (';'-separated
 * "comp::fn(p,q)[->r]") as given, else what differs. Strings valid until
 * the next query on `e`. */
/* APIs whose imports the host serves itself (","-joined names, as pssc's
 * HOST_APIS): left out of import_hash/import_sigs. NULL or "": none. */
void          zbrt_set_host_apis(zbrt_t *e, const char *names);
const char   *zbrt_api_hash(zbrt_t *e);
const char   *zbrt_import_hash(zbrt_t *e);
const char   *zbrt_import_sigs(zbrt_t *e);
const char   *zbrt_entry_hash(zbrt_t *e, const char *sym);
int           zbrt_api_id(zbrt_t *e, const char *name);
const char   *zbrt_api_check(zbrt_t *e, const char *spec);
/* A6: how many APIs a coroutine reachable from an entry, the image's entry
 * or construction calls with no handler for every executor, given the
 * host's links `linked` ("api:ctx;..."; -1 any API or context, -2 no
 * executor); zbrt_error names them ("no handler linked for mem: read32;
 * ..."). -1: a bad list. pyvm: CallTable.missing_links. */
int           zbrt_missing_links(zbrt_t *e, const char *linked);
/* A6a2: handler `fn` serves API `api` (-1: every API with no handler of its
 * own) for executor `ctx` (an EXEC id; -1 any; -2 no executor); NULL
 * unlinks. A non-blocking import whose API has one is called synchronously,
 * with no request (also while constructing): fn(ud, r, ret) writes the
 * answer's r->nret values to ret and returns ZBRT_OK; ZBRT_DEFER or another
 * status fails the import. A blocking import is still a request. pyvm:
 * CallTable.link. */
typedef int (*zbrt_handler_f)(void *ud, const zbrt_req_t *r, uint64_t *ret);
int           zbrt_link(zbrt_t *e, int64_t api, int64_t ctx, zbrt_handler_f fn, void *ud);
/* A7: listeners (host-abi.md "Listeners"). A listener hears, synchronously,
 * each call that ends in ERROR (sev ZBRT_SEV_ERROR; once, from the zbrt_run
 * that ends it). `error` is the call's zbrt_error JSON (message, file, line,
 * col, src_ref); entry is JSON-escaped. pyvm: CallTable.add_listener,
 * HostEvent. */
enum { ZBRT_SEV_ERROR = 1, ZBRT_SEV_FATAL = 2 };
typedef struct zbrt_event_s {
    int32_t     sev;
    uint32_t    call_id;      /* zbrt_call_id; 0: no one call's */
    const char *entry;
    const char *comp_path;    /* the instance it ran in ("" the root) */
    const char *error;
} zbrt_event_t;
typedef void (*zbrt_listener_f)(void *ud, const zbrt_event_t *ev);
int           zbrt_add_listener(zbrt_t *e, zbrt_listener_f fn, void *ud);
int           zbrt_remove_listener(zbrt_t *e, zbrt_listener_f fn, void *ud);
uint32_t      zbrt_call_id(zbrt_call_t *h);   /* from 1, per engine */
/* A7: answer outstanding request req_id with an error: the next zbrt_run
 * ends the call in ERROR with message msg (pyvm HostCall.fail). */
int           zbrt_fail(zbrt_call_t *h, uint32_t req_id, const char *msg);
/* A7a2: the fatal error the engine stopped on (its message), or "" for
 * none. After one, calls not yet run end in ERROR "refused: the engine
 * stopped on a fatal error: <msg>" until zbrt_new_obj builds a new tree;
 * listeners hear it as ZBRT_SEV_FATAL. */
const char   *zbrt_fatal(zbrt_t *e);
/* A7b: the same fatal as an ERROR JSON (message, file, line, ...), or ""
 * for none. */
const char   *zbrt_fatal_error(zbrt_t *e);
/* A8a1: a call is its own completion object (host-abi.md "Completion").
 * zbrt_done: 1 once it ended (DONE or ERROR, a fatal's release too);
 * zbrt_end_status: ZBRT_DONE / ZBRT_ERROR, ZBRT_E_STATE before; zbrt_on_done:
 * fn(ud, h, status) once, at the end, before that zbrt_run returns (at
 * once if over). */
typedef void (*zbrt_done_f)(void *ud, zbrt_call_t *h, int status);
int           zbrt_done(zbrt_call_t *h);
int           zbrt_end_status(zbrt_call_t *h);
int           zbrt_on_done(zbrt_call_t *h, zbrt_done_f fn, void *ud);
/* A8a2: the host's clock, in ticks (never backwards: ZBRT_E_STATE, "set_time(N)
 * is before M"); a call waiting on a timer due by then can run. zbrt_pending:
 * across the calls not ended, how many can run now, the requests outstanding
 * (issued, not completed) and the earliest timer (-1: none), as the
 * ZBRT_PEND_* mask (0: nothing pending; pyvm CallTable.pending). */
enum { ZBRT_PEND_READY = 1, ZBRT_PEND_REQS = 2, ZBRT_PEND_TIME = 4 };
int           zbrt_set_clock(zbrt_t *e, uint64_t ticks);
uint32_t      zbrt_pending(zbrt_t *e, uint32_t *ready, uint32_t *reqs, int64_t *next_time);
/* A8a3: run every call that can run (zbrt_pending's ready), one zbrt_run
 * each, in the order they were made, round after round until none can or
 * `budget` runs were made (0: no limit); returns the runs made. A request a
 * call issues is served by the handler linked for its API (zbrt_link): its
 * answer completes it; ZBRT_DEFER leaves it outstanding for the host to
 * complete later (zbrt_take gives it no more); another status fails it.
 * The rest wait for zbrt_take. pyvm: CallTable.step. */
int           zbrt_step(zbrt_t *e, uint32_t budget);
/* A8a4: a host loop driving `calls` (NULL, 0: every live call) found that
 * none can run, no timer is due and it has nothing to notify: the deadlock,
 * a fatal (zbrt_fatal) naming what each waits on; the listeners hear it and
 * every live call ends in ERROR with it. zbrt_step never decides it; pyvm:
 * run_calls. */
int           zbrt_deadlock(zbrt_t *e, zbrt_call_t *const *calls, uint32_t n);
/* F6.3a: the text of model string `idx` (a string argument of an import
 * arrives as this index), or NULL out of range. Valid while `e` is. */
const char   *zbrt_string(zbrt_t *e, uint32_t idx);
/* F5.5a: the event id (EVENT row; notify(ZBRT_N_CHAN, id, value)) of the
 * host-fed channel at instance `path`, or -1. */
int           zbrt_event_id(zbrt_t *e, const char *path);
/* F5.7: one WAIT TIME tick is 10^time_exp s (the DPI set_time stays fs)
 * (IDENT; -12 = ps, also for an image without IDENT). */
int           zbrt_time_exp(zbrt_t *e);
/* An action entry gets a zeroed object the call owns (freed by zbrt_call_end). */
zbrt_call_t *zbrt_call_start(zbrt_t *e, const char *entry, const char *comp_path,
                               const uint8_t *args, size_t len, uint64_t seed);
/* As zbrt_call_start, with an action object: `n_slots` fields in `slots`,
 * which the host owns and the call reads and writes until zbrt_call_end. */
zbrt_call_t *zbrt_call_start_obj(zbrt_t *e, const char *entry, const char *comp_path,
                                   const uint8_t *args, size_t len, uint64_t seed,
                                   uint64_t *slots, uint32_t n_slots);
/* A3: object handles (be-bc interp/handles.py `Handles`). new_obj: parent 0
 * builds the root's tree, else an action object under component handle
 * `parent`; new_obj/sub give a handle (> 0) or a ZBRT_E_* status. An action
 * object's call is zbrt_call_obj (method "" or its type); a component's, a
 * function by name. obj_field reads an action object after its call. */
int           zbrt_new_obj(zbrt_t *e, const char *type, int64_t parent, uint64_t seed);
int           zbrt_sub(zbrt_t *e, int64_t parent, const char *path);
zbrt_call_t *zbrt_call_obj(zbrt_t *e, int64_t obj, const char *method,
                             const uint8_t *args, size_t len);
int           zbrt_release_obj(zbrt_t *e, int64_t h);
int           zbrt_obj_field(zbrt_t *e, int64_t obj, const char *name, uint64_t *out);
/* A4: fix field `path` of action object `obj` to the value `text` names
 * (an integer literal, an enum item, true/false), in its later calls'
 * solves; parsed by the field's type and refused here (Handles.pin). */
int           zbrt_pin(zbrt_t *e, int64_t obj, const char *path, const char *text);
int           zbrt_run(zbrt_call_t *h);
const zbrt_req_t *zbrt_request(zbrt_call_t *h);
const zbrt_req_t *zbrt_take(zbrt_call_t *h);   /* the new request, or NULL */
int           zbrt_complete(zbrt_call_t *h, uint32_t req_id,
                             const uint8_t *data, size_t len);
size_t        zbrt_result(zbrt_call_t *h, uint8_t *buf, size_t cap);
void          zbrt_call_end(zbrt_call_t *h);
/* A5: call `h` was started inside request `req_id` of call `outer` (an
 * import's handler started it). A traversal so started that would queue
 * behind `outer`, the active traversal, ends in ERROR (self-wait) at its
 * next zbrt_run instead of waiting for itself. */
int           zbrt_call_inside(zbrt_call_t *h, zbrt_call_t *outer, uint32_t req_id);
/* F5.6: after DONE of an action entry's call (and before zbrt_call_end),
 * the value of its object's field `name` (as the ENTRY's obj layout names
 * it) in *out. ZBRT_E_STATE: not done; ZBRT_E_ARGS: no such field. */
int           zbrt_call_field(zbrt_call_t *h, const char *name, uint64_t *out);
const char   *zbrt_error(zbrt_t *e, zbrt_call_t *h);
void          zbrt_free(zbrt_t *e);

/* A host event, taken at the next zbrt_run of any call of `e` (call it
 * between engine calls). ZBRT_E_STATE: ZBRT_NOTES_MAX already queued. */
int           zbrt_notify(zbrt_t *e, uint32_t kind, uint32_t id, uint64_t value);

/* The function entry an IRQ notification starts, as a thread of its own in
 * the root component (NULL or "": none). ZBRT_E_ARGS: no such entry. */
int           zbrt_set_irq(zbrt_t *e, const char *entry);

/* Call `fn(ud, irq, seq)` when an interrupt handler started by an N_IRQ
 * notification returns (NULL: none). `seq` counts the handlers the engine
 * has started, from 1, in the order of their notifications; one still
 * running when its call ends is never reported. pyvm HostCall.on_done of
 * the handler call ctx.raise_irq returns. */
typedef void (*zbrt_irq_done_f)(void *ud, uint32_t irq, uint64_t seq);
void          zbrt_on_irq_done(zbrt_t *e, zbrt_irq_done_f fn, void *ud);

/* Bind (on != 0) or unbind coroutine `coro`: from the next call on, each
 * CALL of it is a user-API request with `bound` set that the host answers with
 * the function's result (zbrt_complete), in place of its body.
 * ZBRT_E_ARGS: no such coroutine. */
int           zbrt_bind(zbrt_t *e, uint32_t coro, int on);

/* Interim: the message callback, verbosity and import log every call of `e`
 * uses (NULL: none); its mem_access and import_returns are not used, as
 * imports and memory yield. The host keeps it alive. Events
 * (zbrt_set_events: message, import, access) now carry what the callback
 * and log did; this stays only to set the verbosity, until a run option does. */
void          zbrt_set_host(zbrt_t *e, zbc_host_t *host);

/* Hand the text of every later call's message(), print(), error() and
 * fatal() to `fn` (zbc_interp.h zbc_message_f; NULL: none), as it is
 * formatted; message() only at or below zbrt_load's `verbosity=N`. It wins
 * over zbrt_set_host's callback. The host keeps `ctx` alive. */
void          zbrt_set_message(zbrt_t *e, zbc_message_f fn, void *ctx);

/* Raise debug events into `sink` (zbc_events.h; NULL: none) in every later
 * call of `e`; which events, per coroutine, is the sink's zbc_ev_watch mask.
 * It wins over the events of zbrt_set_host's host. The host keeps it alive. */
void          zbrt_set_events(zbrt_t *e, struct zbc_ev_sink_s *sink);

/* The engine-side ZBC_* status and halting opcode of a call that ended in
 * ERROR, and its end time in ticks (for tests that compare with zbc_run). */
int           zbrt_call_status(zbrt_call_t *h, int *halted_op, uint64_t *now);

/* Interim, until state reads over events (P4.4): copy up to `cap` slots of the
 * component object (constructed by the first call) into `buf`; returns the
 * slot count, 0 if there is none yet. Slot i is the image's component field i. */
size_t        zbrt_comp_read(zbrt_t *e, uint64_t *buf, size_t cap);

/* Hot reload from a Python host (P4.6a): overwrite the first `n` slots of the
 * constructed component object with `buf` (N's state migrated into N+1);
 * returns the slots written, 0 before construction. Call with no call live. */
size_t        zbrt_comp_write(zbrt_t *e, const uint64_t *buf, size_t n);

/* Hot reload in C (P4.9e; be-bc docs/spec/host-abi.md, Reload): load `img` as
 * generation N+1 in place of N, now (call it with no call live). Refused with
 * ZBRT_E_API (zbrt_error's message starts with the reason: "api", "structure",
 * "bus" or "construct") when the entry points or imports change, when the
 * component tree's layout changes (same-layout only, for now), or when building
 * N+1's tree needs the host; N is then untouched. A constructed N's state
 * carries into N+1. Bindings, the interrupt handler and breakpoints are
 * cleared: set them again for N+1. ZBRT_E_IMAGE: a bad image. */
enum { ZBRT_R_STRICT = 1 };  /* refuse any change to the component tree */
int           zbrt_reload(zbrt_t *e, const uint8_t *img, size_t len, uint32_t flags);
/* The engine's generation: 1 at load, one more for each reload. */
uint64_t      zbrt_generation(zbrt_t *e);
/* A count that grows whenever a call makes progress (a thread run that was
 * not stuck, a host channel put); hosts compare it for change only, its
 * values differ from pyvm's VM.progress. */
uint64_t      zbrt_progress(zbrt_t *e);
/* A10c1: the stimulus ids of the action runs in flight, oldest first (pyvm
 * VM.in_flight), as a JSON list in buf (cap bytes, NUL-terminated); returns
 * the length the whole list needs. */
size_t        zbrt_in_flight(zbrt_t *e, char *buf, size_t cap);
/* A10c2: the bench reported something (pyvm VM.bench_report): `js` the
 * JSON object {severity, id, msg, keys}, `kind` "uvm", "bench", ... (""
 * "bench"). Ranks the actions in flight (a `keys.stim` or `pss#<id>` tag
 * first, then newest first), raises a `bench` event, counts an error or
 * fatal. 1 (fails the test; `line` gets the log's attribution line), 0
 * (recorded), -1 (not a JSON object). */
int           zbrt_report(zbrt_t *e, const char *kind, uint64_t t_fs, const char *js,
                          char *line, size_t cap);
/* Bench reports so far that fail a test (zbrt_report). */
long          zbrt_bench_failed(zbrt_t *e);

/* Debugging (P4.5a; be-bc docs/spec/host-abi.md, STOP). With debugging on,
 * a call's run stops at a breakpoint, on pause and after a step: zbrt_run
 * returns ZBRT_STOP and zbrt_dbg_stop says where; the host serves its
 * debugger, then resumes (zbrt_dbg_resume, or just zbrt_run: continue).
 * Breakpoints are (id, coro, pc) triples, pc in the coroutine; `verified[i]`
 * (may be NULL) says whether triple i names an instruction. */
typedef zbc_dbg_stop_t zbrt_stop_t;
enum { ZBRT_RESUME = 0, ZBRT_STEP_STMT = 1, ZBRT_STEP_INTO = 2, ZBRT_STEP_OUT = 3 };
int           zbrt_dbg_enable(zbrt_t *e, int on);
int           zbrt_dbg_set_breaks(zbrt_t *e, const uint32_t *id_coro_pc, uint32_t n,
                                   uint8_t *verified);
int           zbrt_dbg_pause(zbrt_t *e);
/* P4.5b2: access watches (replace the set; at most ZBC_DBG_MAX_WATCHES): a
 * watched access stops (reason WATCH) before the next instruction, with the
 * access in the stop record. Stop-on kinds (a mask; 0 = none, the default):
 * ZBRT_STOP_ON_ERROR stops (reason ERROR) where the run's first error
 * happened, frames still live; any resume then ends the call with it. */
typedef zbc_dbg_watch_t zbrt_watch_t;
enum { ZBRT_WATCH_R = 1, ZBRT_WATCH_W = 2, ZBRT_WATCH_RW = 3 };
enum { ZBRT_STOP_ON_ERROR = 1 };
int           zbrt_dbg_set_watches(zbrt_t *e, const zbrt_watch_t *w, uint32_t n);
int           zbrt_dbg_set_stop_on(zbrt_t *e, uint32_t kinds);
int           zbrt_dbg_resume(zbrt_call_t *h, int kind);
const zbrt_stop_t *zbrt_dbg_stop(zbrt_call_t *h);

/* Inspection while stopped (P4.5b): the live threads' ids (a thread's id is
 * its bottom frame's), a thread's frames innermost first, and one frame:
 * its coro, pc, depth, thread state and its registers, locals and call
 * arguments (pointers valid until the run goes on). The counts are the full
 * counts (up to `cap` filled); 0 when not stopped. Component fields:
 * zbrt_comp_read. Memory is the host's (a back-door read is the host's). */
typedef zbc_dbg_frame_t zbrt_frame_t;
uint32_t      zbrt_dbg_threads(zbrt_call_t *h, uint32_t *ids, uint32_t cap);
uint32_t      zbrt_dbg_frames(zbrt_call_t *h, uint32_t thread_id, zbrt_frame_t *out,
                               uint32_t cap);
int           zbrt_dbg_frame(zbrt_call_t *h, uint32_t frame_id, zbrt_frame_t *out);
/* The engine's image (names, statements, named locals), or NULL. */
const zbc_image_t *zbrt_image(zbrt_t *e);

/* The debug stub (be-bc docs/spec/debug-stub.md) in C, transport-agnostic:
 * requests and events are one-line JSON texts. The stub does not run calls:
 * the host's run thread calls zbrt_run, hands each ZBRT_STOP to
 * zbrt_stub_on_stop and reports the end with zbrt_stub_exited.
 *
 *   zbrt_stub_request: one request; returns its reply, owned by the stub
 *     and valid until the next request (requests are serialized). `attach`
 *     (entry true, the default) pauses the engine and replies once the run
 *     reached that first stop (error `timeout` after 10 s with none).
 *   zbrt_stub_wait_attached: for the run thread before its first
 *     zbrt_run: waits (up to timeout_ms) for a successful attach; 1:
 *     attached, 0: timed out, -1: the attach failed.
 *   zbrt_stub_on_stop: (run thread) a STOP of `h`: shows it and blocks
 *     until a request resumes it; 0: call zbrt_run again, 1: terminate was
 *     requested, end the run (then zbrt_stub_exited).
 *   zbrt_stub_exited: (run thread) the run ended: status "ok" / "error" /
 *     "terminated" ("ok" after a terminate request reads "terminated"),
 *     `message` may be NULL.
 *   zbrt_stub_next_event: the next event, waiting up to timeout_ms (< 0:
 *     forever); NULL if none. Owned by the stub, valid until the next call.
 *   zbrt_stub_set_backdoor: the host memory's back door for
 *     `backdoor_read` (peek returns 0 and the n-byte value in *out). */
typedef struct zbrt_stub_s zbrt_stub_t;
typedef int (*zbrt_peek_f)(void *ctx, uint64_t addr, uint32_t n, uint64_t *out);
zbrt_stub_t *zbrt_stub_new(zbrt_t *e);
void          zbrt_stub_free(zbrt_stub_t *s);
const char   *zbrt_stub_request(zbrt_stub_t *s, const char *json_line);
int           zbrt_stub_wait_attached(zbrt_stub_t *s, int timeout_ms);
int           zbrt_stub_on_stop(zbrt_stub_t *s, zbrt_call_t *h);
void          zbrt_stub_exited(zbrt_stub_t *s, const char *status, const char *message);
const char   *zbrt_stub_next_event(zbrt_stub_t *s, int timeout_ms);
const char   *zbrt_stub_state(zbrt_stub_t *s);
void          zbrt_stub_set_backdoor(zbrt_stub_t *s, zbrt_peek_f peek, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* ZUSPEC_ZBRT_H */
