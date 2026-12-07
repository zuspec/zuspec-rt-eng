/*
 * zbrt_host.c -- see zbrt.h.
 *
 * An engine owns a copy of the image and the component object, which lives
 * as long as the engine, so component state carries from call to call. Each
 * call owns a timebase that runs the entry's threads; it is dropped at
 * zbrt_call_end.
 */
#include "zbrt.h"
#include <strings.h>
#include "zbrt_json.h"
#include "zbc_engine.h"
#include "zbc_events.h"
#include "zbc_ops.h"
#include "zsp_alloc.h"
#include "zsp_timebase.h"
#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ZBRT_ERR_MAX 2048

enum { CALL_READY, CALL_DONE, CALL_ERROR };

struct zbrt_s {
    uint8_t     *data;          /* the engine's copy of the image */
    zbc_image_t  img;
    uint32_t     spin_stuck;    /* img.spin_stuck points here */
    uint64_t     progress;      /* img.progress points here; zbrt_progress */
    uint64_t    *cobj;          /* component object (img.cobj), or NULL */
    int          constructed;
    zbc_host_t  *host;
    uint32_t     verbosity;     /* zbrt_load's `verbosity=N`, with no host */
    uint64_t     step_limit;    /* zbrt_load's `step_limit=N` (zbc_host_t's) */
    uint32_t     seed_keyed;    /* keyed seeds: zbrt_load's `seed_mode` and SEEDKEY (zbc_host_t's) */
    struct zbc_ev_sink_s *events; /* zbrt_set_events, or NULL */
    zbc_message_f msg_fn;       /* zbrt_set_message, or NULL */
    void        *msg_ctx;
    uint32_t     irq_coro;      /* zbrt_set_irq's handler (0xFFFFFFFF: none) */
    zbrt_irq_done_f irq_done;   /* zbrt_on_irq_done, or NULL */
    void        *irq_done_ud;
    uint64_t     irq_seq;       /* handlers started so far (zbrt_on_irq_done's seq) */
    uint8_t     *bound;         /* zbrt_bind's, per coroutine, or NULL */
    uint32_t     n_notes;       /* zbrt_notify's, until the next zbrt_run */
    struct { uint32_t kind, id; uint64_t value; } notes[ZBRT_NOTES_MAX];
    zbc_dbg_t    dbg;           /* zbrt_dbg_*: breakpoints, pause, step */
    int          dbg_on;
    uint64_t     gen;           /* the generation, 1 at load; zbrt_reload adds one */
    struct zbrt_call_s *trav;  /* the traversal holding the slot, or NULL:
                                 * one runs at a time; others queue (A5) */
    uint64_t     next_qseq;     /* the last zbrt_call_s.qseq given */
    zsp_alloc_t  alloc;
    char        *qbuf;          /* the last catalog query's text (A2) */
    char        *host_apis;     /* zbrt_set_host_apis: ","-joined, or NULL */
    struct zbrt_obj_s *objs;    /* A3 object handles: objs[h], h from 1, never reused */
    uint32_t     n_objs, cap_objs;
    uint32_t     root_h;        /* the root's handle (0: no tree) */
    struct zbrt_call_s *live;   /* calls not ended (a root's release names them) */
    struct zbrt_link_s *links;  /* A6a2 zbrt_link's handlers */
    uint32_t     n_links;
    struct { zbrt_listener_f fn; void *ud; } *listeners;  /* A7 */
    uint32_t     n_listeners;
    uint32_t     next_call_id;  /* the last zbrt_call_s.id given */
    char         fatal_msg[ZBRT_ERR_MAX / 2];  /* A7a2: the fatal it stopped on ("" none) */
    zbc_stims_t  stims;         /* A10c1: stimulus ids, kept across calls */
    long         n_bench_fail;  /* A10c2: failing bench reports (zbrt_report) */
    char         fatal_err[ZBRT_ERR_MAX];      /* ... as an ERROR JSON */
    int          has_now;       /* A8a2 zbrt_set_clock: the host's clock, ticks */
    uint64_t     now;
    uint8_t     *top;           /* A9d: the image as loaded, while another root
                                 * candidate's nested image runs (else NULL) */
    zbc_image_t  top_img;       /* ... opened; the catalog lists its roots */
    int          run_started;   /* A9c2: a traversal ran $run_start on this tree;
                                 * $run_end clears it (pyvm shim run_started) */
    char         err[ZBRT_ERR_MAX];
};

struct zbrt_link_s { int64_t api, ctx; zbrt_handler_f fn; void *ud; };
struct zbrt_done_s { zbrt_done_f fn; void *ud; };

static void fatal(zbrt_t *e, uint32_t call_id, const char *entry, const char *comp,
                  const char *err);
static void fire_done(zbrt_call_t *h);

#define ZBRT_MAX_OUT 32

struct zbrt_call_s {
    zbrt_t        *e;
    int             noop;      /* nothing to run: DONE at once ($run_end) */
    int             hook;      /* A9c2: 1 $run_start runs before the entry, 2 it runs */
    uint32_t        entry_coro;   /* the entry, while hook != 0 */
    uint32_t        entry_cbase, entry_npins;   /* the entry's, while hook == 2 */
    uint64_t        seed;
    zsp_timebase_t *tb;
    zbc_result_t    res;
    uint64_t        args[ZBC_CALL_MAX_ARGS];
    uint32_t        pin_slot[ZBC_CALL_MAX_ARGS];   /* an action's arguments (F2.3b) */
    int64_t         pin_val[ZBC_CALL_MAX_ARGS];
    uint32_t        n_pins;
    uint64_t        spawn_budget;
    int             state;
    int             has_ret;
    zbc_host_t      host;       /* the engine's, with imports and memory yielding */
    zbc_yield_t     yield;      /* the pending request, in engine terms */
    zbrt_req_t     req;        /* its WAIT / STOP as zbrt_request shows it */
    uint32_t        next_req;   /* the last req_id given */
    /* A10b2: the requests open at once (parallel branches each in an
     * import), as zbrt_take / zbrt_request show them; used==0: free. */
    struct zbrt_out_s {
        int         used, taken, offered;   /* offered: to a linked handler */
        zbc_yield_t y;          /* the engine's request (thread, frame, kind, size) */
        zbrt_req_t  req;
        uint8_t     args[8 * ZBC_CALL_MAX_ARGS];
    } out[ZBRT_MAX_OUT];
    uint32_t        n_out;
    zbrt_req_t     wait_reqs;  /* zbrt_request after a WAIT on REQS */
    int             in_wait_reqs;
    char            call[96];   /* the entry's name, JSON-escaped ("" = the image's) */
    char            err[ZBRT_ERR_MAX];
    zbc_obj_t       obj;        /* the action object (zbrt_call_start_obj) */
    uint64_t       *own_slots;  /* ... when zbrt_call_start allocated it */
    const char     *layout;     /* the action entry's object layout (JSON), or NULL */
    int             traversal;  /* started on an action ENTRY (zbrt_s.trav) */
    uint64_t        qseq;       /* traversal: its place in the queue, from its
                                 * first zbrt_run (0: not run yet) */
    struct zbrt_call_s *in_outer; /* zbrt_call_inside: started inside request */
    uint32_t        in_rid;       /* in_rid of in_outer; read by the next run */
    uint32_t        obj_h;      /* the handle it runs on (zbrt_call_obj), or 0 */
    uint32_t        id;         /* in events (zbrt_event_t.call_id), from 1 */
    int             failed;     /* zbrt_fail: the next zbrt_run ends in ERROR */
    int             heard;      /* its ERROR went to the listeners */
    int             started;    /* zbrt_run has run it (a fatal refuses one not) */
    int             released;   /* ended by a fatal: zbrt_run gives its ERROR again */
    struct zbrt_done_s *done_fns;   /* A8a1 zbrt_on_done's, until fired */
    uint32_t        n_done;
    uint64_t        due;        /* A8a2: WAIT TIME: the tick its timer is due */
    uint64_t        idle_at;    /* ... WAIT TIME / EVENT: e->progress then */
    struct zbrt_call_s *next_live;
};

/* The host a run under `e` uses: the engine's messages, verbosity and import
 * log (zbrt_set_host), with imports and memory answered through `y`. */
/* A6a2: the handler linked for (api, executor), in pyvm's order (its own,
 * the API's any, any API's executor, any), or NULL. */
static const struct zbrt_link_s *link_of(zbrt_t *e, int64_t api, int64_t ex) {
    int64_t keys[4][2] = {{api, ex}, {api, -1}, {-1, ex}, {-1, -1}};
    for (int k = 0; k < 4; k++)
        for (uint32_t i = 0; i < e->n_links; i++)
            if (e->links[i].api == keys[k][0] && e->links[i].ctx == keys[k][1])
                return &e->links[i];
    return NULL;
}

/* zbc_yield_t.sync: a non-blocking import whose API has a handler is
 * answered by it now, with no request (pyvm HostCall.import_). */
static int link_sync(void *ctx, zbc_yield_t *y) {
    zbrt_t *e = (zbrt_t *)ctx;
    zbrt_req_t r;
    memset(&r, 0, sizeof(r));
    r.api = zbc_image_import_api(&e->img, y->fn_id, ZBRT_API_USER);
    r.executor = y->executor;
    const struct zbrt_link_s *l =
        link_of(e, r.api, y->executor == ZBRT_NO_EXECUTOR ? -2 : (int64_t)y->executor);
    if (l == NULL) return 0;
    uint8_t args[8 * ZBC_CALL_MAX_ARGS];
    for (uint32_t i = 0; i < y->n_args; i++)
        for (int b = 0; b < 8; b++) args[8 * i + b] = (uint8_t)(y->args[i] >> (8 * b));
    r.status = ZBRT_REQS;
    r.fn = y->fn_id;
    r.name = zbc_image_import_name(&e->img, y->fn_id);
    r.stim_id = zbc_frame_stim(y->frame);
    r.args = args;
    r.args_len = 8u * y->n_args;
    r.has_ret = (y->flags & ZBC_F_HAS_RET) ? 1u : 0u;
    r.nret = r.has_ret ? y->n_ret : 0u;
    r.reg_id = 0xFFFFFFFFu;
    r.src_ref = y->pc < e->img.code_count && e->img.code[y->pc].src_ref
                ? e->img.code[y->pc].src_ref : 0xFFFFFFFFu;
    uint64_t vals[ZBC_CALL_MAX_ARGS] = {0};
    int rc = l->fn(l->ud, &r, vals);
    const char *nm = r.name ? r.name : "?";
    if (rc == ZBRT_DEFER) {
        snprintf(y->err_text, sizeof(y->err_text),
                 "the handler linked for import %s deferred a non-blocking call", nm);
        return -1;
    }
    if (rc != ZBRT_OK) {
        snprintf(y->err_text, sizeof(y->err_text),
                 "the handler linked for import %s failed (%d)", nm, rc);
        return -1;
    }
    y->value = vals[0];
    for (uint32_t i = 0; i < r.nret && i < ZBC_CALL_MAX_ARGS; i++) y->values[i] = vals[i];
    return 1;
}

static void call_host(zbrt_t *e, zbc_host_t *host, zbc_yield_t *y) {
    memset(host, 0, sizeof(*host));
    if (e->host) {
        host->import_log = e->host->import_log;
        host->message    = e->host->message;
        host->msg_ctx    = e->host->msg_ctx;
        host->verbosity  = e->host->verbosity;
        host->events     = e->host->events;
    } else {
        host->verbosity  = e->verbosity;
    }
    if (e->events) host->events = e->events;
    if (e->msg_fn) {
        host->message = e->msg_fn;
        host->msg_ctx = e->msg_ctx;
    }
    host->step_limit = e->step_limit;
    host->seed_stream = !e->seed_keyed;
    memset(y, 0, sizeof(*y));
    y->err_coro = 0xFFFFFFFFu;
    y->err_solve = 0xFFFFFFFFu;
    y->err_act = 0xFFFFFFFFu;
    y->err_par = 0xFFFFFFFFu;
    y->err_infer_node = 0xFFFFFFFFu;
    host->yield = y;
    host->bound = e->bound;
    host->stims = &e->stims;
    if (e->n_links) {
        y->sync = link_sync;
        y->sync_ctx = e;
    }
    host->dbg = e->dbg_on ? &e->dbg : NULL;
    e->dbg.frames = NULL;   /* the last call's frames are gone */
    e->dbg.pend.n_hits = 0;
}

/* zbrt_error(NULL, NULL): why the last zbrt_load failed. */
static char g_load_err[ZBRT_ERR_MAX];

#define ZBC_STR_(x) #x
#define ZBC_STR(x) ZBC_STR_(x)

static const char *zbc_status_name(int st) {
    switch (st) {
    case ZBC_ERR_TOO_SMALL:      return "image too small";
    case ZBC_ERR_BAD_MAGIC:      return "bad magic";
    case ZBC_ERR_BAD_VERSION:
        return "bad format version (this engine reads .zbc " ZBC_STR(ZBC_VERSION_MAJOR)
               ".x: rebuild the image)";
    case ZBC_ERR_BAD_PROFILE:
        return "the image needs an extension profile (or an opcode of one) this "
               "engine does not implement";
    case ZBC_ERR_BAD_ABI:        return "bad ABI id";
    case ZBC_ERR_BAD_SECTIONS:   return "bad section table";
    case ZBC_ERR_NO_CODE:        return "no CODE section";
    case ZBC_ERR_NO_CORO:        return "no CORO section";
    case ZBC_ERR_UNSUPPORTED_OP: return "unsupported operation";
    case ZBC_ERR_BAD_ENTRY:      return "bad entry coroutine";
    case ZBC_ERR_STEP_LIMIT:     return "step limit exhausted";
    case ZBC_ERR_DIV_ZERO:       return "division by zero";
    case ZBC_ERR_SPAWN_LIMIT:    return "spawn limit exhausted";
    case ZBC_ERR_SELECT_NONE:    return "select: no eligible branch";
    case ZBC_ERR_SOLVE_UNSAT:    return "solve: unsatisfiable";
    case ZBC_ERR_SOLVE_FAIL:     return "solve: solver failure";
    case ZBC_ERR_COMP_INIT:      return "component tree not supported";
    case ZBC_ERR_CALL_DEPTH:     return "call depth exceeded";
    case ZBC_ERR_RUNTIME:        return "run-time error";
    case ZBC_ERR_DEADLOCK:       return "deadlock";
    case ZBC_ERR_COMP_UNCHOSEN:
        return "a component attribute is read before the action's solve "
               "chose its component instance (comp, LRM 13.4.5)";
    case ZBC_ERR_OOB_REG:        return "more registers than the engine has (ZBC_MAX_REGS)";
    case ZBC_ERR_OOB_LOCAL:      return "more locals than the engine has (ZBC_MAX_LOCALS)";
    default:                     return "engine error";
    }
}

/* Write the error JSON {"message", "status", "halted_op"} into `buf`.
 * Messages are engine-made and carry no quotes or backslashes, except the
 * entry name, which set_err_name escapes. */
static void set_err(char *buf, int status, int halted_op, const char *fmt, ...) {
    char msg[ZBRT_ERR_MAX / 2];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    snprintf(buf, ZBRT_ERR_MAX, "{\"message\":\"%s\",\"status\":%d,\"halted_op\":%d}",
             msg, status, halted_op);
}

static void json_escape(char *dst, size_t cap, const char *s) {
    size_t n = 0;
    for (; *s && n + 7 < cap; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') { dst[n++] = '\\'; dst[n++] = (char)c; }
        else if (c < 0x20) n += (size_t)snprintf(dst + n, cap - n, "\\u%04x", c);
        else dst[n++] = (char)c;
    }
    dst[n] = 0;
}

/* Append the source of global pc `gpc` (its coroutine's, if the instruction
 * has none) to error JSON `buf`: "src_ref", "file", "line", "col", as
 * set_call_err; nothing when the pc has no provenance. */
static void add_src(char *buf, const zbc_image_t *img, uint32_t gpc) {
    uint32_t coro = 0xFFFFFFFFu;
    for (uint32_t i = 0; i < img->coro_count; i++) {
        const zbc_coro *c = &img->coros[i];
        if (gpc >= c->code_start && gpc < c->code_start + c->code_count) { coro = i; break; }
    }
    const zbc_prov *p = zbc_image_prov(img, zbc_image_src_ref(img, coro, gpc));
    size_t n = strlen(buf);
    if (p == NULL || n == 0 || buf[n - 1] != '}') return;
    const char *path = zbc_image_file(img, p->file);
    char esc[196], file[200];
    if (path) {
        json_escape(esc, sizeof(esc), path);
        snprintf(file, sizeof(file), "\"%s\"", esc);
    } else {
        snprintf(file, sizeof(file), "null");
    }
    snprintf(buf + n - 1, ZBRT_ERR_MAX - (n - 1),
             ",\"src_ref\":%u,\"file\":%s,\"line\":%u,\"col\":%u}",
             (unsigned)zbc_image_src_ref(img, coro, gpc), file, (unsigned)p->line,
             (unsigned)p->col);
}

int zbrt_abi_version(void) { return ZBRT_ABI_VERSION; }

zbrt_t *zbrt_load(const uint8_t *img, size_t len, const char *opts) {
    /* opts: `verbosity=N`, the highest message() level a run with no host
     * (zbrt_set_host) reports (default 0: only NONE); `step_limit=N`, the
     * bytecode steps each frame may run (default ZBC_STEP_LIMIT; 0: no
     * limit, as on the Python VM); `seed_mode=keyed` (the default when the
     * image has SEEDKEY), children's seeds by what they traverse, not their
     * position (F3.9; explicit keyed needs SEEDKEY); `seed_mode=stream`, by
     * position */
    g_load_err[0] = 0;
    if (img == NULL) {
        set_err(g_load_err, ZBRT_E_IMAGE, 0, "no image");
        return NULL;
    }
    zbrt_t *e = (zbrt_t *)calloc(1, sizeof(zbrt_t));
    e->irq_coro = 0xFFFFFFFFu;
    e->gen = 1;
    const char *v = opts ? strstr(opts, "verbosity=") : NULL;
    if (v) e->verbosity = (uint32_t)strtoul(v + 10, NULL, 10);
    const char *sl = opts ? strstr(opts, "step_limit=") : NULL;
    if (sl) {
        uint64_t n = (uint64_t)strtoull(sl + 11, NULL, 10);
        e->step_limit = n ? n : ZBC_STEP_UNLIMITED;
    }
    const char *sm = opts ? strstr(opts, "seed_mode=") : NULL;
    int keyed_asked = sm && strncmp(sm + 10, "keyed", 5) == 0;
    e->seed_keyed = !(sm && strncmp(sm + 10, "stream", 6) == 0);
    e->data = (uint8_t *)malloc(len ? len : 1);
    memcpy(e->data, img, len);
    int rc = zbc_image_open(&e->img, e->data, len);
    if (rc != ZBC_OK) {
        set_err(g_load_err, ZBRT_E_IMAGE, 0, "bad image: %s (%d)", zbc_status_name(rc), rc);
        free(e->data);
        free(e);
        return NULL;
    }
    if (keyed_asked && !e->img.seed_keys) {
        set_err(g_load_err, ZBRT_E_IMAGE, 0,
                "seed_mode=keyed: the image has no seed keys (SEEDKEY)");
        free(e->data);
        free(e);
        return NULL;
    }
    if (!e->img.seed_keys) e->seed_keyed = 0;
    e->img.spin_stuck = &e->spin_stuck;
    e->img.progress = &e->progress;
    zsp_alloc_malloc_init(&e->alloc);
    return e;
}

void zbrt_set_host(zbrt_t *e, zbc_host_t *host) {
    if (e) e->host = host;
}

void zbrt_set_message(zbrt_t *e, zbc_message_f fn, void *ctx) {
    if (!e) return;
    e->msg_fn = fn;
    e->msg_ctx = ctx;
}

void zbrt_set_events(zbrt_t *e, struct zbc_ev_sink_s *sink) {
    if (e) e->events = sink;
}

/* zbc_image_check with the engine's host; sets `err` on refusal. */
static int check_image(zbrt_t *e, char *err) {
    int halted = 0;
    zbc_host_t host;
    zbc_yield_t y;
    call_host(e, &host, &y);
    int rc = zbc_image_check(&e->img, &host, &halted);
    if (rc == ZBC_ERR_UNSUPPORTED_OP && halted == ZBC_OP_HEAP) {
        /* heap.md s.9: name what the C engine lacks, not just the opcode. */
        set_err(err, ZBRT_E_IMAGE, halted, "image not runnable: heap ops (strings built at "
                "run time, list/map/set) are not supported by the C engine yet (M14)");
        return ZBRT_E_IMAGE;
    }
    if (rc == ZBC_ERR_UNSUPPORTED_OP && halted == ZBC_HALT_ADDR_CLAIM) {
        set_err(err, ZBRT_E_IMAGE, 0, "image not runnable: address claims (the run's "
                "claim ledger and contiguous placement) are not supported by the C engine yet (M14)");
        return ZBRT_E_IMAGE;
    }
    if (rc == ZBC_ERR_UNSUPPORTED_OP && halted == ZBC_HALT_INFER) {
        set_err(err, ZBRT_E_IMAGE, 0, "image not runnable: action inference (an inferred "
                "stream partner) is not supported by the C engine yet (M14)");
        return ZBRT_E_IMAGE;
    }
    if (rc == ZBC_ERR_UNSUPPORTED_OP && halted == ZBC_HALT_PICKS) {
        set_err(err, ZBRT_E_IMAGE, 0, "image not runnable: an action with several buffer "
                "inputs to pick is not supported by the C engine yet (M14)");
        return ZBRT_E_IMAGE;
    }
    if (rc == ZBC_ERR_UNSUPPORTED_OP && halted == ZBC_HALT_UID) {
        set_err(err, ZBRT_E_IMAGE, 0, "image not runnable: action uid numbering is not "
                "supported by the C engine yet (M14)");
        return ZBRT_E_IMAGE;
    }
    if (rc != ZBC_OK) {
        set_err(err, ZBRT_E_IMAGE, halted, "image not runnable: %s (%d)",
                zbc_status_name(rc), rc);
        return ZBRT_E_IMAGE;
    }
    return ZBRT_OK;
}

int zbrt_construct(zbrt_t *e, const char *root_type,
                    const uint8_t *args, size_t len) {
    (void)args;
    if (e == NULL) return ZBRT_E_ARGS;
    if (e->constructed) {
        set_err(e->err, ZBRT_E_STATE, 0, "already constructed");
        return ZBRT_E_STATE;
    }
    /* Other roots and constructor arguments come with P4.10 (instances). */
    if ((root_type != NULL && root_type[0] != 0) || len != 0) {
        set_err(e->err, ZBRT_E_ARGS, 0, "only the image's root, without arguments, is supported");
        return ZBRT_E_ARGS;
    }
    int rc = check_image(e, e->err);
    if (rc != ZBRT_OK) return rc;

    const zbc_comp *comp = e->img.comp;
    if (comp) {
        e->cobj = (uint64_t *)calloc(comp->n_slots ? comp->n_slots : 1, sizeof(uint64_t));
        e->img.cobj = e->cobj;
        if (comp->init_coro != 0xFFFFFFFFu) {
            zbc_result_t res = {ZBC_OK, 0, 0, 0};
            uint64_t budget = ZBC_SPAWN_LIMIT;
            zbc_host_t host;
            zbc_yield_t y;
            call_host(e, &host, &y);
            host.dbg = NULL;    /* construction never stops: a pending pause waits for the run */
            zsp_timebase_t *tb = zsp_timebase_create(&e->alloc, ZSP_TIME_PS);
            zsp_timebase_thread_create(
                tb, &zbc_interp_task, ZSP_THREAD_FLAGS_NONE,
                &e->img, (int)comp->init_coro, &res, (zbc_obj_t *)0, (uint32_t)0,
                &budget, &host, (uint64_t)0, (const uint64_t *)0, (uint32_t)0,
                &res, (uint32_t)0, ZBC_FRAME_ROOT);
            int yielded = zbc_drain_until(tb, &e->img, &res, &y);
            zsp_timebase_destroy(tb);
            zbc_stims_drop(&e->stims, &host);
            if (yielded) {
                /* Construction must not need the host: bind handles only. */
                free(e->cobj);
                e->cobj = NULL;
                e->img.cobj = NULL;
                /* pyvm HostCall._construct_yield's words */
                const char *nm = y.kind == ZBC_YIELD_IMPORT
                                 ? zbc_image_import_name(&e->img, y.fn_id) : NULL;
                char esc[256];
                json_escape(esc, sizeof(esc), nm ? nm : "?");
                if (y.kind != ZBC_YIELD_IMPORT)
                    set_err(e->err, ZBRT_ERROR, ZBC_OP_IMPORT,
                            "construct-yield: an access during construction");
                else if (y.flags & ZBC_F_BLOCKING)
                    set_err(e->err, ZBRT_ERROR, ZBC_OP_IMPORT,
                            "construct-yield: blocking import %s during construction", esc);
                else
                    set_err(e->err, ZBRT_ERROR, ZBC_OP_IMPORT,
                            "construct-yield: import %s with no linked handler (a non-blocking "
                            "import is called synchronously when its API has one: "
                            "CallTable.link) during construction", esc);
                if (y.kind == ZBC_YIELD_IMPORT) add_src(e->err, &e->img, y.pc);
                return -1;
            }
            if (res.status != ZBC_OK) {
                set_err(e->err, ZBRT_ERROR, res.halted_op, "construction failed: %s (%d)",
                        zbc_status_name(res.status), res.status);
                return -1;
            }
        }
    }
    e->constructed = 1;
    e->run_started = 0;   /* a new tree: its first traversal runs $run_start */
    return ZBRT_OK;
}

int zbrt_fresh(zbrt_t *e, const char *root_type) {
    if (e == NULL) return ZBRT_E_ARGS;
    free(e->cobj);
    e->cobj = NULL;
    e->img.cobj = NULL;
    e->constructed = 0;
    e->err[0] = 0;
    return zbrt_construct(e, root_type, NULL, 0);
}

const char *zbrt_meta(zbrt_t *e, const char *name) {
    return e ? zbc_image_meta(&e->img, name) : NULL;
}

int zbrt_exec_id(zbrt_t *e, const char *path) {
    if (e == NULL || path == NULL) return -1;
    for (uint32_t i = 0; i < e->img.exec_count; i++) {
        const char *p = zbc_image_str(&e->img, e->img.execs[i].path);
        if (p && !strcmp(p, path)) return (int)i;
    }
    return -1;
}

const char *zbrt_exec_path(zbrt_t *e, uint32_t id) {
    return e && id < e->img.exec_count
           ? zbc_image_str(&e->img, e->img.execs[id].path) : NULL;
}

/* A2: the image catalog, as the Python engine's shim gives it
 * (pssvm_dpi_shim.py root_candidate .. instance_type). */

/* `s` (n bytes) copied to the engine's query buffer, or "" out of memory. */
static const char *q_set(zbrt_t *e, const char *s, size_t n) {
    char *b = realloc(e->qbuf, n + 1);
    if (b == NULL) return "";
    memcpy(b, s, n);
    b[n] = 0;
    return e->qbuf = b;
}

/* The records of section `kind` (`esz` bytes each) and their count. */
static const void *q_sec(const zbc_image_t *img, uint32_t kind, size_t esz, uint32_t *count) {
    const zbc_section *s = zbc_find_section(img, kind);
    *count = 0;
    if (s == NULL || s->offset > img->size || s->size > img->size - s->offset
        || (uint64_t)s->count * esz > s->size)
        return NULL;
    *count = s->count;
    return img->data + s->offset;
}

/* Column `col` (0 path, 1 type) of instance `i` in LAYOUT; "" without one. */
static const char *q_inst(zbrt_t *e, uint32_t i, int col) {
    const zbc_comp *c = e ? e->img.comp : NULL;
    if (c == NULL || i >= c->n_inst) return "";
    uint32_t n;
    const zbc_layout *l = q_sec(&e->img, ZBC_SEC_LAYOUT, sizeof(zbc_layout), &n);
    const char *t = l && n && l->insts ? zbc_image_str(&e->img, l->insts) : NULL;
    if (t == NULL) return "";
    const char *r = "";
    jv x;
    if (jparse(&t, &x, 0) == 0 && x.t == J_ARR && (uint32_t)x.n == c->n_inst) {
        jv *row = &x.v[i];
        if (row->t == J_ARR && row->n == 2 && row->v[col].t == J_STR)
            r = q_set(e, row->v[col].s, strlen(row->v[col].s));
    }
    jfree(&x);
    return r;
}

const char *zbrt_instance_path(zbrt_t *e, uint32_t i) { return q_inst(e, i, 0); }
const char *zbrt_instance_type(zbrt_t *e, uint32_t i) { return q_inst(e, i, 1); }

const char *zbrt_root_candidate(zbrt_t *e, uint32_t i) {
    if (e == NULL) return "";
    uint32_t n;
    const zbc_image_t *top = e->top ? &e->top_img : &e->img;
    const zbc_rootent *r = q_sec(top, ZBC_SEC_ROOT, sizeof(zbc_rootent), &n);
    if (n) {
        const char *t = i < n ? zbc_image_str(top, r[i].type) : NULL;
        return t ? t : "";
    }
    return i == 0 ? q_inst(e, 0, 1) : "";
}

static int q_strcmp(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

/* The qualified name of exported action entry `x`, or NULL. */
static const char *q_exported(zbrt_t *e, const zbc_entry *x) {
    if (x->kind != ZBC_ENTRY_ACTION || !(x->flags & ZBC_ENTRY_F_EXPORTED) || !x->qname)
        return NULL;
    const char *q = zbc_image_str(&e->img, x->qname);
    return q && *q ? q : NULL;
}

const char *zbrt_action_name(zbrt_t *e, uint32_t i) {
    if (e == NULL || e->img.entry_count == 0) return "";
    const char **v = malloc(e->img.entry_count * sizeof(*v));
    if (v == NULL) return "";
    uint32_t n = 0, m = 0;
    for (uint32_t k = 0; k < e->img.entry_count; k++) {
        const char *q = q_exported(e, &e->img.entries[k]);
        if (q) v[n++] = q;
    }
    qsort(v, n, sizeof(*v), q_strcmp);
    for (uint32_t k = 0; k < n; k++)
        if (m == 0 || strcmp(v[m - 1], v[k])) v[m++] = v[k];
    const char *r = i < m ? v[i] : "";
    free(v);
    return r;
}

static int q_truthy(const jv *x) {
    return x != NULL && ((x->t == J_BOOL && x->b) || (x->t == J_INT && x->i)
                         || (x->t == J_STR && x->s[0]));
}

/* Descriptor `d` as PSS writes its type (handles.py type_text), for the
 * kinds an override can fix; 0 for any other kind. */
static int q_type_text(const jv *d, sbuf *s) {
    jv *k = jget((jv *)d, "kind");
    if (k == NULL || k->t != J_STR) return 0;
    if (!strcmp(k->s, "bool")) {
        sb_put(s, "bool", 4);
    } else if (!strcmp(k->s, "enum")) {
        jv *nm = jget((jv *)d, "enum"), *it = jget((jv *)d, "items");
        if (q_truthy(nm)) {
            sb_f(s, "enum %s", nm->s);
        } else {
            sb_put(s, "enum {", 6);
            for (int j = 0; it && it->t == J_ARR && j < it->n; j++) {
                const jv *row = &it->v[j];
                if (row->t == J_ARR && row->n >= 1 && row->v[0].t == J_STR)
                    sb_f(s, "%s%s", j ? ", " : "", row->v[0].s);
            }
            sb_put(s, "}", 1);
        }
    } else if (!strcmp(k->s, "int")) {
        jv *w = jget((jv *)d, "width");
        sb_f(s, "%s[%lld]", q_truthy(jget((jv *)d, "signed")) ? "int" : "bit",
             (long long)(jisint(w) && w->i ? w->i : 64));
    } else {
        return 0;
    }
    return 1;
}

const char *zbrt_action_field(zbrt_t *e, const char *action, uint32_t i) {
    if (e == NULL || action == NULL) return NULL;
    const zbc_entry *x = NULL;
    for (uint32_t k = 0; k < e->img.entry_count && x == NULL; k++) {
        const char *q = q_exported(e, &e->img.entries[k]);
        if (q && !strcmp(q, action)) x = &e->img.entries[k];
    }
    if (x == NULL) {
        set_err(e->err, ZBRT_E_ARGS, 0, "no exported action '%s'", action);
        return NULL;
    }
    const char *t = x->obj ? zbc_image_str(&e->img, x->obj) : NULL;
    if (t == NULL) return "";
    const char *r = "";
    jv o;
    if (jparse(&t, &o, 0) == 0 && o.t == J_ARR) {
        uint32_t n = 0;
        for (int j = 0; j < o.n; j++) {
            const jv *row = &o.v[j];
            if (row->t != J_ARR || row->n < 2 || row->v[0].t != J_STR
                || strchr(row->v[0].s, '$'))
                continue;
            sbuf s = {0};
            sb_f(&s, "%s ", row->v[0].s);
            if (q_type_text(&row->v[1], &s) && n++ == i) {
                r = q_set(e, s.b, s.n);
                free(s.b);
                break;
            }
            free(s.b);
        }
    }
    jfree(&o);
    return r;
}

/* A2: the API hashes and checks, as the Python engine's shim gives them
 * (pssvm_dpi_shim.py api_hash .. api_check; be-bc model.py api_hash_of ..
 * entry_hash_of). A hash is FNV-1a/64 of Python's
 * json.dumps(sort_keys=True, separators=(",", ":")); the image's JSON
 * strings are written that way, so their values are copied as they stand. */

static uint64_t q_fnv(const char *s, size_t n) {
    uint64_t h = 0xcbf29ce484222325ull;
    for (size_t i = 0; i < n; i++) h = (h ^ (unsigned char)s[i]) * 0x100000001b3ull;
    return h;
}

/* `t` as Python's json.dumps writes a string (ensure_ascii). */
static void q_jstr(sbuf *s, const char *t) {
    sb_put(s, "\"", 1);
    for (const unsigned char *p = (const unsigned char *)t; p && *p; p++) {
        unsigned c = *p;
        if (c == '"' || c == '\\') { char x[2] = {'\\', (char)c}; sb_put(s, x, 2); continue; }
        const char *esc = c == '\n' ? "\\n" : c == '\r' ? "\\r" : c == '\t' ? "\\t"
                        : c == '\b' ? "\\b" : c == '\f' ? "\\f" : NULL;
        if (esc) { sb_put(s, esc, 2); continue; }
        if (c < 0x20) { sb_f(s, "\\u%04x", c); continue; }
        if (c < 0x80) { sb_put(s, (const char *)p, 1); continue; }
        int k = c >= 0xf0 ? 3 : c >= 0xe0 ? 2 : 1;
        unsigned cp = c & (0x3f >> k);
        for (int j = 0; j < k && (p[1] & 0xc0) == 0x80; j++) cp = (cp << 6) | (*++p & 0x3f);
        if (cp > 0xffff) {
            cp -= 0x10000;
            sb_f(s, "\\u%04x\\u%04x", 0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
        } else {
            sb_f(s, "\\u%04x", cp);
        }
    }
    sb_put(s, "\"", 1);
}

/* Image string `id` as a JSON string, or null for 0. */
static void q_jsid(zbrt_t *e, sbuf *s, uint32_t id) {
    const char *t = id ? zbc_image_str(&e->img, id) : NULL;
    if (t) q_jstr(s, t); else sb_put(s, "null", 4);
}

/* `h` (or 1 for 0) as 16 hex digits in the query buffer. */
static const char *q_hex(zbrt_t *e, uint64_t h) {
    char b[17];
    snprintf(b, sizeof(b), "%016llx", (unsigned long long)(h ? h : 1));
    return q_set(e, b, 16);
}

const char *zbrt_api_hash(zbrt_t *e) {
    if (e == NULL) return "";
    uint64_t h = 0;
    if (e->img.ident) {
        h = e->img.ident->api_hash;
    } else {
        uint32_t n;
        const zbc_rootent *r = q_sec(&e->img, ZBC_SEC_ROOT, sizeof(zbc_rootent), &n);
        if (n) h = r[0].api_hash;
    }
    return h ? q_hex(e, h) : "";
}

/* One import of the import API (model.py import_api_of). */
typedef struct { const char *q; char *sig; } q_imp;

static int q_impcmp(const void *a, const void *b) {
    return strcmp(((const q_imp *)a)->q, ((const q_imp *)b)->q);
}

/* Whether API `name` is one zbrt_set_host_apis names (the host serves it). */
static int q_host_api(zbrt_t *e, const char *name) {
    size_t n = name ? strlen(name) : 0;
    for (const char *p = e->host_apis; n && p && *p;) {
        const char *c = strchr(p, ',');
        size_t k = c ? (size_t)(c - p) : strlen(p);
        if (k == n && !strncmp(p, name, n)) return 1;
        p = c ? c + 1 : NULL;
    }
    return 0;
}

void zbrt_set_host_apis(zbrt_t *e, const char *names) {
    if (e == NULL) return;
    free(e->host_apis);
    e->host_apis = names && *names ? strdup(names) : NULL;
}

/* The import API by qualified name, sorted, each with its signature as
 * canonical JSON (the _IMPORT_API_KEYS); -1 when the image has imports but
 * not their signatures (a release image). Free with q_imps_free. */
static int q_imps(zbrt_t *e, q_imp **out) {
    *out = NULL;
    uint32_t n, na, nsig = 0;
    const zbc_impent *r = q_sec(&e->img, ZBC_SEC_IMPORT, sizeof(zbc_impent), &n);
    const zbc_apient *a = q_sec(&e->img, ZBC_SEC_API, sizeof(zbc_apient), &na);
    q_imp *v = calloc(n ? n : 1, sizeof(*v));
    if (v == NULL) return -1;
    int m = 0;
    for (uint32_t i = 0; i < n; i++) {
        const char *st = r[i].sig ? zbc_image_str(&e->img, r[i].sig) : NULL;
        if (st == NULL) continue;
        nsig++;
        int skip = 0;
        for (uint32_t j = 0; r[i].api != 0xFFFFFFFFu && j < na; j++)
            if (a[j].id == r[i].api
                && (a[j].kind == ZBC_API_BUILTIN
                    || q_host_api(e, zbc_image_str(&e->img, a[j].name))))
                skip = 1;
        const char *q = r[i].qname ? zbc_image_str(&e->img, r[i].qname) : NULL;
        if (q == NULL || !*q) q = zbc_image_str(&e->img, r[i].name);
        jv d;
        const char *t = st;
        if (skip || q == NULL || jparse(&t, &d, 0) != 0 || d.t != J_OBJ) {
            if (!skip && q) jfree(&d);
            continue;
        }
        /* the keys in sorted order; blocking always, target/solve when set */
        static const char *const keys[] = {"arg_types", "blocking", "params", "ret_type",
                                           "ret_types", "returns", "solve", "string_at",
                                           "target"};
        sbuf s = {0};
        sb_put(&s, "{", 1);
        int first = 1;
        for (size_t k = 0; k < sizeof(keys) / sizeof(*keys); k++) {
            const char *val = NULL;
            size_t vn = 0;
            uint32_t f = !strcmp(keys[k], "blocking") ? ZBC_IMP_F_BLOCKING
                       : !strcmp(keys[k], "target") ? ZBC_IMP_F_TARGET
                       : !strcmp(keys[k], "solve") ? ZBC_IMP_F_SOLVE : 0;
            if (f) {
                if (f != ZBC_IMP_F_BLOCKING && !(r[i].flags & f)) continue;
                val = r[i].flags & f ? "true" : "false";
                vn = strlen(val);
            } else {
                jv *x = jget(&d, keys[k]);
                if (x == NULL) continue;
                val = x->raw, vn = x->rawlen;
            }
            if (!first) sb_put(&s, ",", 1);
            first = 0;
            q_jstr(&s, keys[k]);
            sb_put(&s, ":", 1);
            sb_put(&s, val, vn);
        }
        sb_put(&s, "}", 1);
        jfree(&d);
        /* a later row of the same name replaces an earlier one (a dict) */
        int j = 0;
        while (j < m && strcmp(v[j].q, q)) j++;
        if (j == m) m++; else free(v[j].sig);
        v[j].q = q, v[j].sig = s.b;
    }
    if (n && !nsig) { free(v); return -1; }
    qsort(v, m, sizeof(*v), q_impcmp);
    *out = v;
    return m;
}

static void q_imps_free(q_imp *v, int m) {
    for (int i = 0; i < m; i++) free(v[i].sig);
    free(v);
}

const char *zbrt_import_hash(zbrt_t *e) {
    q_imp *v;
    int m = e ? q_imps(e, &v) : -1;
    if (m < 0) return "";
    sbuf s = {0};
    sb_put(&s, "[", 1);
    for (int i = 0; i < m; i++) {
        sb_put(&s, i ? ",[" : "[", i ? 2 : 1);
        q_jstr(&s, v[i].q);
        sb_put(&s, ",", 1);
        sb_put(&s, v[i].sig, strlen(v[i].sig));
        sb_put(&s, "]", 1);
    }
    sb_put(&s, "]", 1);
    const char *r = q_hex(e, q_fnv(s.b, s.n));
    free(s.b);
    q_imps_free(v, m);
    return r;
}

const char *zbrt_import_sigs(zbrt_t *e) {
    q_imp *v;
    int m = e ? q_imps(e, &v) : -1;
    if (m < 0) return "";
    sbuf s = {0};
    sb_put(&s, "", 0);
    for (int i = 0; i < m; i++) {
        uint64_t h = q_fnv(v[i].sig, strlen(v[i].sig));
        if (i) sb_put(&s, ";", 1);
        sb_put(&s, v[i].q, strlen(v[i].q));
        sb_f(&s, " %016llx", (unsigned long long)(h ? h : 1));
    }
    const char *r = q_set(e, s.b ? s.b : "", s.n);
    free(s.b);
    q_imps_free(v, m);
    return r;
}

/* The entry named `sym` (the last of that name, as a dict keeps it), or NULL. */
static const zbc_entry *q_entry(zbrt_t *e, const char *sym) {
    const zbc_entry *x = NULL;
    for (uint32_t k = 0; e && sym && k < e->img.entry_count; k++) {
        const char *nm = zbc_image_str(&e->img, e->img.entries[k].name);
        if (nm && !strcmp(nm, sym)) x = &e->img.entries[k];
    }
    return x;
}

const char *zbrt_entry_hash(zbrt_t *e, const char *sym) {
    const zbc_entry *x = q_entry(e, sym);
    if (x == NULL) return "";
    /* [sym, kind, comp_type, params, returns, fixed] */
    sbuf s = {0};
    sb_put(&s, "[", 1);
    q_jstr(&s, sym);
    sb_f(&s, ",\"%s\",", x->kind == ZBC_ENTRY_FUNCTION ? "function" : "action");
    q_jsid(e, &s, x->comp_type);
    const char *t = x->sig ? zbc_image_str(&e->img, x->sig) : NULL;
    jv d;
    int ok = t && jparse(&t, &d, 0) == 0;
    jv *p = ok ? jget(&d, "params") : NULL, *rt = ok ? jget(&d, "returns") : NULL;
    sb_put(&s, ",", 1);
    if (p) sb_put(&s, p->raw, p->rawlen); else sb_put(&s, "[]", 2);
    sb_put(&s, ",", 1);
    if (rt) sb_put(&s, rt->raw, rt->rawlen); else sb_put(&s, "null", 4);
    if (ok) jfree(&d);
    const char *fx = x->fixed ? zbc_image_str(&e->img, x->fixed) : NULL;
    sb_f(&s, ",%s]", fx && *fx ? fx : "[]");
    const char *r = q_hex(e, q_fnv(s.b, s.n));
    free(s.b);
    return r;
}

int zbrt_api_id(zbrt_t *e, const char *name) {
    if (e == NULL || name == NULL) return -1;
    if (!strcmp(name, "*")) return -1;
    uint32_t n;
    const zbc_apient *a = q_sec(&e->img, ZBC_SEC_API, sizeof(zbc_apient), &n);
    for (uint32_t j = 0; j < n; j++) {
        const char *nm = zbc_image_str(&e->img, a[j].name);
        if (nm && !strcmp(nm, name)) return (int)a[j].id;
    }
    if (!strcmp(name, "mem")) return ZBRT_API_MEM;
    if (!strcmp(name, "config")) return ZBRT_API_CONFIG;
    if (!strcmp(name, "seq")) return ZBRT_API_SEQ;
    set_err(e->err, ZBRT_E_ARGS, 0, "no API named '%s' in the image", name);
    return -1;
}

/* A6: one import a reachable coroutine calls, by API. */
typedef struct { uint32_t api; const char *name; char buf[24]; } q_use;
#define Q_NAME(u) ((u)->name ? (u)->name : (u)->buf)   /* NULL: in buf */

static int q_usecmp(const void *a, const void *b) {
    const q_use *x = a, *y = b;
    if (x->api != y->api) return x->api < y->api ? -1 : 1;
    return strcmp(Q_NAME(x), Q_NAME(y));
}

/* The imports the coroutines reachable from an entry, the image's entry
 * or construction call (pyvm handles.py reachable_uses), sorted by API
 * then name, duplicates kept; their count, or -1. */
static int q_uses(zbrt_t *e, q_use **out) {
    const zbc_image_t *img = &e->img;
    uint32_t ni, nc = img->coro_count;
    const zbc_impent *r = q_sec(img, ZBC_SEC_IMPORT, sizeof(zbc_impent), &ni);
    uint8_t *seen = calloc(nc ? nc : 1, 1);
    uint32_t *todo = NULL, ntodo = 0, cap = 0;
    q_use *v = NULL;
    int m = 0, vcap = 0;
#define Q_PUSH(k) do { if (ntodo == cap) { cap = cap ? 2 * cap : 64; \
        todo = realloc(todo, cap * sizeof(*todo)); } todo[ntodo++] = (k); } while (0)
    for (uint32_t k = 0; k < img->entry_count; k++) Q_PUSH(img->entries[k].coro);
    Q_PUSH(img->entry_coro);
    if (img->comp && img->comp->init_coro != 0xFFFFFFFFu) Q_PUSH(img->comp->init_coro);
    while (ntodo) {
        uint32_t k = todo[--ntodo];
        if (k >= nc || seen[k]) continue;
        seen[k] = 1;
        const zbc_coro *c = &img->coros[k];
        for (uint32_t pc = 0; pc < c->code_count && c->code_start + pc < img->code_count; pc++) {
            const zbc_instr *in = &img->code[c->code_start + pc];
            if (in->op == ZBC_OP_CALL || in->op == ZBC_OP_SPAWN || in->op == ZBC_OP_INVOKE) {
                Q_PUSH(in->arg0);
            } else if (in->op == ZBC_OP_SELECT && in->arg0 < img->select_count) {
                const zbc_select *s = &img->selects[in->arg0];
                for (uint32_t b = 0; b < s->n_branches
                     && s->oplist_off + b < img->oplist_count; b++)
                    Q_PUSH(img->oplist[s->oplist_off + b]);
            } else if (in->op == ZBC_OP_IMPORT) {
                uint32_t fn = in->arg0;
                if (fn >= ZBC_BUILTIN_BASE && !(fn >= ZBC_BUILTIN_MEM_FIRST
                                                && fn <= ZBC_BUILTIN_MEM_LAST))
                    continue;
                if (m == vcap) { vcap = vcap ? 2 * vcap : 16; v = realloc(v, vcap * sizeof(*v)); }
                q_use *u = &v[m++];
                if (fn >= ZBC_BUILTIN_BASE) {   /* read8..64, then write8..64 */
                    uint32_t i = fn - ZBC_BUILTIN_MEM_FIRST;
                    snprintf(u->buf, sizeof(u->buf), "%s%d", i < 4 ? "read" : "write",
                             8 << (i & 3));
                    u->api = ZBRT_API_MEM, u->name = NULL;   /* buf, below */
                    continue;
                }
                u->api = ZBRT_API_USER, u->name = NULL;
                const char *nm = NULL;
                for (uint32_t j = 0; r && j < ni; j++) {
                    if (r[j].fn_id != fn) continue;
                    nm = zbc_image_str(img, r[j].name);   /* pyvm: the short name */
                    if (r[j].api != 0xFFFFFFFFu) u->api = r[j].api;
                }
                u->name = nm;
                if (nm == NULL) snprintf(u->buf, sizeof(u->buf), "fn %u", fn);
            }
        }
    }
#undef Q_PUSH
    free(todo);
    free(seen);
    if (m) qsort(v, m, sizeof(*v), q_usecmp);
    *out = v;
    return m;
}

/* Whether `links` (api, ctx pairs; -1 any, -2 no executor) give API `api`
 * a handler for executor `ctx` (pyvm CallTable.handler). */
static int q_linked(const int64_t *links, int nl, int64_t api, int64_t ctx) {
    const int64_t keys[4][2] = {{api, ctx}, {api, -1}, {-1, ctx}, {-1, -1}};
    for (int k = 0; k < 4; k++)
        for (int i = 0; i < nl; i++)
            if (links[2 * i] == keys[k][0] && links[2 * i + 1] == keys[k][1]) return 1;
    return 0;
}

int zbrt_link(zbrt_t *e, int64_t api, int64_t ctx, zbrt_handler_f fn, void *ud) {
    if (e == NULL || api < -1 || ctx < -2) return ZBRT_E_ARGS;
    uint32_t i = 0;
    while (i < e->n_links && !(e->links[i].api == api && e->links[i].ctx == ctx)) i++;
    if (fn == NULL) {
        if (i < e->n_links) e->links[i] = e->links[--e->n_links];
        return ZBRT_OK;
    }
    if (i == e->n_links) {
        struct zbrt_link_s *n = realloc(e->links, (e->n_links + 1) * sizeof(*n));
        if (n == NULL) return ZBRT_E_ARGS;
        e->links = n;
        e->n_links++;
    }
    e->links[i] = (struct zbrt_link_s){api, ctx, fn, ud};
    return ZBRT_OK;
}

int zbrt_missing_links(zbrt_t *e, const char *linked) {
    if (e == NULL) return -1;
    int64_t *links = NULL;
    int nl = 0;
    for (const char *p = linked ? linked : ""; *p;) {
        char *end;
        long long a = strtoll(p, &end, 10);
        if (end == p || *end != ':') goto bad;
        p = end + 1;
        long long c = strtoll(p, &end, 10);
        if (end == p || (*end && *end != ';')) goto bad;
        p = *end ? end + 1 : end;
        links = realloc(links, (size_t)(nl + 1) * 2 * sizeof(*links));
        links[2 * nl] = a, links[2 * nl + 1] = c, nl++;
    }
    q_use *v;
    int m = q_uses(e, &v);
    sbuf s = {0};
    sb_put(&s, "", 0);
    int missing = 0;
    uint32_t na;
    const zbc_apient *ap = q_sec(&e->img, ZBC_SEC_API, sizeof(zbc_apient), &na);
    for (int i = 0; i < m;) {
        int j = i;
        while (j < m && v[j].api == v[i].api) j++;
        int64_t api = v[i].api;
        /* (api, any) or (any, any) covers it; else every executor and none */
        int ok = 0;
        for (int k = 0; k < nl; k++)
            if (links[2 * k + 1] == -1 && (links[2 * k] == api || links[2 * k] == -1)) ok = 1;
        if (!ok) {
            ok = q_linked(links, nl, api, -2);
            for (uint32_t x = 0; ok && x < e->img.exec_count; x++)
                ok = q_linked(links, nl, api, x);
        }
        if (!ok) {
            const char *nm = api == ZBRT_API_MEM ? "mem" : NULL;
            for (uint32_t k = 0; nm == NULL && ap && k < na; k++)
                if (ap[k].id == (uint32_t)api) nm = zbc_image_str(&e->img, ap[k].name);
            if (missing++) sb_put(&s, "; ", 2);
            if (nm) sb_f(&s, "%s: ", nm); else sb_f(&s, "api %lld: ", (long long)api);
            for (int k = i; k < j; k++)
                if (k == i || strcmp(Q_NAME(&v[k]), Q_NAME(&v[k - 1])))
                    sb_f(&s, "%s%s", k == i ? "" : ", ", Q_NAME(&v[k]));
        }
        i = j;
    }
    if (missing) set_err(e->err, ZBRT_E_ARGS, 0, "no handler linked for %s", s.b);
    free(s.b);
    free(v);
    free(links);
    return missing;
bad:
    free(links);
    set_err(e->err, ZBRT_E_ARGS, 0, "bad link list '%s' (api:ctx;...)", linked);
    return -1;
}

const char *zbrt_api_check(zbrt_t *e, const char *spec) {
    if (e == NULL || spec == NULL) return "";
    sbuf out = {0};
    sb_put(&out, "", 0);
    char *buf = strdup(spec), *save = NULL;
    for (char *line = strtok_r(buf, ";", &save); line; line = strtok_r(NULL, ";", &save)) {
        char *lp = strchr(line, '('), *rp = lp ? strchr(lp + 1, ')') : NULL;
        const char *want = "", *ret = "";
        if (lp) { *lp = 0; want = lp + 1; }
        if (rp) { *rp = 0; ret = rp + 1; }
        const char *sym = line;
        const char *sep = out.n ? "; " : "";
        const zbc_entry *x = q_entry(e, sym);
        if (x == NULL || x->kind != ZBC_ENTRY_FUNCTION) {
            sb_f(&out, "%s%s: not in the image", sep, sym);
            continue;
        }
        /* the image's parameter names, comma-joined */
        sbuf have = {0};
        sb_put(&have, "", 0);
        const char *t = x->sig ? zbc_image_str(&e->img, x->sig) : NULL;
        jv d;
        int ok = t && jparse(&t, &d, 0) == 0;
        jv *p = ok ? jget(&d, "params") : NULL, *rv = ok ? jget(&d, "returns") : NULL;
        for (int j = 0; p && p->t == J_ARR && j < p->n; j++)
            if (p->v[j].t == J_ARR && p->v[j].n >= 1 && p->v[j].v[0].t == J_STR)
                sb_f(&have, "%s%s", j ? "," : "", p->v[j].v[0].s);
        int has_ret = rv != NULL && rv->t != J_NULL;
        /* the facade's, empty names dropped */
        sbuf w = {0};
        sb_put(&w, "", 0);
        for (const char *q = want; *q;) {
            const char *c = strchr(q, ',');
            size_t len = c ? (size_t)(c - q) : strlen(q);
            if (len) { if (w.n) sb_put(&w, ",", 1); sb_put(&w, q, len); }
            q += len + (c != NULL);
        }
        if (strcmp(have.b, w.b))
            sb_f(&out, "%s%s: parameters (", sep, sym), sb_put(&out, have.b, have.n),
            sb_put(&out, ") in the image, (", 17), sb_put(&out, w.b, w.n),
            sb_put(&out, ") in the facade", 15);
        else if (has_ret != !strcmp(ret, "->r"))
            sb_f(&out, "%s%s: %s", sep, sym, has_ret
                 ? "returns a value in the image, not in the facade"
                 : "returns nothing in the image");
        free(have.b);
        free(w.b);
        if (ok) jfree(&d);
    }
    free(buf);
    const char *r = q_set(e, out.b, out.n);
    free(out.b);
    return r;
}

const char *zbrt_string(zbrt_t *e, uint32_t idx) {
    const zbc_msgtab *mt = e ? e->img.msgtab : NULL;
    return mt && idx < mt->n_model_strings
           ? e->img.msgstrb + e->img.msgstr_off[idx] : NULL;
}

int zbrt_event_id(zbrt_t *e, const char *path) {
    if (e == NULL || path == NULL) return -1;
    for (uint32_t i = 0; i < e->img.event_count; i++) {
        const char *p = zbc_image_str(&e->img, e->img.events[i].path);
        if (p && !strcmp(p, path)) return (int)i;
    }
    return -1;
}

int zbrt_time_exp(zbrt_t *e) {
    if (e == NULL || e->img.ident == NULL
            || e->img.ident_size < sizeof(zbc_ident)) return -12;
    return (int32_t)e->img.ident->time_exp;
}

size_t zbrt_comp_read(zbrt_t *e, uint64_t *buf, size_t cap) {
    if (e == NULL || e->cobj == NULL || e->img.comp == NULL) return 0;
    size_t n = e->img.comp->n_slots;
    if (buf != NULL) memcpy(buf, e->cobj, (n < cap ? n : cap) * sizeof(uint64_t));
    return n;
}

size_t zbrt_comp_write(zbrt_t *e, const uint64_t *buf, size_t n) {
    if (e == NULL || e->cobj == NULL || e->img.comp == NULL || buf == NULL) return 0;
    size_t m = e->img.comp->n_slots;
    if (n < m) m = n;
    memcpy(e->cobj, buf, m * sizeof(uint64_t));
    return m;
}

/* Whether N's and N+1's component objects lay out alike: the same instances
 * at the same bases and the same slot count (so N's slots carry over). */
static int same_layout(const zbc_image_t *a, const zbc_image_t *b) {
    if (a->comp == NULL || b->comp == NULL) return a->comp == b->comp;
    if (a->comp->n_slots != b->comp->n_slots || a->comp->n_inst != b->comp->n_inst) return 0;
    return memcmp(a->comp_bases, b->comp_bases, 4ull * a->comp->n_inst) == 0;
}

/* One `inst\t<path>\t<type>\t<base>\t<end>\t<sig>` line of an image's
 * `pssc.native` META (be-bc generations.native_inst_lines); older images
 * give the path only (`full` is then 0). */
typedef struct {
    const char *path, *typ, *sig;
    size_t      pl, tl, sl;
    uint32_t    base, end;
    int         full;
} native_inst_t;

/* The next inst line at or after *p into `o`; 0 at the end of the META. */
static int next_inst(const char **p, native_inst_t *o) {
    const char *q = *p;
    while (q && *q) {
        const char *eol = strchr(q, '\n');
        if (eol == NULL) eol = q + strlen(q);
        if (!strncmp(q, "inst\t", 5)) {
            const char *col[6];
            size_t cl[6];
            int n = 0;
            const char *c = q + 5;
            while (n < 6) {
                const char *t = memchr(c, '\t', (size_t)(eol - c));
                const char *ce = t ? t : eol;
                col[n] = c; cl[n] = (size_t)(ce - c); n++;
                if (t == NULL) break;
                c = t + 1;
            }
            memset(o, 0, sizeof(*o));
            o->path = col[0]; o->pl = cl[0];
            if (n >= 5) {
                o->typ = col[1]; o->tl = cl[1];
                o->base = (uint32_t)strtoul(col[2], NULL, 10);
                o->end = (uint32_t)strtoul(col[3], NULL, 10);
                o->sig = col[4]; o->sl = cl[4];
                o->full = o->end >= o->base;
            }
            *p = *eol ? eol + 1 : eol;
            return 1;
        }
        q = *eol ? eol + 1 : eol;
    }
    *p = q;
    return 0;
}

/* Whether both images list their instances with types and slot ranges, so
 * a reload can migrate by path. */
static int has_inst_layout(zbrt_t *e) {
    const char *p = zbc_image_meta(&e->img, "pssc.native");
    native_inst_t in;
    int any = 0;
    if (p == NULL || e->img.comp == NULL) return 0;
    while (next_inst(&p, &in)) {
        if (!in.full || in.end > e->img.comp->n_slots) return 0;
        any = 1;
    }
    return any;
}

/* Copy N's component state into N+1's freshly built tree by instance path
 * (be-bc generations.migrate): each instance whose type and fields are
 * unchanged takes N's slots; the rest keep their fresh values. */
static void migrate_by_path(zbrt_t *e, zbrt_t *n) {
    const char *np = zbc_image_meta(&n->img, "pssc.native");
    native_inst_t b, a;
    while (next_inst(&np, &b)) {
        const char *op = zbc_image_meta(&e->img, "pssc.native");
        while (next_inst(&op, &a)) {
            if (a.pl != b.pl || strncmp(a.path, b.path, a.pl)) continue;
            if (a.tl == b.tl && !strncmp(a.typ, b.typ, a.tl) && a.sl == b.sl
                && !strncmp(a.sig, b.sig, a.sl) && a.end - a.base == b.end - b.base
                && a.end > a.base)
                memcpy(n->cobj + b.base, e->cobj + a.base,
                       (size_t)(a.end - a.base) * sizeof(uint64_t));
            break;
        }
    }
}

int zbrt_reload(zbrt_t *e, const uint8_t *img, size_t len, uint32_t flags) {
    if (e == NULL) return ZBRT_E_ARGS;
    if (flags & ~(uint32_t)ZBRT_R_STRICT) {
        set_err(e->err, ZBRT_E_ARGS, 0, "reload: unsupported flags 0x%x", (unsigned)flags);
        return ZBRT_E_ARGS;
    }
    zbrt_t *n = zbrt_load(img, len, NULL);
    if (n == NULL) {
        snprintf(e->err, ZBRT_ERR_MAX, "%s", g_load_err);
        return ZBRT_E_IMAGE;
    }
    uint64_t gen = e->gen + 1;
    uint64_t old_api = e->img.ident ? e->img.ident->api_hash : 0;
    uint64_t new_api = n->img.ident ? n->img.ident->api_hash : 0;
    if (old_api != new_api) {
        set_err(e->err, ZBRT_E_API, 0, "api: generation %llu changes the entry points or "
                "imports (api hash %016llx -> %016llx)", (unsigned long long)gen,
                (unsigned long long)old_api, (unsigned long long)new_api);
        zbrt_free(n);
        return ZBRT_E_API;
    }
    int same = same_layout(&e->img, &n->img);
    if (!same && ((flags & ZBRT_R_STRICT) || !has_inst_layout(e) || !has_inst_layout(n))) {
        /* Non-strict, the state moves by instance path; that needs the
         * paths, types and slot ranges in both images' META. */
        set_err(e->err, ZBRT_E_API, 0, "structure: generation %llu changes the component "
                "tree's layout%s", (unsigned long long)gen,
                (flags & ZBRT_R_STRICT) ? "" : " (an image lists no instance layout to migrate by)");
        zbrt_free(n);
        return ZBRT_E_API;
    }
    n->host = e->host;
    n->events = e->events;
    n->verbosity = e->verbosity;
    n->step_limit = e->step_limit;
    n->seed_keyed = e->seed_keyed;
    if (e->constructed) {
        /* N+1's tree is built beside N's; it must not touch the bus. */
        int rc = zbrt_construct(n, NULL, NULL, 0);
        if (rc != ZBRT_OK) {
            set_err(e->err, ZBRT_E_API, 0, "%s: generation %llu %s",
                    strstr(n->err, "construct-yield") ? "bus" : "construct",
                    (unsigned long long)gen,
                    strstr(n->err, "construct-yield") ? "made a bus access or import while constructing"
                                                       : "failed to construct");
            zbrt_free(n);
            return ZBRT_E_API;
        }
        if (e->cobj && n->cobj) {
            if (same)
                memcpy(n->cobj, e->cobj, e->img.comp->n_slots * sizeof(uint64_t));
            else
                migrate_by_path(e, n);
        }
    }
    /* Swap N+1 into `e` (the host holds `e`); the host's bindings, interrupt
     * handler and breakpoints name N's coroutines, so they are cleared. */
    free(e->data);
    free(e->cobj);
    free(e->bound);
    e->data = n->data;
    e->img = n->img;
    e->img.spin_stuck = &e->spin_stuck;
    e->img.progress = &e->progress;
    e->cobj = n->cobj;
    e->img.cobj = e->cobj;
    e->constructed = n->constructed;
    e->bound = NULL;
    e->irq_coro = 0xFFFFFFFFu;
    e->dbg.n_breaks = 0;
    e->gen = gen;
    e->err[0] = 0;
    n->data = NULL;
    n->cobj = NULL;
    zbrt_free(n);
    return ZBRT_OK;
}

uint64_t zbrt_generation(zbrt_t *e) { return e ? e->gen : 0; }

uint64_t zbrt_progress(zbrt_t *e) { return e ? e->progress : 0; }

size_t zbrt_in_flight(zbrt_t *e, char *buf, size_t cap) {
    size_t n = 0;
    char esc[2 * ZBC_STIM_MAX];
#define IF_PUT(str) do { size_t l_ = strlen(str); \
        if (buf && n + l_ < cap) memcpy(buf + n, str, l_); n += l_; } while (0)
    IF_PUT("[");
    for (uint32_t i = 0; e && i < e->stims.n_live; i++) {
        if (i) IF_PUT(",");
        IF_PUT("\"");
        json_escape(esc, sizeof(esc), e->stims.live[i].stim);
        IF_PUT(esc);
        IF_PUT("\"");
    }
    IF_PUT("]");
#undef IF_PUT
    if (buf && cap) buf[n < cap ? n : cap - 1] = 0;
    return n;
}

/* A JSON value read by jparse as an event value (a bench report's keys). */
static void ev_jv(zbc_ev_sink_t *s, const jv *x) {
    switch (x->t) {
    case J_BOOL: zbc_ev_bool(s, x->b); break;
    case J_INT:  zbc_ev_int(s, x->i); break;
    case J_STR:  zbc_ev_str(s, x->s, strlen(x->s)); break;
    case J_NUM:  zbc_ev_str(s, x->raw, x->rawlen); break;
    case J_ARR:
        zbc_ev_list(s, (uint32_t)x->n);
        for (int j = 0; j < x->n; j++) ev_jv(s, &x->v[j]);
        break;
    case J_OBJ:
        zbc_ev_map(s, (uint32_t)x->n);
        for (int j = 0; j < x->n; j++) { zbc_ev_key(s, x->k[j]); ev_jv(s, &x->v[j]); }
        break;
    default: zbc_ev_null(s); break;
    }
}

/* The stimulus id in the first `pss#<id>` token of `msg` (pyvm stim_tag:
 * `\bpss#([^\s,;:()\[\]'"<>]+)`, trailing dots stripped) into `out`; 0 if none. */
static int stim_tag(const char *msg, char *out, size_t cap) {
    for (const char *p = msg; p && (p = strstr(p, "pss#")) != NULL; p += 4) {
        if (p > msg && (isalnum((unsigned char)p[-1]) || p[-1] == '_')) continue;
        const char *q = p + 4;
        size_t n = 0;
        while (q[n] && !isspace((unsigned char)q[n]) && !strchr(",;:()[]'\"<>", q[n])) n++;
        while (n && q[n - 1] == '.') n--;
        if (n == 0) continue;
        if (n >= cap) n = cap - 1;
        memcpy(out, q, n);
        out[n] = 0;
        return 1;
    }
    return 0;
}

/* A string member of `d`, or `dflt` (pyvm `str(d.get(k) or dflt)`; a non-string
 * value is taken as its JSON text). */
static const char *jstr_or(jv *d, const char *k, const char *dflt, char *tmp, size_t cap) {
    jv *v = jget(d, k);
    if (v == NULL || v->t == J_NULL || (v->t == J_STR && !*v->s)) return dflt;
    if (v->t == J_STR) return v->s;
    snprintf(tmp, cap, "%.*s", (int)v->rawlen, v->raw);
    return tmp;
}

/* A bench report key as an integer (pyvm vm.py `_key_int`): an int, or a
 * string in decimal, 0x.. or SV 'h.. form (underscores ignored); 0 if absent
 * or not a number. */
static int key_int(jv *v, uint64_t *out) {
    if (v == NULL) return 0;
    if (v->t == J_INT) { *out = (uint64_t)v->i; return 1; }
    if (v->t != J_STR) return 0;
    char t[80];
    size_t n = 0;
    const char *p = v->s;
    while (isspace((unsigned char)*p)) p++;
    for (; *p && n + 1 < sizeof(t); p++)
        if (*p != '_') t[n++] = (char)tolower((unsigned char)*p);
    while (n && isspace((unsigned char)t[n - 1])) n--;
    t[n] = 0;
    if (!n) return 0;
    int base = 10;
    const char *q = t;
    if (q[0] == '\'' && q[1] == 'h') { q += 2; base = 16; }
    else if (q[0] == '0' && q[1] == 'x') { q += 2; base = 16; }
    else if (q[0] == '0' && q[1] == 'o') { q += 2; base = 8; }
    else if (q[0] == '0' && q[1] == 'b') { q += 2; base = 2; }
    if (!*q) return 0;
    char *end;
    unsigned long long x = strtoull(q, &end, base);
    if (*end) return 0;
    *out = x;
    return 1;
}

int zbrt_report(zbrt_t *e, const char *kind, uint64_t t_fs, const char *js,
                char *line, size_t cap) {
    if (line && cap) line[0] = 0;
    if (e == NULL) return -1;
    jv d;
    memset(&d, 0, sizeof(d));
    const char *p = js ? js : "";
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p && (jparse(&p, &d, 0) != 0 || d.t != J_OBJ)) {
        jfree(&d);
        return -1;
    }
    char t_sev[64], t_id[256], t_msg[1024];
    const char *sev = jstr_or(&d, "severity", "error", t_sev, sizeof(t_sev));
    const char *id = jstr_or(&d, "id", "", t_id, sizeof(t_id));
    const char *msg = jstr_or(&d, "msg", "", t_msg, sizeof(t_msg));
    jv *keys = jget(&d, "keys");
    if (keys && keys->t != J_OBJ) keys = NULL;
    if (kind == NULL || !*kind) kind = "bench";
    /* suspects: the tag the bench names, then the flight newest first */
    const zbc_stims_t *st = &e->stims;
    uint32_t nl = st->n_live;
    char tag[ZBC_STIM_MAX] = "";
    jv *ks = jget(keys, "stim");
    if (ks && ks->t == J_STR && *ks->s) snprintf(tag, sizeof(tag), "%s", ks->s);
    else stim_tag(msg, tag, sizeof(tag));
    /* A11b2: an address the bench names is owned by the action whose claim
     * holds it (evidence ownership), ranked after a tag */
    uint64_t kaddr = 0, ksize = 0;
    uint32_t no = 0;
    const struct zbc_stim_own_s **own = NULL;
    if (key_int(jget(keys, "addr"), &kaddr)) {
        if (!key_int(jget(keys, "size"), &ksize) || ksize == 0) ksize = 1;
        no = zbc_stims_owners(st, kaddr, ksize, NULL, 0);
        own = calloc(no + 1, sizeof(*own));
        if (own == NULL) { jfree(&d); return -1; }
        zbc_stims_owners(st, kaddr, ksize, own, no);
    }
    const char **sus = calloc(nl + no + 1, sizeof(char *));
    int *evm = calloc(nl + no + 1, sizeof(int));     /* 1 tag, 2 temporal, 4 ownership */
    uint32_t ns = 0;
    if (sus == NULL || evm == NULL) { free(sus); free(evm); free(own); jfree(&d); return -1; }
    if (*tag) { sus[ns] = tag; evm[ns++] = 1; }
    for (uint32_t i = 0; i < no; i++) {
        uint32_t j = 0;
        while (j < ns && strcmp(sus[j], own[i]->stim)) j++;
        if (j == ns) sus[ns++] = own[i]->stim;
        evm[j] |= 4;
    }
    for (uint32_t i = nl; i-- > 0;) {
        const char *f = st->live[i].stim;
        uint32_t j = 0;
        while (j < ns && strcmp(sus[j], f)) j++;
        if (j == ns) sus[ns++] = f;
        evm[j] |= 2;
    }
    int fail = !strcmp(sev, "error") || !strcmp(sev, "fatal");
    if (fail) e->n_bench_fail++;
    zbc_ev_sink_t *s = e->events;
    if (s && s->any && (s->mask & ZBC_EV_BENCH)) {
        zbc_ev_begin(s, "bench", 0, 0);
        zbc_ev_map(s, no ? 11 : 10);
        zbc_ev_key(s, "kind");     zbc_ev_str(s, kind, strlen(kind));
        zbc_ev_key(s, "severity"); zbc_ev_str(s, sev, strlen(sev));
        zbc_ev_key(s, "id");       zbc_ev_str(s, id, strlen(id));
        zbc_ev_key(s, "msg");      zbc_ev_str(s, msg, strlen(msg));
        zbc_ev_key(s, "time");     zbc_ev_uint(s, t_fs);
        zbc_ev_key(s, "keys");
        if (keys) ev_jv(s, keys); else zbc_ev_map(s, 0);
        zbc_ev_key(s, "in_flight");
        zbc_ev_list(s, nl);
        for (uint32_t i = 0; i < nl; i++) {
            const char *inf = st->live[i].infer_for;
            zbc_ev_map(s, inf[0] ? 3 : 2);
            zbc_ev_key(s, "stim");
            zbc_ev_str(s, st->live[i].stim, strlen(st->live[i].stim));
            zbc_ev_key(s, "type");
            zbc_ev_str(s, st->live[i].type, strlen(st->live[i].type));
            if (inf[0]) {
                zbc_ev_key(s, "inferred_for");
                zbc_ev_str(s, inf, strlen(inf));
            }
        }
        zbc_ev_key(s, "stim");
        if (ns) zbc_ev_str(s, sus[0], strlen(sus[0])); else zbc_ev_null(s);
        zbc_ev_key(s, "suspects");
        zbc_ev_list(s, ns);
        for (uint32_t j = 0; j < ns; j++) {
            zbc_ev_map(s, 2);
            zbc_ev_key(s, "stim");
            zbc_ev_str(s, sus[j], strlen(sus[j]));
            zbc_ev_key(s, "evidence");
            zbc_ev_list(s, (evm[j] & 1) + ((evm[j] >> 1) & 1) + ((evm[j] >> 2) & 1));
            if (evm[j] & 1) zbc_ev_str(s, "tag", 3);
            if (evm[j] & 4) zbc_ev_str(s, "ownership", 9);
            if (evm[j] & 2) zbc_ev_str(s, "temporal", 8);
        }
        if (no) {
            zbc_ev_key(s, "owners");
            zbc_ev_list(s, no);
            for (uint32_t i = 0; i < no; i++) {
                zbc_ev_map(s, 6);
                zbc_ev_key(s, "stim");  zbc_ev_str(s, own[i]->stim, strlen(own[i]->stim));
                zbc_ev_key(s, "type");  zbc_ev_str(s, own[i]->type, strlen(own[i]->type));
                zbc_ev_key(s, "space"); zbc_ev_str(s, own[i]->space, strlen(own[i]->space));
                zbc_ev_key(s, "addr");  zbc_ev_uint(s, own[i]->addr);
                zbc_ev_key(s, "size");  zbc_ev_uint(s, own[i]->size);
                zbc_ev_key(s, "live");  zbc_ev_bool(s, own[i]->live);
            }
        }
        zbc_ev_key(s, "verdict");
        zbc_ev_str(s, fail ? "fail" : "record", fail ? 4 : 6);
        zbc_ev_end(s);
    }
    /* the shim's attribution_line, for a failing report */
    if (fail && line && cap) {
        sbuf b = {0};
        sb_f(&b, "PSSVM: %s %s %s", kind, sev, id);
        if (ns == 0) {
            sb_f(&b, ": no PSS action in flight");
        } else {
            const char *type = "?";
            const struct zbc_stim_own_s *mine = NULL;
            for (uint32_t i = no; i-- > 0;)
                if (!strcmp(own[i]->stim, sus[0])) {
                    mine = own[i];
                    const char *t = own[i]->type, *q;
                    while ((q = strstr(t, "::")) != NULL) t = q + 2;
                    type = t;
                }
            for (uint32_t i = 0; i < nl; i++)
                if (!strcmp(st->live[i].stim, sus[0])) type = st->live[i].type;
            sb_put(&b, ": action ", 9); sb_put(&b, type, strlen(type));
            sb_put(&b, " pss#", 5); sb_put(&b, sus[0], strlen(sus[0]));
            const char *ev[3];
            int nev = 0;
            if (evm[0] & 1) ev[nev++] = "tag";
            if (evm[0] & 4) ev[nev++] = "ownership";
            if (evm[0] & 2) ev[nev++] = "temporal";
            sb_put(&b, " (", 2);
            for (int k = 0; k < nev; k++) sb_f(&b, "%s%s", k ? "," : "", ev[k]);
            if (mine)
                sb_f(&b, " of %s [0x%llx, 0x%llx)%s", mine->space,
                     (unsigned long long)mine->addr,
                     (unsigned long long)(mine->addr + mine->size),
                     mine->live ? "" : ", released");
            sb_put(&b, "); in flight: ", 14);
            if (nl == 0) sb_put(&b, "none", 4);
            for (uint32_t i = 0; i < nl; i++) {
                sb_f(&b, "%spss#", i ? " " : "");
                sb_put(&b, st->live[i].stim, strlen(st->live[i].stim));
                sb_put(&b, " ", 1);
                sb_put(&b, st->live[i].type, strlen(st->live[i].type));
            }
        }
        snprintf(line, cap, "%s", b.b ? b.b : "");
        free(b.b);
    }
    free(sus); free(evm); free(own);
    jfree(&d);
    return fail;
}

long zbrt_bench_failed(zbrt_t *e) { return e ? e->n_bench_fail : 0; }

/* The slots of action entry `entry`'s object (NULL or "": the image's entry
 * coroutine), as pssc native.py `_action_obj` counts them: its activation's
 * size, else the fields of the ENTRY obj layout; 0 for a function or none. */
/* The entry named `entry`: its symbol, or an action's qualified type
 * (`pss_top::A`); NULL or "": the one on the image's entry coroutine. */
/* The elements of the JSON list `[[name, descriptor], ...]` at `p` (an
 * entry's sig params or obj layout): items[i] is the '[' of element i.
 * Returns their number (at most max), or -1 if `p` is not such a list. */
static int json_pairs(const char *p, const char **items, int max) {
    if (p == NULL || *p != '[') return -1;
    int depth = 0, n = 0, str = 0;
    for (; *p; p++) {
        if (str) {
            if (*p == '\\' && p[1]) p++;
            else if (*p == '"') str = 0;
            continue;
        }
        if (*p == '"') str = 1;
        else if (*p == '[' || *p == '{') {
            if (++depth == 2 && *p == '[' && n < max) items[n++] = p;
        } else if (*p == ']' || *p == '}') {
            if (--depth == 0) return n;
        }
    }
    return -1;
}

/* Element `it` (from json_pairs) has name `name`. */
static int json_pair_is(const char *it, const char *name) {
    size_t k = strlen(name);
    return it[1] == '"' && strncmp(it + 2, name, k) == 0 && it[2 + k] == '"';
}

/* `"key":<int>` in element `it` (up to its end); dflt if absent. */
static long json_pair_int(const char *it, const char *key, long dflt) {
    const char *end = strchr(it, ']');
    const char *f = strstr(it, key);
    if (f == NULL || (end && f > end)) return dflt;
    f += strlen(key);
    if (strncmp(f, "true", 4) == 0) return 1;
    if (strncmp(f, "false", 5) == 0) return 0;
    return strtol(f, NULL, 10);
}

/* An exported action's arguments fix its parameters' fields (LRM 20.10, F2.3b;
 * pyvm VM._arg_bounds): each value cut to its parameter's width (and sign)
 * pins the slot its name has in the entry's object layout. */
static int action_pins(zbrt_t *e, const zbc_entry *en, zbrt_call_t *h,
                       size_t nargs, const char *ename) {
    const char *sig = en->sig ? zbc_image_str(&e->img, en->sig) : NULL;
    const char *obj = en->obj ? zbc_image_str(&e->img, en->obj) : NULL;
    const char *pp = sig ? strstr(sig, "\"params\":") : NULL;
    const char *params[ZBC_CALL_MAX_ARGS], *fields[256];
    int np = pp ? json_pairs(pp + 9, params, ZBC_CALL_MAX_ARGS) : 0;
    int nf = json_pairs(obj, fields, 256);
    if (np < 0) np = 0;
    if ((size_t)np != nargs) {
        set_err(e->err, ZBRT_E_ARGS, 0, "action %s takes %d arguments, not %u",
                ename, np, (unsigned)nargs);
        return ZBRT_E_ARGS;
    }
    for (int i = 0; i < np; i++) {
        int slot = -1;
        for (int f = 0; f < nf && slot < 0; f++) {
            const char *q = params[i] + 2, *qe = strchr(q, '"');
            char name[128];
            size_t k = qe ? (size_t)(qe - q) : 0;
            if (k >= sizeof(name)) k = sizeof(name) - 1;
            memcpy(name, q, k);
            name[k] = 0;
            if (json_pair_is(fields[f], name)) slot = f;
        }
        if (slot < 0) {
            set_err(e->err, ZBRT_E_ARGS, 0, "action %s: parameter %d is no field", ename, i);
            return ZBRT_E_ARGS;
        }
        long w = json_pair_int(params[i], "\"width\":", 64);
        int sgn = (int)json_pair_int(params[i], "\"signed\":", 0);
        uint64_t v = h->args[i];
        if (w > 0 && w < 64) {
            v &= (1ull << w) - 1;
            if (sgn && (v >> (w - 1))) v |= ~((1ull << w) - 1);
        }
        h->pin_slot[i] = (uint32_t)slot;
        h->pin_val[i] = (int64_t)v;
    }
    h->n_pins = (uint32_t)np;
    return ZBRT_OK;
}

static const zbc_entry *find_entry(zbrt_t *e, const char *entry) {
    for (uint32_t i = 0; e->img.entries && i < e->img.entry_count; i++) {
        const zbc_entry *x = &e->img.entries[i];
        if (entry == NULL || entry[0] == 0) {
            if (x->coro == e->img.entry_coro) return x;
            continue;
        }
        const char *nm = zbc_image_str(&e->img, x->name);
        if (nm && !strcmp(nm, entry)) return x;
    }
    if (entry == NULL || entry[0] == 0) return NULL;
    for (uint32_t i = 0; e->img.entries && i < e->img.entry_count; i++) {
        const zbc_entry *x = &e->img.entries[i];
        const char *qn = x->kind == ZBC_ENTRY_ACTION && x->qname
                         ? zbc_image_str(&e->img, x->qname) : NULL;
        if (qn && !strcmp(qn, entry)) return x;
    }
    return NULL;
}

static uint32_t action_slots(zbrt_t *e, const char *entry) {
    const zbc_entry *en = find_entry(e, entry);
    if (en == NULL || en->kind != ZBC_ENTRY_ACTION) return 0;
    const zbc_act *a = e->img.acttab ? zbc_image_act(&e->img, en->coro) : NULL;
    if (a != NULL) return a->size;
    const char *p = en->obj ? zbc_image_str(&e->img, en->obj) : NULL;
    uint32_t n = 0;
    int depth = 0, str = 0;
    for (; p && *p; p++) {                 /* [[name, desc], ...]: depth-2 '[' */
        if (str) { if (*p == '\\' && p[1]) p++; else if (*p == '"') str = 0; continue; }
        if (*p == '"') str = 1;
        else if (*p == '[' || *p == '{') { if (++depth == 2 && *p == '[') n++; }
        else if (*p == ']' || *p == '}') depth--;
    }
    return n;
}

zbrt_call_t *zbrt_call_start(zbrt_t *e, const char *entry, const char *comp_path,
                               const uint8_t *args, size_t len, uint64_t seed) {
    /* An action entry gets an object of its own, zeroed, which the call owns
     * (zbrt_call_end frees it); use zbrt_call_start_obj to read it after. */
    uint32_t n = e ? action_slots(e, entry) : 0;
    uint64_t *slots = n ? (uint64_t *)calloc(n, sizeof(uint64_t)) : NULL;
    zbrt_call_t *h = zbrt_call_start_obj(e, entry, comp_path, args, len, seed, slots, n);
    if (h != NULL) h->own_slots = slots;
    else free(slots);
    return h;
}

/* The index (pre-order, as img.comp_bases) of the instance at `path`, from
 * the image's `pssc.native` lines `inst\t<path>...` (one per instance, in
 * that order); -1 if there is none. */
static int64_t inst_index(zbrt_t *e, const char *path) {
    const char *p = zbc_image_meta(&e->img, "pssc.native");
    size_t pl = strlen(path);
    native_inst_t in;
    int64_t i = 0;
    if (p == NULL || e->img.comp == NULL) return -1;
    for (; next_inst(&p, &in); i++)
        if (in.pl == pl && !strncmp(in.path, path, pl))
            return i < (int64_t)e->img.comp->n_inst ? i : -1;
    return -1;
}

/* h's root thread on coroutine `coro`: its action object, seed and args. */
/* A10b2 (zbc_yield_t.post): the request a thread just posted on `y`,
 * recorded as a zbrt_req_t in a free out[] entry, so the other ready
 * threads run on; 0: none free, `y` stays PENDING until one is. */
static int post_req(void *ctx, zbc_yield_t *y) {
    zbrt_call_t *h = (zbrt_call_t *)ctx;
    struct zbrt_out_s *o = NULL;
    for (uint32_t i = 0; i < ZBRT_MAX_OUT && o == NULL; i++)
        if (!h->out[i].used) o = &h->out[i];
    if (o == NULL) return 0;
    memset(o, 0, sizeof(*o));
    o->used = 1;
    o->y = *y;
    zbrt_req_t *r = &o->req;
    r->status = ZBRT_REQS;
    r->req_id = ++h->next_req ? h->next_req : ++h->next_req;
    /* a user import names its own API (IMPORT row; host-abi.md) */
    r->api = y->kind == ZBC_YIELD_ACCESS ? ZBRT_API_MEM
           : y->kind == ZBC_YIELD_BOUND ? ZBRT_API_USER
           : zbc_image_import_api(&h->e->img, y->fn_id, ZBRT_API_USER);
    r->fn = y->kind == ZBC_YIELD_ACCESS ? (uint32_t)y->is_write : y->fn_id;
    r->thread = zbc_dbg_thread_id(h->e->dbg_on ? &h->e->dbg : NULL, y->thread);
    r->executor = y->executor;
    r->kind = (uint32_t)y->is_write;
    r->addr = y->addr;
    r->size = y->size;
    r->data = y->data;
    /* The REG side table names the register, relative to the requesting
     * frame's component instance (pyvm: frame.comp + rel). */
    {
        const zbc_regent *re = zbc_image_reg_at(&h->e->img, y->pc);
        r->reg_id = !re || re->inst == 0xFFFFFFFFu ? 0xFFFFFFFFu
                  : re->inst + (y->comp != 0xFFFFFFFFu ? y->comp : 0u);
    }
    /* The requesting instruction's PROV record (0xFFFFFFFF: none). */
    r->src_ref = y->pc < h->e->img.code_count && h->e->img.code[y->pc].src_ref
                 ? h->e->img.code[y->pc].src_ref : 0xFFFFFFFFu;
    r->bound = y->kind == ZBC_YIELD_BOUND ? 1u : 0u;
    r->stim_id = zbc_frame_stim(y->frame);
    r->name = zbc_image_import_name(&h->e->img, y->fn_id);   /* NULL: no IMPORT entry */
    for (uint32_t i = 0; i < y->n_args; i++)
        for (int b = 0; b < 8; b++) o->args[8 * i + b] = (uint8_t)(y->args[i] >> (8 * b));
    r->args = o->args;
    r->args_len = 8u * y->n_args;
    r->blocking = (y->flags & ZBC_F_BLOCKING) ? 1u : 0u;
    r->has_ret = (y->flags & ZBC_F_HAS_RET) ? 1u : 0u;
    r->nret = r->has_ret ? y->n_ret : 0u;
    y->state = ZBC_YIELD_NONE;
    y->frame = NULL;
    y->thread = NULL;
    y->n_out = ++h->n_out;
    return 1;
}

/* The open request of `h` numbered `req_id`; untaken: the oldest not taken
 * (req_id 0). NULL: none. */
static struct zbrt_out_s *out_find(zbrt_call_t *h, uint32_t req_id, int untaken) {
    struct zbrt_out_s *best = NULL;
    for (uint32_t i = 0; i < ZBRT_MAX_OUT; i++) {
        struct zbrt_out_s *o = &h->out[i];
        if (!o->used) continue;
        if (untaken ? !o->taken && (best == NULL || o->req.req_id < best->req.req_id)
                    : o->req.req_id == req_id)
            best = o;
    }
    return best;
}

static void start_thread(zbrt_call_t *h, uint32_t coro) {
    zsp_timebase_thread_create(
        h->tb, &zbc_interp_task, ZSP_THREAD_FLAGS_NONE,
        &h->e->img, (int)coro, &h->res, h->obj.n ? &h->obj : (zbc_obj_t *)0, (uint32_t)0,
        &h->spawn_budget,
        &h->host, h->seed, (const uint64_t *)h->args, (uint32_t)0, &h->res, (uint32_t)0,
        ZBC_FRAME_ROOT);
}

zbrt_call_t *zbrt_call_start_obj(zbrt_t *e, const char *entry, const char *comp_path,
                                   const uint8_t *args, size_t len, uint64_t seed,
                                   uint64_t *slots, uint32_t n_slots) {
    if (e == NULL) return NULL;
    if (n_slots && slots == NULL) {
        set_err(e->err, ZBRT_E_ARGS, 0, "no slots for an action object of %u",
                (unsigned)n_slots);
        return NULL;
    }
    if (!e->constructed && zbrt_construct(e, NULL, NULL, 0) != ZBRT_OK) return NULL;
    if (check_image(e, e->err) != ZBRT_OK) return NULL;
    int hooks = e->img.comp && (e->img.comp->flags & ZBC_COMP_F_RUN_HOOKS);
    int run_end = entry != NULL && strcmp(entry, "$run_end") == 0;
    int started = e->run_started;
    if (run_end) e->run_started = 0;
    if (run_end && !(hooks && started)) {
        /* A simulation's end of run (F2.5) with no run hooks, or no action
         * run since the last: nothing to run (pyvm shim `_run_end`). */
        zbrt_call_t *n = (zbrt_call_t *)calloc(1, sizeof(zbrt_call_t));
        n->e = e;
        n->noop = 1;
        n->state = CALL_READY;
        n->id = ++e->next_call_id;
        n->next_live = e->live;
        e->live = n;
        return n;
    }

    /* NULL or "": the image's entry coroutine (header), result reported. */
    uint32_t coro = e->img.entry_coro;
    int has_ret = 1;
    const zbc_entry *action = NULL;
    const char *layout = NULL;
    const zbc_entry *own = run_end ? NULL : find_entry(e, entry);
    int traversal = own != NULL && own->kind == ZBC_ENTRY_ACTION;
    if (run_end) {
        /* exec run_end blocks: coroutine init_coro + 2, in instance 0 */
        coro = e->img.comp->init_coro + 2u;
        has_ret = 0;
    } else if (entry != NULL && entry[0] != 0) {
        const zbc_entry *found = find_entry(e, entry);
        if (found == NULL) {
            char esc[128];
            json_escape(esc, sizeof(esc), entry);
            set_err(e->err, ZBRT_E_ARGS, 0, "no entry named '%s'", esc);
            return NULL;
        }
        coro = found->coro;
        if (found->kind == ZBC_ENTRY_ACTION && found->obj)
            layout = zbc_image_str(&e->img, found->obj);
        if (found->kind == ZBC_ENTRY_ACTION && len != 0) action = found;
        const char *sig = found->sig ? zbc_image_str(&e->img, found->sig) : NULL;
        has_ret = sig != NULL && strstr(sig, "\"returns\":null") == NULL;
    }
    uint32_t cbase = 0;
    if (comp_path != NULL && comp_path[0] != 0) {
        int64_t i = inst_index(e, comp_path);
        if (i < 0) {
            char esc[128];
            json_escape(esc, sizeof(esc), comp_path);
            set_err(e->err, ZBRT_E_ARGS, 0, "no component instance '%s'", esc);
            return NULL;
        }
        cbase = e->img.comp_bases[i];
    }
    if ((len & 7) != 0 || len / 8 > ZBC_CALL_MAX_ARGS || (len && args == NULL)) {
        set_err(e->err, ZBRT_E_ARGS, 0, "bad argument size %u", (unsigned)len);
        return NULL;
    }

    zbrt_call_t *h = (zbrt_call_t *)calloc(1, sizeof(zbrt_call_t));
    h->e = e;
    for (size_t i = 0; i < len / 8; i++) {
        uint64_t v = 0;
        for (int b = 7; b >= 0; b--) v = (v << 8) | args[i * 8 + (size_t)b];
        h->args[i] = v;
    }
    if (action != NULL) {
        char esc[128];
        json_escape(esc, sizeof(esc), entry);
        if (action_pins(e, action, h, len / 8, esc) != ZBRT_OK) {
            free(h);
            return NULL;
        }
    }
    h->spawn_budget = ZBC_SPAWN_LIMIT;
    h->has_ret = has_ret;
    h->state = CALL_READY;
    if (entry != NULL) json_escape(h->call, sizeof(h->call), entry);
    call_host(e, &h->host, &h->yield);
    h->host.cbase = cbase;
    h->host.pin_slot = h->pin_slot;
    h->host.pin_val = h->pin_val;
    h->host.n_pins = h->n_pins;
    h->yield.wait_time = 1;
    h->yield.wait_event = 1;
    h->yield.post = post_req;
    h->yield.post_ctx = h;
    h->seed = seed;
    h->traversal = traversal;
    h->id = ++e->next_call_id;
    h->next_live = e->live;
    e->live = h;
    h->obj.slots = slots;
    h->obj.n = n_slots;
    h->layout = layout;
    h->tb = zsp_timebase_create(&e->alloc, ZSP_TIME_PS);
    /* No inline time skips: a lone thread's WAIT must reach the host too
     * (zsp_timebase_wait skips time itself unless the timebase is running;
     * pssvm never calls zsp_timebase_run_until, which is all it else gates). */
    h->tb->running = 1;
    if (traversal && hooks && !started) {
        /* The tree's first traversal runs exec run_start first, in the same
         * call (pyvm handles.py `call`, hooks="start"); run_call starts it. */
        e->run_started = 1;
        h->hook = 1;
        h->entry_coro = coro;
        return h;
    }
    start_thread(h, coro);
    return h;
}

/* A3: object handles (be-bc interp/handles.py `Handles`, whose messages
 * these are). `zbrt_new_obj` builds the root's tree (parent 0) or makes an
 * action object under a component handle; `zbrt_sub` gives an instance's;
 * `zbrt_call_obj` traverses an action object or calls a component's
 * function. Handles count from 1 and are never reused; a released one is
 * refused by name. An action object's slots are the handle's, so its fields
 * stay readable after its call ends. */

static int64_t layout_slot(const char *p, const char *name);

enum { OBJ_DEAD, OBJ_ROOT, OBJ_COMP, OBJ_ACTION };

typedef struct zbrt_obj_s {
    int              kind;
    char            *type;      /* component or action type */
    char            *path;      /* the instance's path ("" the root) */
    uint32_t         comp;      /* the instance (ACTION: the one it runs in) */
    uint64_t         seed;      /* zbrt_new_obj's: its calls' seed */
    const zbc_entry *entry;     /* ACTION: its entry */
    uint64_t        *slots;     /* ACTION: its object */
    uint32_t         n_slots;
    uint32_t         comp_slot; /* ACTION: slot pinned to `comp` (0xFFFFFFFF: none) */
    zbrt_call_t     *call;      /* ACTION: its last call, until zbrt_call_end */
    int              ran;       /* ACTION: a call has run on it */
    uint32_t         pin_slot[ZBC_CALL_MAX_ARGS];  /* ACTION: zbrt_pin's overrides */
    int64_t          pin_val[ZBC_CALL_MAX_ARGS];
    uint32_t         n_pins;
    char            *dead;      /* released: what it was (describe) */
} zbrt_obj_t;

static const char *obj_kind_name(int k) {
    return k == OBJ_ROOT ? "root" : k == OBJ_COMP ? "comp" : "action";
}

/* pyvm _Obj.describe, JSON-escaped. */
static void obj_describe(const zbrt_obj_t *o, char *buf, size_t cap) {
    char t[256], p[256];
    json_escape(t, sizeof(t), o->type ? o->type : "");
    json_escape(p, sizeof(p), o->path && o->path[0] ? o->path : "<root>");
    if (o->kind == OBJ_ACTION) snprintf(buf, cap, "action object %s", t);
    else snprintf(buf, cap, "component %s: %s", p, t);
}

/* A call over: DONE or ERROR, or ended (HostCall.over). */
static int obj_call_over(const zbrt_obj_t *o) {
    return o->call == NULL || o->call->state != CALL_READY;
}

/* Handle `h`, of kind `k1` or `k2` (0: any); NULL with e->err set. */
static zbrt_obj_t *obj_get(zbrt_t *e, int64_t h, int k1, int k2) {
    zbrt_obj_t *o = h > 0 && (uint64_t)h < e->n_objs ? &e->objs[h] : NULL;
    if (o == NULL || o->kind == OBJ_DEAD) {
        if (o != NULL && o->dead)
            set_err(e->err, ZBRT_E_STATE, 0, "handle %lld (%s) was released", (long long)h, o->dead);
        else
            set_err(e->err, ZBRT_E_ARGS, 0, "no handle %lld", (long long)h);
        return NULL;
    }
    if (k1 && o->kind != k1 && o->kind != k2) {
        char d[600];
        obj_describe(o, d, sizeof(d));
        set_err(e->err, ZBRT_E_ARGS, 0, "handle %lld is a %s, not %s%s%s", (long long)h, d,
                obj_kind_name(k1), k2 ? " or " : "", k2 ? obj_kind_name(k2) : "");
        return NULL;
    }
    return o;
}

static int obj_add(zbrt_t *e, const zbrt_obj_t *o) {
    if (e->n_objs == 0) e->n_objs = 1;
    if (e->n_objs >= e->cap_objs) {
        uint32_t cap = e->cap_objs ? 2 * e->cap_objs : 16;
        zbrt_obj_t *n = realloc(e->objs, cap * sizeof(zbrt_obj_t));
        if (n == NULL) {
            set_err(e->err, ZBRT_ERROR, 0, "out of memory for a handle");
            return ZBRT_ERROR;
        }
        memset(n + e->cap_objs, 0, (cap - e->cap_objs) * sizeof(zbrt_obj_t));
        e->objs = n;
        e->cap_objs = cap;
    }
    e->objs[e->n_objs] = *o;
    return (int)e->n_objs++;
}

/* Release handle `h`: its description stays for the refusal's message. A
 * call still holding an action object's slots (not ended) takes them over. */
static void obj_kill(zbrt_t *e, uint32_t h) {
    zbrt_obj_t *o = &e->objs[h];
    if (o->kind == OBJ_DEAD) return;
    char d[600];
    obj_describe(o, d, sizeof(d));
    o->dead = strdup(d);
    if (o->call != NULL) {
        o->call->own_slots = o->slots;
        o->call->obj_h = 0;
    } else {
        free(o->slots);
    }
    free(o->type);
    free(o->path);
    o->type = o->path = NULL;
    o->slots = NULL;
    o->call = NULL;
    o->kind = OBJ_DEAD;
}

/* A9d: make root candidate `type` of the loaded image the one that runs
 * (the shim's _switch_root): its nested image (ROOTIMG; row 0: the loaded
 * image itself) is opened and checked, then replaces the running one, while
 * no tree is live. The catalog goes on listing the loaded image's roots;
 * the host's links stay, its bindings, interrupt handler and breakpoints
 * (the old image's coroutines) are cleared, as zbrt_reload's. 1 switched,
 * 0 `type` is not another candidate, < 0 refused (e->err). */
static int switch_root(zbrt_t *e, const char *type, const char *own) {
    const zbc_image_t *top = e->top ? &e->top_img : &e->img;
    uint32_t n;
    const zbc_rootent *r = q_sec(top, ZBC_SEC_ROOT, sizeof(zbc_rootent), &n);
    uint32_t i = 0;
    while (i < n && strcmp(zbc_image_str(top, r[i].type) ? zbc_image_str(top, r[i].type) : "", type))
        i++;
    if (i == n || !strcmp(type, own)) return 0;
    char esc[256], oe[256];
    json_escape(esc, sizeof(esc), type);
    json_escape(oe, sizeof(oe), own);
    if (e->root_h || e->live) {
        set_err(e->err, ZBRT_E_STATE, 0, "cannot make %s the root: the tree of %s is in use "
                "(release it first)", esc, oe);
        return ZBRT_E_STATE;
    }
    const uint8_t *p = top->data;
    size_t len = top->size;
    if (r[i].img_size) {
        const zbc_section *s = zbc_find_section(top, ZBC_SEC_ROOTIMG);
        if (s == NULL || s->offset > top->size || s->size > top->size - s->offset
            || r[i].img_off > s->size || r[i].img_size > s->size - r[i].img_off) {
            set_err(e->err, ZBRT_E_IMAGE, 0, "root candidate %s: its image is not in ROOTIMG", esc);
            return ZBRT_E_IMAGE;
        }
        p = top->data + s->offset + r[i].img_off;
        len = (size_t)r[i].img_size;
    }
    zbrt_t *ne = zbrt_load(p, len, NULL);
    if (ne == NULL) {
        set_err(e->err, ZBRT_E_IMAGE, 0, "root candidate %s: %s", esc, g_load_err);
        return ZBRT_E_IMAGE;
    }
    ne->host = e->host;
    int rc = check_image(ne, e->err);
    if (rc != ZBRT_OK) {
        zbrt_free(ne);
        return rc;
    }
    if (e->top == NULL) {
        e->top = e->data;
        e->top_img = e->img;
    } else {
        free(e->data);
    }
    free(e->cobj);
    free(e->bound);
    e->data = ne->data;
    e->img = ne->img;
    e->img.spin_stuck = &e->spin_stuck;
    e->img.progress = &e->progress;
    e->cobj = NULL;
    e->img.cobj = NULL;
    e->constructed = 0;
    e->bound = NULL;
    e->irq_coro = 0xFFFFFFFFu;
    e->dbg.n_breaks = 0;
    if (!e->img.seed_keys) e->seed_keyed = 0;
    /* pyvm's new session has a new handle table: handles count from 1 again */
    for (uint32_t k = 1; k < e->n_objs; k++) {
        obj_kill(e, k);
        free(e->objs[k].dead);
        memset(&e->objs[k], 0, sizeof(e->objs[k]));
    }
    if (e->n_objs) e->n_objs = 1;
    ne->data = NULL;
    zbrt_free(ne);
    return 1;
}

static int obj_new_root(zbrt_t *e, const char *type, uint64_t seed) {
    char esc[256];
    if (e->img.comp == NULL) {
        set_err(e->err, ZBRT_E_STATE, 0, "the image has no component tree");
        return ZBRT_E_STATE;
    }
    char *own = strdup(q_inst(e, 0, 1));
    int sw = switch_root(e, type, own);
    if (sw < 0) {
        free(own);
        return sw;
    }
    if (sw) {
        free(own);
        own = strdup(q_inst(e, 0, 1));
    }
    json_escape(esc, sizeof(esc), type);
    if (strcmp(type, own) != 0) {
        char roots[1024] = "";
        size_t n = 0;
        int is_root = 0;
        for (uint32_t i = 0;; i++) {
            const char *r = zbrt_root_candidate(e, i);
            if (r == NULL || r[0] == 0) break;
            if (!strcmp(r, type)) is_root = 1;
            char re[256];
            json_escape(re, sizeof(re), r);
            n += (size_t)snprintf(roots + n, n < sizeof(roots) ? sizeof(roots) - n : 0,
                                  "%s%s", i ? ", " : "", re);
            if (n >= sizeof(roots)) n = sizeof(roots) - 1;
        }
        if (is_root)
            set_err(e->err, ZBRT_E_ARGS, 0, "root candidate %s is an image of its own (ROOTIMG): "
                    "load model.root_model('%s') for it", esc, esc);
        else
            set_err(e->err, ZBRT_E_ARGS, 0, "no root candidate '%s' (the image has %s)", esc, roots);
        free(own);
        return ZBRT_E_ARGS;
    }
    if (e->root_h) {
        set_err(e->err, ZBRT_E_STATE, 0, "the tree of handle %u is live: release it first "
                "(one root per engine)", (unsigned)e->root_h);
        free(own);
        return ZBRT_E_STATE;
    }
    /* A new tree, built again (pyvm: comps.new_obj and the init coroutine);
     * the engine goes on after a fatal. A construction that fails is fatal,
     * heard as a call of its own ($comp_init, as pyvm's). */
    e->fatal_msg[0] = e->fatal_err[0] = 0;
    uint32_t cid = e->img.comp && e->img.comp->init_coro != 0xFFFFFFFFu ? ++e->next_call_id : 0;
    free(e->cobj);
    e->cobj = NULL;
    e->img.cobj = NULL;
    e->constructed = 0;
    int rc = zbrt_construct(e, NULL, NULL, 0);
    if (rc != ZBRT_OK) {
        free(own);
        if (rc == ZBRT_ERROR) {
            char err[ZBRT_ERR_MAX];
            memcpy(err, e->err, sizeof(err));
            fatal(e, cid, "$comp_init", "", err);
            memcpy(e->err, err, sizeof(err));
        }
        return rc;
    }
    zbrt_obj_t o = {OBJ_ROOT, own, strdup(""), 0, seed, NULL, NULL, 0, 0xFFFFFFFFu, NULL, 0, NULL};
    int h = obj_add(e, &o);
    if (h > 0) e->root_h = (uint32_t)h;
    return h;
}

static int obj_new_action(zbrt_t *e, const char *type, zbrt_obj_t *parent, uint64_t seed) {
    const zbc_entry *en = find_entry(e, type);
    char esc[256];
    json_escape(esc, sizeof(esc), type);
    if (en == NULL || en->kind != ZBC_ENTRY_ACTION) {
        set_err(e->err, ZBRT_E_ARGS, 0, "no action entry '%s' (an action is called "
                "through its export or entry)", esc);
        return ZBRT_E_ARGS;
    }
    const char *qn = en->qname ? zbc_image_str(&e->img, en->qname) : NULL;
    zbrt_obj_t o = {OBJ_ACTION, strdup(qn && qn[0] ? qn : type), strdup(parent->path),
                    parent->comp, seed, en, NULL, 0, 0xFFFFFFFFu, NULL, 0, NULL};
    const zbc_act *a = e->img.acttab ? zbc_image_act(&e->img, en->coro) : NULL;
    if (parent->comp != 0 || parent->kind == OBJ_COMP) {
        /* pyvm _place: one of its root node's candidate instances. Without
         * an activation table, the image does not say: it runs as asked. */
        const zbc_actnode *n0 = a != NULL && a->n_nodes ? zbc_act_node(&e->img, a, 0) : NULL;
        if (n0 != NULL) {
            const uint32_t *c = n0->n_comp ? zbc_act_list(&e->img, n0->comp0) : NULL;
            int ok = 0;
            char names[1024] = "";
            size_t m = 0;
            for (uint32_t i = 0; i < n0->n_comp; i++) {
                if (c[i] == parent->comp) ok = 1;
                const char *p = q_inst(e, c[i], 0);
                char pe[256];
                json_escape(pe, sizeof(pe), p[0] ? p : "<root>");
                m += (size_t)snprintf(names + m, m < sizeof(names) ? sizeof(names) - m : 0,
                                      "%s%s", i ? ", " : "", pe);
                if (m >= sizeof(names)) m = sizeof(names) - 1;
            }
            if (!ok) {
                char te[256], pp[256];
                json_escape(te, sizeof(te), o.type);
                json_escape(pp, sizeof(pp), parent->path[0] ? parent->path : "<root>");
                char *ct = strdup(q_inst(e, parent->comp, 1));
                char cte[256];
                json_escape(cte, sizeof(cte), ct);
                free(ct);
                set_err(e->err, ZBRT_E_ARGS, 0, "%s does not run in %s (%s): its instances are %s",
                        te, pp, cte, names[0] ? names : "none");
                free(o.type);
                free(o.path);
                return ZBRT_E_ARGS;
            }
            o.comp_slot = n0->comp_slot;
        }
    }
    o.n_slots = action_slots(e, type);
    o.slots = (uint64_t *)calloc(o.n_slots ? o.n_slots : 1, sizeof(uint64_t));
    int h = obj_add(e, &o);
    if (h <= 0) { free(o.type); free(o.path); free(o.slots); }
    return h;
}

int zbrt_new_obj(zbrt_t *e, const char *type, int64_t parent, uint64_t seed) {
    if (e == NULL || type == NULL) return ZBRT_E_ARGS;
    e->err[0] = 0;
    if (parent == 0) return obj_new_root(e, type, seed);
    zbrt_obj_t *p = obj_get(e, parent, OBJ_ROOT, OBJ_COMP);
    if (p == NULL) return ZBRT_E_ARGS;
    return obj_new_action(e, type, p, seed);
}

int zbrt_sub(zbrt_t *e, int64_t parent, const char *path) {
    if (e == NULL || path == NULL) return ZBRT_E_ARGS;
    e->err[0] = 0;
    zbrt_obj_t *p = obj_get(e, parent, OBJ_ROOT, OBJ_COMP);
    if (p == NULL) return ZBRT_E_ARGS;
    size_t n = strlen(p->path) + strlen(path) + 2;
    char *full = malloc(n);
    if (p->path[0] && path[0]) snprintf(full, n, "%s.%s", p->path, path);
    else snprintf(full, n, "%s", path[0] ? path : p->path);
    uint32_t ni = e->img.comp ? e->img.comp->n_inst : 0;
    for (uint32_t i = 0; i < ni; i++) {
        if (strcmp(q_inst(e, i, 0), full) != 0) continue;
        zbrt_obj_t o = {OBJ_COMP, strdup(q_inst(e, i, 1)), full, i, p->seed,
                        NULL, NULL, 0, 0xFFFFFFFFu, NULL, 0, NULL};
        int h = obj_add(e, &o);
        if (h <= 0) { free(o.type); free(full); }
        return h;
    }
    char esc[256];
    json_escape(esc, sizeof(esc), full);
    free(full);
    set_err(e->err, ZBRT_E_ARGS, 0, "no component instance '%s'", esc);
    return ZBRT_E_ARGS;
}

int zbrt_release_obj(zbrt_t *e, int64_t h) {
    if (e == NULL) return ZBRT_E_ARGS;
    e->err[0] = 0;
    zbrt_obj_t *o = obj_get(e, h, 0, 0);
    if (o == NULL) return ZBRT_E_STATE;
    if (o->kind == OBJ_ROOT) {
        char names[1024] = "";
        size_t m = 0;
        for (zbrt_call_t *c = e->live; c; c = c->next_live) {
            if (c->state != CALL_READY) continue;
            m += (size_t)snprintf(names + m, m < sizeof(names) ? sizeof(names) - m : 0,
                                  "%s%s", m ? ", " : "", c->call[0] ? c->call : "<call>");
            if (m >= sizeof(names)) m = sizeof(names) - 1;
        }
        if (m) {
            set_err(e->err, ZBRT_E_STATE, 0, "cannot release root handle %lld: calls are "
                    "live (%s)", (long long)h, names);
            return ZBRT_E_STATE;
        }
        for (uint32_t i = 1; i < e->n_objs; i++) obj_kill(e, i);
        e->root_h = 0;
        free(e->cobj);
        e->cobj = NULL;
        e->img.cobj = NULL;
        e->constructed = 0;
        return ZBRT_OK;
    }
    if (o->kind == OBJ_ACTION && !obj_call_over(o)) {
        set_err(e->err, ZBRT_E_STATE, 0, "cannot release handle %lld: a call runs on it",
                (long long)h);
        return ZBRT_E_STATE;
    }
    obj_kill(e, (uint32_t)h);
    return ZBRT_OK;
}

/* pyvm Handles._function: function `method` of component `o` (by symbol,
 * or the name after "::"), or a package function by its qualified name. */
static const zbc_entry *obj_function(zbrt_t *e, const zbrt_obj_t *o, const char *method) {
    for (uint32_t i = 0; e->img.entries && i < e->img.entry_count; i++) {
        const zbc_entry *x = &e->img.entries[i];
        if (x->kind != ZBC_ENTRY_FUNCTION || x->comp_type == 0) continue;
        const char *ct = zbc_image_str(&e->img, x->comp_type);
        const char *nm = zbc_image_str(&e->img, x->name);
        if (ct == NULL || nm == NULL || strcmp(ct, o->type) != 0) continue;
        const char *tail = strrchr(nm, ':');
        if (!strcmp(nm, method) || (tail && !strcmp(tail + 1, method))) return x;
    }
    const zbc_entry *x = find_entry(e, method);
    if (x != NULL && x->kind == ZBC_ENTRY_FUNCTION && x->comp_type == 0) return x;
    return NULL;
}

/* The parameter count of entry `x`'s signature. */
static int entry_params(zbrt_t *e, const zbc_entry *x) {
    const char *t = x->sig ? zbc_image_str(&e->img, x->sig) : NULL;
    int n = 0;
    jv v;
    if (t != NULL && jparse(&t, &v, 0) == 0) {
        for (int i = 0; v.t == J_OBJ && i < v.n; i++)
            if (!strcmp(v.k[i], "params") && v.v[i].t == J_ARR) n = v.v[i].n;
        jfree(&v);
    }
    return n;
}

zbrt_call_t *zbrt_call_obj(zbrt_t *e, int64_t obj, const char *method,
                           const uint8_t *args, size_t len) {
    if (e == NULL) return NULL;
    e->err[0] = 0;
    if (method == NULL) method = "";
    zbrt_obj_t *o = obj_get(e, obj, 0, 0);
    if (o == NULL) return NULL;
    char esc[256];
    json_escape(esc, sizeof(esc), method);
    if (o->kind == OBJ_ACTION) {
        if (method[0] && strcmp(method, o->type) != 0) {
            char d[600];
            obj_describe(o, d, sizeof(d));
            set_err(e->err, ZBRT_E_ARGS, 0, "handle %lld is an %s: it is traversed, it has "
                    "no method '%s'", (long long)obj, d, esc);
            return NULL;
        }
        if (!obj_call_over(o)) {
            set_err(e->err, ZBRT_E_STATE, 0, "handle %lld: a call already runs on it",
                    (long long)obj);
            return NULL;
        }
        const char *sym = zbc_image_str(&e->img, o->entry->name);
        uint64_t seed = o->seed;
        uint32_t comp = o->comp, cs = o->comp_slot;
        zbrt_call_t *h = zbrt_call_start_obj(e, sym, NULL, args, len, seed, o->slots, o->n_slots);
        if (h == NULL) return NULL;
        if (comp != 0 && e->img.comp_bases) h->host.cbase = e->img.comp_bases[comp];
        if (cs != 0xFFFFFFFFu && h->n_pins < ZBC_CALL_MAX_ARGS) {
            h->pin_slot[h->n_pins] = cs;   /* pyvm _place: pinned in the cone */
            h->pin_val[h->n_pins] = (int64_t)comp;
            h->host.n_pins = ++h->n_pins;
        }
        for (uint32_t i = 0; i < o->n_pins && h->n_pins < ZBC_CALL_MAX_ARGS; i++) {
            h->pin_slot[h->n_pins] = o->pin_slot[i];   /* zbrt_pin's overrides */
            h->pin_val[h->n_pins] = o->pin_val[i];
            h->host.n_pins = ++h->n_pins;
        }
        if (o->call != NULL) o->call->obj_h = 0;   /* its last call, over */
        o->call = h;
        o->ran = 1;
        h->obj_h = (uint32_t)obj;
        return h;
    }
    const char *entry = method;
    uint32_t comp = 0;
    if (!strcmp(method, "$run_end")) {
        if (o->kind != OBJ_ROOT || !e->img.comp
            || !(e->img.comp->flags & ZBC_COMP_F_RUN_HOOKS)) {
            set_err(e->err, ZBRT_E_ARGS, 0, "$run_end is called on the root of a tree "
                    "with exec run_end blocks");
            return NULL;
        }
        /* on a handle, $run_end runs whether or not a traversal ran */
        e->run_started = 1;
    } else {
        const zbc_entry *x = obj_function(e, o, method);
        if (x == NULL) {
            char te[256];
            json_escape(te, sizeof(te), o->type);
            set_err(e->err, ZBRT_E_ARGS, 0, "%s has no function entry '%s'", te, esc);
            return NULL;
        }
        int np = entry_params(e, x);
        if ((size_t)np != len / 8) {
            char te[256];
            json_escape(te, sizeof(te), o->type);
            set_err(e->err, ZBRT_E_ARGS, 0, "%s::%s takes %d arguments, not %u", te, esc,
                    np, (unsigned)(len / 8));
            return NULL;
        }
        entry = zbc_image_str(&e->img, x->name);
        /* a package function runs in the root, where its `pss_top` is */
        if (x->comp_type != 0) comp = o->comp;
    }
    zbrt_call_t *h = zbrt_call_start_obj(e, entry, NULL, args, len, o->seed, NULL, 0);
    if (h != NULL && comp != 0 && e->img.comp_bases) h->host.cbase = e->img.comp_bases[comp];
    return h;
}

int zbrt_obj_field(zbrt_t *e, int64_t obj, const char *name, uint64_t *out) {
    if (e == NULL || name == NULL) return ZBRT_E_ARGS;
    e->err[0] = 0;
    zbrt_obj_t *o = obj_get(e, obj, OBJ_ACTION, 0);
    if (o == NULL) return ZBRT_E_ARGS;
    if (!o->ran) {
        set_err(e->err, ZBRT_E_STATE, 0, "handle %lld: no call has run on it", (long long)obj);
        return ZBRT_E_STATE;
    }
    if (!obj_call_over(o)) {
        set_err(e->err, ZBRT_E_STATE, 0, "handle %lld: its call is still running", (long long)obj);
        return ZBRT_E_STATE;
    }
    const char *layout = o->entry->obj ? zbc_image_str(&e->img, o->entry->obj) : NULL;
    int64_t i = layout ? layout_slot(layout, name) : -1;
    if (i < 0 || (uint64_t)i >= o->n_slots) {
        char te[256], ne[256];
        json_escape(te, sizeof(te), o->type);
        json_escape(ne, sizeof(ne), name);
        set_err(e->err, ZBRT_E_ARGS, 0, "%s has no field '%s'", te, ne);
        return ZBRT_E_ARGS;
    }
    if (out) *out = o->slots[i];
    return ZBRT_OK;
}

/* A4: field overrides (be-bc interp/handles.py `Handles.pin`,
 * `parse_value`, `type_text`, `overridable`). */

/* pyvm type_text: a field descriptor as PSS writes its type. */
static void pin_type_text(jv *d, char *buf, size_t cap) {
    jv *k = jget(d, "kind"), *w = jget(d, "width"), *sg = jget(d, "signed");
    const char *ks = k && k->t == J_STR ? k->s : "";
    if (!strcmp(ks, "bool")) { snprintf(buf, cap, "bool"); return; }
    if (!strcmp(ks, "enum")) {
        jv *en = jget(d, "enum"), *it = jget(d, "items");
        if (en && en->t == J_STR && en->s[0]) { snprintf(buf, cap, "enum %s", en->s); return; }
        size_t m = (size_t)snprintf(buf, cap, "enum {");
        for (int i = 0; it && it->t == J_ARR && i < it->n && m < cap; i++)
            m += (size_t)snprintf(buf + m, cap - m, "%s%s", i ? ", " : "",
                                  it->v[i].n > 0 && it->v[i].v[0].t == J_STR ? it->v[i].v[0].s : "");
        if (m < cap) snprintf(buf + m, cap - m, "}");
        return;
    }
    if (!strcmp(ks, "int")) {
        snprintf(buf, cap, "%s[%lld]", sg && sg->t == J_BOOL && sg->b ? "int" : "bit",
                 w && w->t == J_INT && w->i ? (long long)w->i : 64LL);
        return;
    }
    snprintf(buf, cap, "%s", ks[0] ? ks : "opaque");
}

static int pin_digit(int c, int base) {
    int v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10
          : c >= 'A' && c <= 'F' ? c - 'A' + 10 : 99;
    return v < base ? v : -1;
}

/* Digits `s` in `base` into *out; underscores between digits (Python's
 * int(), or any for `sized`). *big: past 64 bits. 0: not such digits. */
static int pin_digits(const char *s, int base, int sized, unsigned __int128 *out, int *big) {
    unsigned __int128 v = 0;
    int n = 0, prev_us = 1;
    for (; *s; s++) {
        if (*s == '_') {
            if (!sized && prev_us) return 0;
            prev_us = 1;
            continue;
        }
        int d = pin_digit(*s, base);
        if (d < 0) return 0;
        if (v >> 64) *big = 1; else v = v * (unsigned)base + (unsigned)d;
        n++;
        prev_us = 0;
    }
    if (!n || (!sized && prev_us)) return 0;
    *out = v;
    return 1;
}

/* pyvm _int: Python's int(t, 0) forms or a sized PSS/SV literal (16'h40).
 * 0: not an integer. */
static int pin_int(const char *t, __int128 *out, int *big) {
    unsigned __int128 u;
    const char *q = strchr(t, '\'');
    if (q != NULL) {
        const char *p = t;
        int neg = *p == '-';
        if (neg) p++;
        while (p < q && *p >= '0' && *p <= '9') p++;
        if (p != q) return 0;
        q++;
        if (*q == 's' || *q == 'S') q++;
        int base = *q == 'h' || *q == 'H' ? 16 : *q == 'd' || *q == 'D' ? 10
                 : *q == 'b' || *q == 'B' ? 2 : *q == 'o' || *q == 'O' ? 8 : 0;
        if (!base || !q[1] || !pin_digits(q + 1, base, 1, &u, big)) return 0;
        *out = neg ? -(__int128)u : (__int128)u;
        return 1;
    }
    const char *p = t;
    int neg = 0, base = 10;
    if (*p == '+' || *p == '-') neg = *p++ == '-';
    if (p[0] == '0' && p[1] && strchr("xXoObB", p[1])) {
        base = p[1] == 'x' || p[1] == 'X' ? 16 : p[1] == 'o' || p[1] == 'O' ? 8 : 2;
        p += 2;
        if (*p == '_') p++;
    } else if (p[0] == '0') {               /* Python: no leading zeros but 0... */
        for (const char *z = p; *z; z++) if (*z != '0' && *z != '_') return 0;
    }
    if (!pin_digits(p, base, 0, &u, big)) return 0;
    *out = neg ? -(__int128)u : (__int128)u;
    return 1;
}

/* pyvm parse_value: 0 and *out, or a status with the error set. */
static int pin_parse(zbrt_t *e, const char *text, jv *d, const char *what, int64_t *out) {
    char t[256], tt[512];
    const char *s = text ? text : "";
    while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r') s++;
    snprintf(t, sizeof(t), "%s", s);
    for (size_t n = strlen(t); n && strchr(" \t\r\n", t[n - 1]); n--) t[n - 1] = 0;
    jv *k = jget(d, "kind");
    const char *ks = k && k->t == J_STR ? k->s : "";
    __int128 v = 0;
    int big = 0;
    if (!strcmp(ks, "enum")) {
        jv *it = jget(d, "items");
        const char *name = t, *c;
        while ((c = strstr(name, "::")) != NULL) name = c + 2;
        int ok = pin_int(t, &v, &big) && !big;
        for (int i = 0; it && it->t == J_ARR && i < it->n; i++) {
            jv *x = &it->v[i];
            if (x->n < 2) continue;
            if (x->v[0].t == J_STR && !strcmp(x->v[0].s, name)) { *out = x->v[1].i; return ZBRT_OK; }
        }
        for (int i = 0; ok && it && it->t == J_ARR && i < it->n; i++)
            if (it->v[i].n >= 2 && (__int128)it->v[i].v[1].i == v) { *out = (int64_t)v; return ZBRT_OK; }
        char items[512] = "", ie[600];
        size_t m = 0;
        for (int i = 0; it && it->t == J_ARR && i < it->n && m < sizeof(items); i++)
            m += (size_t)snprintf(items + m, sizeof(items) - m, "%s%s", i ? ", " : "",
                                  it->v[i].n && it->v[i].v[0].t == J_STR ? it->v[i].v[0].s : "");
        pin_type_text(d, tt, sizeof(tt));
        char te[600];
        json_escape(te, sizeof(te), tt);
        json_escape(ie, sizeof(ie), items);
        set_err(e->err, ZBRT_E_ARGS, 0, "%s: not an item of %s (%s)", what, te, ie);
        return ZBRT_E_ARGS;
    }
    if (!strcmp(ks, "bool")) {
        if (!strcasecmp(t, "true") || !strcmp(t, "1")) *out = 1;
        else if (!strcasecmp(t, "false") || !strcmp(t, "0")) *out = 0;
        else {
            set_err(e->err, ZBRT_E_ARGS, 0, "%s: not a bool (true or false)", what);
            return ZBRT_E_ARGS;
        }
        return ZBRT_OK;
    }
    if (!pin_int(t, &v, &big)) {
        set_err(e->err, ZBRT_E_ARGS, 0, "%s: not an integer", what);
        return ZBRT_E_ARGS;
    }
    jv *w = jget(d, "width"), *sg = jget(d, "signed");
    int wd = w && w->t == J_INT && w->i > 0 && w->i <= 64 ? (int)w->i : 64;
    int sgn = sg && sg->t == J_BOOL && sg->b;
    __int128 lo = sgn ? -((__int128)1 << (wd - 1)) : 0;
    __int128 hi = sgn ? ((__int128)1 << (wd - 1)) - 1 : ((__int128)1 << wd) - 1;
    if (big || v < lo || v > hi) {
        char te[600];
        pin_type_text(d, tt, sizeof(tt));
        json_escape(te, sizeof(te), tt);
        if (sgn) set_err(e->err, ZBRT_E_ARGS, 0, "%s: out of range for %s (%lld..%lld)",
                         what, te, (long long)lo, (long long)hi);
        else set_err(e->err, ZBRT_E_ARGS, 0, "%s: out of range for %s (0..%llu)",
                     what, te, (unsigned long long)hi);
        return ZBRT_E_ARGS;
    }
    *out = (int64_t)(uint64_t)v;
    return ZBRT_OK;
}

int zbrt_pin(zbrt_t *e, int64_t obj, const char *path, const char *text) {
    if (e == NULL || path == NULL) return ZBRT_E_ARGS;
    e->err[0] = 0;
    zbrt_obj_t *o = obj_get(e, obj, OBJ_ACTION, 0);
    if (o == NULL) return ZBRT_E_ARGS;
    if (!obj_call_over(o)) {
        set_err(e->err, ZBRT_E_STATE, 0, "handle %lld: a call runs on it", (long long)obj);
        return ZBRT_E_STATE;
    }
    const char *layout = o->entry->obj ? zbc_image_str(&e->img, o->entry->obj) : NULL;
    jv lv;
    memset(&lv, 0, sizeof(lv));
    const char *lp = layout;
    if (lp == NULL || jparse(&lp, &lv, 0) != 0) lv.t = J_NULL;
    char te[256], pe[256], xe[256];
    json_escape(te, sizeof(te), o->type);
    json_escape(pe, sizeof(pe), path);
    json_escape(xe, sizeof(xe), text ? text : "");
    int slot = -1, st = ZBRT_OK;
    jv *d = NULL;
    for (int i = 0; lv.t == J_ARR && i < lv.n; i++) {
        jv *x = &lv.v[i];
        if (x->t == J_ARR && x->n >= 2 && x->v[0].t == J_STR && !strcmp(x->v[0].s, path)) {
            slot = i;
            d = &x->v[1];
        }
    }
    jv *k = d ? jget(d, "kind") : NULL;
    int over = d && !strchr(path, '$') && k && k->t == J_STR
            && (!strcmp(k->s, "int") || !strcmp(k->s, "bool") || !strcmp(k->s, "enum"));
    if (!over) {
        char known[1024] = "";
        size_t m = 0;
        for (int i = 0; lv.t == J_ARR && i < lv.n && m < sizeof(known); i++) {
            jv *x = &lv.v[i], *xk;
            if (x->t != J_ARR || x->n < 2 || x->v[0].t != J_STR || strchr(x->v[0].s, '$')) continue;
            xk = jget(&x->v[1], "kind");
            if (!xk || xk->t != J_STR || (strcmp(xk->s, "int") && strcmp(xk->s, "bool")
                                          && strcmp(xk->s, "enum"))) continue;
            char ne[256];
            json_escape(ne, sizeof(ne), x->v[0].s);
            m += (size_t)snprintf(known + m, sizeof(known) - m, "%s%s", m ? ", " : "", ne);
        }
        if (known[0]) set_err(e->err, ZBRT_E_ARGS, 0, "%s has no field '%s' to override (fields: %s)",
                              te, pe, known);
        else set_err(e->err, ZBRT_E_ARGS, 0, "%s has no field '%s' to override", te, pe);
        st = ZBRT_E_ARGS;
    } else if ((uint32_t)slot >= o->n_slots) {
        set_err(e->err, ZBRT_E_ARGS, 0, "%s: field '%s' has no slot", te, pe);
        st = ZBRT_E_ARGS;
    } else {
        char what[800];
        int64_t v = 0;
        snprintf(what, sizeof(what), "%s: override %s=%s", te, pe, xe);
        st = pin_parse(e, text, d, what, &v);
        if (st == ZBRT_OK) {
            uint32_t i = 0;
            while (i < o->n_pins && o->pin_slot[i] != (uint32_t)slot) i++;
            if (i == ZBC_CALL_MAX_ARGS) {
                set_err(e->err, ZBRT_E_ARGS, 0, "%s: more than %d overrides", te, ZBC_CALL_MAX_ARGS);
                st = ZBRT_E_ARGS;
            } else {
                o->pin_slot[i] = (uint32_t)slot;
                o->pin_val[i] = v;
                if (i == o->n_pins) o->n_pins++;
            }
        }
    }
    jfree(&lv);
    return st;
}

static void set_call_err(zbrt_call_t *h);

/* `notify` of a notification taken (trace-schema.md): the platform side a
 * replay feeds back. A host event: coroutine 0, on when the sink's
 * every-coroutine mask has the bit (pyvm VM.host_event). */
static void ev_notify(zbc_ev_sink_t *s, uint32_t kind, uint32_t id,
                      uint64_t value, int delivered) {
    if (!s || !s->any || !(s->mask & ZBC_EV_NOTIFY)) return;
    zbc_ev_begin(s, "notify", 0, 0);
    zbc_ev_map(s, 3);
    zbc_ev_key(s, "delivered");
    zbc_ev_bool(s, delivered);
    if (kind == ZBRT_N_IRQ) zbc_ev_key(s, "irq");
    else if (kind == ZBRT_N_CHAN) zbc_ev_key(s, "chan");
    else zbc_ev_key(s, "kind");
    zbc_ev_uint(s, kind == ZBRT_N_IRQ || kind == ZBRT_N_CHAN ? id : kind);
    zbc_ev_key(s, "value");
    zbc_ev_uint(s, value);
    zbc_ev_end(s);
}

/* A host put on the host-fed channel `id` (its EVENT row): try_put, the
 * ring as be-bc's _chan_put has it (`buf + (head + count) % depth`). 0, or
 * -1 (full; the call's error set). Spinning get()s see it on their re-test. */
static int chan_put(zbrt_call_t *h, uint32_t id, uint64_t value) {
    zbrt_t *e = h->e;
    const zbc_evtent *ev = &e->img.events[id];
    uint64_t *c = e->cobj;
    if (c[ev->count] >= ev->depth) {
        char esc[128];
        const char *p = zbc_image_str(&e->img, ev->path);
        json_escape(esc, sizeof(esc), p ? p : "?");
        h->state = CALL_ERROR;
        h->res.status = ZBC_ERR_UNSUPPORTED_OP;
        set_err(h->err, ZBRT_ERROR, 0, "host put on full channel %s", esc);
        return -1;
    }
    if (ev->width > 0 && ev->width < 64) {
        value &= (1ull << ev->width) - 1;
        if ((ev->flags & 1) && (value >> (ev->width - 1)) & 1)
            value |= ~((1ull << ev->width) - 1);
    }
    c[ev->buf + (c[ev->head] + c[ev->count]) % ev->depth] = value;
    c[ev->count]++;
    e->progress++;                /* a call waiting on it may run on */
    return 0;
}

/* Interrupt handler threads whose end zbrt_on_irq_done reports. A thread's
 * exit_f is given only the thread, so the records are kept here; a call's go
 * when it ends (zbrt_call_end: a handler that never finished is not done). */
typedef struct irq_rec_s {
    zsp_thread_t *t;
    zbrt_call_t  *h;
    uint32_t      id;
    uint64_t      seq;
    struct irq_rec_s *next;
} irq_rec_t;
static irq_rec_t *g_irq_recs;

static void irq_exit(zsp_thread_t *t) {
    for (irq_rec_t **p = &g_irq_recs; *p; p = &(*p)->next) {
        irq_rec_t *r = *p;
        if (r->t != t) continue;
        *p = r->next;
        zbrt_t *e = r->h->e;
        if (e != NULL && e->irq_done != NULL)
            e->irq_done(e->irq_done_ud, r->id, r->seq);
        free(r);
        return;
    }
}

static void irq_watch(zbrt_call_t *h, zsp_thread_t *t, uint32_t id, uint64_t seq) {
    irq_rec_t *r = (irq_rec_t *)malloc(sizeof(*r));
    if (r == NULL) return;
    r->t = t;
    r->h = h;
    r->id = id;
    r->seq = seq;
    r->next = g_irq_recs;
    g_irq_recs = r;
    t->exit_f = &irq_exit;
}

static void irq_drop(zbrt_call_t *h) {
    for (irq_rec_t **p = &g_irq_recs; *p;) {
        irq_rec_t *r = *p;
        if (r->h == h) { *p = r->next; free(r); }
        else p = &r->next;
    }
}

void zbrt_on_irq_done(zbrt_t *e, zbrt_irq_done_f fn, void *ud) {
    if (!e) return;
    e->irq_done = fn;
    e->irq_done_ud = ud;
}

/* Take the engine's notifications into call `h` (host-abi.md "Notify"): an
 * IRQ starts the interrupt handler as a thread of its own in the root
 * component, seeded like the call (pyvm HostCall._irq); a CHAN puts on its
 * channel. A kind with no handler ends the call in ERROR, as pyvm's VMError
 * does. */
static int take_notes(zbrt_call_t *h) {
    zbrt_t *e = h->e;
    uint32_t n = e->n_notes;
    e->n_notes = 0;
    for (uint32_t i = 0; i < n; i++) {
        int chan = e->notes[i].kind == ZBRT_N_CHAN && e->cobj != NULL
                   && e->notes[i].id < e->img.event_count;
        ev_notify(h->host.events, e->notes[i].kind, e->notes[i].id, e->notes[i].value,
                  chan || (e->notes[i].kind == ZBRT_N_IRQ && e->irq_coro != 0xFFFFFFFFu));
        if (chan) {
            if (chan_put(h, e->notes[i].id, e->notes[i].value) != 0) return -1;
            continue;
        }
        if (e->notes[i].kind == ZBRT_N_IRQ && e->irq_coro != 0xFFFFFFFFu) {
            /* The handler's one parameter, if it has one, is the line (a
             * zero-parameter handler never reads it); the frame copies it. */
            uint64_t irq_args[ZBC_CALL_MAX_ARGS] = {0};
            irq_args[0] = e->notes[i].id;
            zsp_thread_t *t = zsp_timebase_thread_create(
                h->tb, &zbc_interp_task, ZSP_THREAD_FLAGS_NONE,
                &e->img, (int)e->irq_coro, (zbc_result_t *)0, (zbc_obj_t *)0,
                (uint32_t)0, &h->spawn_budget, &h->host, h->seed,
                (const uint64_t *)irq_args, (uint32_t)0, &h->res, (uint32_t)0, ZBC_FRAME_ROOT);
            e->irq_seq++;
            if (t != NULL && e->irq_done != NULL) {
                if (t->leaf == NULL)    /* it ended as it started */
                    e->irq_done(e->irq_done_ud, e->notes[i].id, e->irq_seq);
                else
                    irq_watch(h, t, e->notes[i].id, e->irq_seq);
            }
            continue;
        }
        h->state = CALL_ERROR;
        h->res.status = ZBC_ERR_UNSUPPORTED_OP;
        set_err(h->err, ZBRT_ERROR, 0, "notify kind %u has no handler",
                (unsigned)e->notes[i].kind);
        return -1;
    }
    return 0;
}

int zbrt_set_irq(zbrt_t *e, const char *entry) {
    if (e == NULL) return ZBRT_E_ARGS;
    if (entry == NULL || entry[0] == 0) {
        e->irq_coro = 0xFFFFFFFFu;
        return ZBRT_OK;
    }
    for (uint32_t i = 0; i < e->img.entry_count; i++) {
        const char *nm = zbc_image_str(&e->img, e->img.entries[i].name);
        if (nm && strcmp(nm, entry) == 0) {
            e->irq_coro = e->img.entries[i].coro;
            return ZBRT_OK;
        }
    }
    char esc[128];
    json_escape(esc, sizeof(esc), entry);
    set_err(e->err, ZBRT_E_ARGS, 0, "no entry named '%s'", esc);
    return ZBRT_E_ARGS;
}

int zbrt_bind(zbrt_t *e, uint32_t coro, int on) {
    if (e == NULL) return ZBRT_E_ARGS;
    if (coro >= e->img.coro_count) {
        set_err(e->err, ZBRT_E_ARGS, 0, "no coroutine %u", (unsigned)coro);
        return ZBRT_E_ARGS;
    }
    if (e->bound == NULL) {
        if (!on) return ZBRT_OK;
        e->bound = (uint8_t *)calloc(e->img.coro_count, 1);
        if (e->bound == NULL) return ZBRT_E_STATE;
    }
    e->bound[coro] = on ? 1 : 0;
    return ZBRT_OK;
}

int zbrt_notify(zbrt_t *e, uint32_t kind, uint32_t id, uint64_t value) {
    if (e == NULL) return ZBRT_E_ARGS;
    if (kind == ZBRT_N_CHAN && id >= e->img.event_count) {
        set_err(e->err, ZBRT_E_ARGS, 0, "no host-fed channel %u", (unsigned)id);
        return ZBRT_E_ARGS;
    }
    if (e->n_notes >= ZBRT_NOTES_MAX) {
        set_err(e->err, ZBRT_E_STATE, 0, "more than %d notifications before a run",
                ZBRT_NOTES_MAX);
        return ZBRT_E_STATE;
    }
    e->notes[e->n_notes].kind = kind;
    e->notes[e->n_notes].id = id;
    e->notes[e->n_notes].value = value;
    e->n_notes++;
    return ZBRT_OK;
}

/* A5: traversal `h` takes the traversal slot (host-abi.md "Concurrent
 * calls", pyvm CallTable.admit): when no traversal holds it (one DONE or
 * ERROR but not ended does not) and none queued before it. The queue is
 * FIFO by first zbrt_run; ending a queued call drops it. 0: it waits its
 * turn, or ended in ERROR (self-wait, zbrt_call_inside). */
static int take_turn(zbrt_call_t *h) {
    zbrt_t *e = h->e;
    if (h->qseq == 0) h->qseq = ++e->next_qseq;
    int first = e->trav == NULL || e->trav->state != CALL_READY;
    for (zbrt_call_t *c = e->live; first && c; c = c->next_live)
        if (c != h && c != e->trav && c->traversal && c->state == CALL_READY
                && c->qseq != 0 && c->qseq < h->qseq)
            first = 0;
    if (first) {
        e->trav = h;
        return 1;
    }
    zbrt_call_t *a = e->trav, *o = h->in_outer;
    h->in_outer = NULL;
    struct zbrt_out_s *ao = (o != NULL && o == a && a->state == CALL_READY)
                            ? out_find(a, h->in_rid, 0) : NULL;
    if (ao != NULL) {
        /* Started inside a request of the active traversal, which cannot
         * end before the request returns (pyvm CallTable.self_wait). */
        const zbrt_req_t *q = &ao->req;
        char what[160];
        if (q->api == ZBRT_API_MEM)
            snprintf(what, sizeof(what), "%s of 0x%llx", q->kind ? "write" : "read",
                     (unsigned long long)q->addr);
        else if (q->name != NULL)
            json_escape(what, sizeof(what), q->name);
        else
            snprintf(what, sizeof(what), "fn %u", (unsigned)q->fn);
        h->state = CALL_ERROR;
        h->res.status = ZBC_ERR_UNSUPPORTED_OP;
        set_err(h->err, ZBRT_ERROR, 0,
                "self-wait: traversal %s was started inside request %u (%s) of "
                "the active traversal %s; it would wait for %s to end, and %s "
                "waits for that request. One traversal runs at a time: start "
                "the second after the first ends, or call a function instead",
                h->call, (unsigned)q->req_id, what, a->call, a->call, a->call);
    }
    return 0;
}

int zbrt_call_inside(zbrt_call_t *h, zbrt_call_t *outer, uint32_t req_id) {
    if (h == NULL || outer == NULL) return ZBRT_E_ARGS;
    h->in_outer = outer;
    h->in_rid = req_id;
    return ZBRT_OK;
}

static int run_call(zbrt_call_t *h) {
    if (h->state != CALL_READY) {
        set_err(h->err, ZBRT_E_STATE, 0, "the call has ended");
        return ZBRT_E_STATE;
    }
    if (h->noop) {
        h->state = CALL_DONE;
        return ZBRT_DONE;
    }
    if (h->traversal && h->e->trav != h && !take_turn(h)) {
        if (h->state == CALL_ERROR) return ZBRT_ERROR;
        memset(&h->wait_reqs, 0, sizeof(h->wait_reqs));
        h->wait_reqs.status = ZBRT_WAIT;
        h->wait_reqs.on = ZBRT_ON_TURN;
        h->wait_reqs.reg_id = h->wait_reqs.src_ref = 0xFFFFFFFFu;
        h->in_wait_reqs = 1;
        return ZBRT_WAIT;
    }
    h->in_outer = NULL;
    if (h->failed) {
        /* zbrt_fail: the call ends with the host's error */
        h->state = CALL_ERROR;
        return ZBRT_ERROR;
    }
    /* A WAIT is over: the host has waited, and the engine's time (moved to
     * the timed batch when the WAIT was posted) is now. */
    if (h->yield.state == ZBC_YIELD_WAIT) h->yield.state = ZBC_YIELD_NONE;
    /* Run again while stopped: continue. */
    if (h->yield.state == ZBC_YIELD_STOP) zbrt_dbg_resume(h, ZBRT_RESUME);
    if (h->e->n_notes && take_notes(h) != 0) return ZBRT_ERROR;
    /* A request not taken yet: the host takes it before anything runs.
     * Taken ones leave the other threads running (A10b2). */
    h->in_wait_reqs = 0;
    if (out_find(h, 0, 1) != NULL) return ZBRT_REQS;
    if (h->hook == 1) {
        /* exec run_start: init_coro + 1 in instance 0, no object, no pins
         * (pyvm vm.py `_run_hook`); the entry's cbase is set by now. */
        h->entry_cbase = h->host.cbase;
        h->entry_npins = h->host.n_pins;
        h->host.cbase = 0;
        h->host.n_pins = 0;
        h->hook = 2;
        zsp_timebase_thread_create(
            h->tb, &zbc_interp_task, ZSP_THREAD_FLAGS_NONE,
            &h->e->img, (int)(h->e->img.comp->init_coro + 1u), &h->res, (zbc_obj_t *)0,
            (uint32_t)0, &h->spawn_budget, &h->host, h->seed, (const uint64_t *)0, (uint32_t)0,
            &h->res, (uint32_t)0, ZBC_FRAME_ROOT);
    }
drain:
    if (zbc_drain_until(h->tb, &h->e->img, &h->res, &h->yield) == 0)
        goto quiet;
    /* Stopped on a request: show it as zbrt_req_t. */
    {
        const zbc_yield_t *y = &h->yield;
        zbrt_req_t *r = &h->req;
        memset(r, 0, sizeof(*r));
        if (y->state == ZBC_YIELD_WAIT && y->on_event && h->e->n_notes) {
            /* notified during this run (an IRQ raised as a handler ended,
             * zbrt_on_irq_done): take it now, as the next run would */
            h->yield.state = ZBC_YIELD_NONE;
            if (take_notes(h) != 0) return ZBRT_ERROR;
            goto drain;
        }
        if (y->state == ZBC_YIELD_WAIT) {
            /* `now` stays the time the call waits from until it runs again. */
            r->status = ZBRT_WAIT;
            r->on = y->on_event ? ZBRT_ON_EVENT : ZBRT_ON_TIME;
            r->delay = y->delay;
            /* the timebase has moved to the timer's batch already */
            h->due = zsp_timebase_current_ticks(h->tb);
            h->idle_at = h->e->progress;
            r->reg_id = 0xFFFFFFFFu;
            r->src_ref = 0xFFFFFFFFu;
            return r->status;
        }
        if (y->state == ZBC_YIELD_STOP) {
            h->res.now = zsp_timebase_current_ticks(h->tb);
            r->status = ZBRT_STOP;
            r->reg_id = 0xFFFFFFFFu;
            r->src_ref = h->e->dbg.stop.src_ref;
            if (h->e->dbg.stop.reason == ZBC_DBG_ERROR)
                h->e->dbg.stop.message = zbc_status_name(h->e->dbg.stop.status);
            return r->status;
        }
        h->res.now = zsp_timebase_current_ticks(h->tb);
        if (out_find(h, 0, 1) != NULL) {
            r->status = ZBRT_REQS;
            return r->status;
        }
        /* every open request taken (or none free): wait for an answer */
        memset(&h->wait_reqs, 0, sizeof(h->wait_reqs));
        h->wait_reqs.status = ZBRT_WAIT;
        h->wait_reqs.on = ZBRT_ON_REQS;
        h->wait_reqs.reg_id = h->wait_reqs.src_ref = 0xFFFFFFFFu;
        h->in_wait_reqs = 1;
        return ZBRT_WAIT;
    }
quiet:
    if (h->hook == 2 && h->res.status == ZBC_OK) {
        /* run_start is over: the entry runs, in its own instance */
        h->hook = 0;
        h->host.cbase = h->entry_cbase;
        h->host.n_pins = h->entry_npins;
        start_thread(h, h->entry_coro);
        goto drain;
    }
    h->res.now = zsp_timebase_current_ticks(h->tb);
    if (h->res.status != ZBC_OK) {
        h->state = CALL_ERROR;
        set_call_err(h);
        return ZBRT_ERROR;
    }
    h->state = CALL_DONE;
    return ZBRT_DONE;
}

/* h's ERROR JSON with message `msg` and no location (zbrt_error's keys). */
static void call_err(zbrt_call_t *h, const char *msg) {
    char esc[ZBRT_ERR_MAX / 2];
    json_escape(esc, sizeof(esc), msg);
    snprintf(h->err, ZBRT_ERR_MAX,
             "{\"message\":\"%s\",\"status\":%d,\"halted_op\":0,\"call\":\"%s\","
             "\"coro\":null,\"pc\":null,\"src_ref\":null,\"file\":null,\"line\":null,"
             "\"col\":null,\"thread\":null}", esc, ZBRT_ERROR, h->call);
}

/* A7a2: the engine cannot go on (pyvm CallTable.fatal): `err` is the
 * fatal's ERROR JSON, call_id/entry/comp the call it happened in (0: none).
 * The listeners hear it (sev FATAL); then every call not ended ends in
 * ERROR with it, started or queued, unheard (release_all); calls not yet
 * run are refused until zbrt_new_obj builds a new tree. */
static void fatal(zbrt_t *e, uint32_t call_id, const char *entry, const char *comp,
                  const char *err) {
    if (e->fatal_msg[0] == 0) {
        snprintf(e->fatal_err, sizeof(e->fatal_err), "%s", err);
        /* the message: the JSON's "message" string, unescaped */
        const char *m = strstr(err, "\"message\":\"");
        size_t n = 0;
        if (m) {
            for (m += 11; *m && *m != '"' && n + 1 < sizeof(e->fatal_msg); m++) {
                if (*m == '\\' && m[1]) m++;
                e->fatal_msg[n++] = *m;
            }
        }
        if (n == 0) n = (size_t)snprintf(e->fatal_msg, sizeof(e->fatal_msg), "fatal");
        e->fatal_msg[n] = 0;
    }
    zbrt_event_t ev = {ZBRT_SEV_FATAL, call_id, entry, comp, err};
    for (uint32_t i = 0; i < e->n_listeners; i++)
        e->listeners[i].fn(e->listeners[i].ud, &ev);
    for (zbrt_call_t *c = e->live; c; c = c->next_live) {
        if (c->state != CALL_READY) continue;
        snprintf(c->err, ZBRT_ERR_MAX, "%s", e->fatal_err);
        c->state = CALL_ERROR;
        c->heard = c->released = 1;
    }
    for (zbrt_call_t *c = e->live; c; c = c->next_live)
        if (c->released) fire_done(c);
}

const char *zbrt_fatal(zbrt_t *e) {
    return e ? e->fatal_msg : "";
}

const char *zbrt_fatal_error(zbrt_t *e) {
    return e && e->fatal_msg[0] ? e->fatal_err : "";
}

/* A7: a call that ended in ERROR, heard once by each listener (pyvm
 * CallTable.ended); sev, the call, the instance it ran in, and its ERROR
 * JSON (zbrt_error's: message, file, line, col, src_ref). */
static void hear_error(zbrt_call_t *h) {
    zbrt_t *e = h->e;
    if (h->heard || e->n_listeners == 0) return;
    h->heard = 1;
    const char *comp = h->obj_h && h->obj_h < e->n_objs && e->objs[h->obj_h].path
                       ? e->objs[h->obj_h].path : "";
    zbrt_event_t ev = {ZBRT_SEV_ERROR, h->id, h->call, comp, h->err};
    for (uint32_t i = 0; i < e->n_listeners; i++)
        e->listeners[i].fn(e->listeners[i].ud, &ev);
}

int zbrt_run(zbrt_call_t *h) {
    if (h == NULL) return ZBRT_E_ARGS;
    zbrt_t *e = h->e;
    if (h->released) return ZBRT_ERROR;
    if (!h->started && h->state == CALL_READY && e->fatal_msg[0]) {
        /* pyvm HostCall.run: after a fatal, a call not started is refused,
         * quietly (no event) */
        char m[ZBRT_ERR_MAX / 2 + 64];
        snprintf(m, sizeof(m), "refused: the engine stopped on a fatal error: %s", e->fatal_msg);
        call_err(h, m);
        h->state = CALL_ERROR;
        h->heard = h->released = 1;
        return ZBRT_ERROR;
    }
    h->started = 1;
    int rc = run_call(h);
    if (rc == ZBRT_ERROR) hear_error(h);
    if (rc == ZBRT_DONE || rc == ZBRT_ERROR) fire_done(h);
    return rc;
}

/* A8a1: the completion object (host-abi.md "Completion"; pyvm
 * HostCall.status/on_done). Each callback runs once, at the end. */
static void fire_done(zbrt_call_t *h) {
    while (h->n_done) {
        uint32_t n = h->n_done;
        struct zbrt_done_s *fns = h->done_fns;
        h->done_fns = NULL;
        h->n_done = 0;
        for (uint32_t i = 0; i < n; i++)
            fns[i].fn(fns[i].ud, h, h->state == CALL_DONE ? ZBRT_DONE : ZBRT_ERROR);
        free(fns);
    }
}

/* A8a2: the host's clock and what is left to do (host-abi.md "Completion";
 * pyvm CallTable.set_time/pending, HostCall.runnable). */
int zbrt_set_clock(zbrt_t *e, uint64_t ticks) {
    if (e == NULL) return ZBRT_E_ARGS;
    if (e->has_now && ticks < e->now) {
        set_err(e->err, ZBRT_E_STATE, 0, "set_time(%llu) is before %llu",
                (unsigned long long)ticks, (unsigned long long)e->now);
        return ZBRT_E_STATE;
    }
    e->has_now = 1;
    e->now = ticks;
    return ZBRT_OK;
}

/* A run of `h` now could do something: not run yet (a traversal: its turn
 * would come), its request completed, its timer due on the host's clock, or
 * idle on TIME / EVENT while another call made progress or a note came. */
static int runnable(zbrt_call_t *h) {
    zbrt_t *e = h->e;
    if (h->state != CALL_READY || h->released) return 0;
    if (!h->started || (h->in_wait_reqs && h->wait_reqs.on == ZBRT_ON_TURN)) {
        if (!h->traversal || e->trav == h) return 1;
        if (e->trav != NULL && e->trav->state == CALL_READY) return 0;
        /* the queue: by first run, then the ones not run yet by creation
         * (pyvm queues a traversal the first time it is asked about) */
        for (zbrt_call_t *c = e->live; c; c = c->next_live)
            if (c != h && c->traversal && c->state == CALL_READY && !c->released
                    && (c->qseq != 0 ? h->qseq == 0 || c->qseq < h->qseq
                                     : h->qseq == 0 && c->id < h->id))
                return 0;
        return 1;
    }
    /* open requests: only an answered thread can run (A10b2) */
    if (h->n_out || h->yield.state == ZBC_YIELD_PENDING) return h->tb->ready_head != NULL;
    if (h->yield.state != ZBC_YIELD_WAIT) return 1;
    if (!h->yield.on_event && e->has_now && e->now >= h->due) return 1;
    return e->n_notes != 0 || e->progress != h->idle_at;
}

uint32_t zbrt_pending(zbrt_t *e, uint32_t *ready, uint32_t *reqs, int64_t *next_time) {
    uint32_t nr = 0, nq = 0;
    int64_t nt = -1;
    for (zbrt_call_t *c = e ? e->live : NULL; c; c = c->next_live) {
        if (c->state != CALL_READY || c->released) continue;
        nr += (uint32_t)runnable(c);
        nq += c->n_out;
        if (c->started && c->yield.state == ZBC_YIELD_WAIT && !c->yield.on_event
                && (nt < 0 || (int64_t)c->due < nt))
            nt = (int64_t)c->due;
    }
    if (ready) *ready = nr;
    if (reqs) *reqs = nq;
    if (next_time) *next_time = nt;
    return (nr ? ZBRT_PEND_READY : 0) | (nq ? ZBRT_PEND_REQS : 0)
         | (nt >= 0 ? ZBRT_PEND_TIME : 0);
}

/* A8a3: the request `h` just issued, served by the handler linked for its
 * API and executor if there is one (pyvm CallTable._serve_linked): its
 * answer completes it, ZBRT_DEFER leaves it for the host to complete later
 * (taken: zbrt_take gives it no more), another status fails it. */
static void serve_linked(zbrt_call_t *h) {
    zbrt_t *e = h->e;
    struct zbrt_out_s *o;
    for (;;) {
        if (e->n_links == 0 || h->state != CALL_READY || h->in_wait_reqs || h->failed)
            return;
        /* the open requests not taken nor offered yet, oldest first */
        o = NULL;
        for (uint32_t i = 0; i < ZBRT_MAX_OUT; i++)
            if (h->out[i].used && !h->out[i].taken && !h->out[i].offered
                    && (o == NULL || h->out[i].req.req_id < o->req.req_id))
                o = &h->out[i];
        if (o == NULL) return;
        o->offered = 1;
        const zbc_yield_t *y = &o->y;
        const struct zbrt_link_s *l = link_of(e, o->req.api,
            y->executor == ZBRT_NO_EXECUTOR ? -2 : (int64_t)y->executor);
        if (l == NULL || (y->kind == ZBC_YIELD_ACCESS && !y->is_write && y->size > 8))
            continue;                   /* a wide read stays the host's */
        uint32_t rid = o->req.req_id;
        int kind = y->kind, is_write = y->is_write;
        uint32_t flags = y->flags, n_ret = y->n_ret;
        uint64_t vals[ZBC_CALL_MAX_ARGS] = {0};
        int rc = l->fn(l->ud, &o->req, vals);
        if (h->state != CALL_READY || out_find(h, rid, 0) != o)
            continue;                   /* the handler answered it itself */
        if (rc == ZBRT_DEFER) {
            o->taken = 1;
            continue;
        }
        if (rc != ZBRT_OK) {
            char m[160];
            snprintf(m, sizeof(m), "the handler linked for %s failed (%d)",
                     o->req.name ? o->req.name : "the request", rc);
            zbrt_fail(h, rid, m);
            return;
        }
        size_t len = (kind == ZBC_YIELD_ACCESS) ? (is_write ? 0 : 8u)
                   : ((flags & ZBC_F_HAS_RET) ? 8u * (n_ret ? n_ret : 1u) : 0);
        uint8_t buf[8 * ZBC_CALL_MAX_ARGS];
        for (size_t i = 0; i < len; i++) buf[i] = (uint8_t)(vals[i / 8] >> (8 * (i % 8)));
        zbrt_complete(h, rid, buf, len);
    }
}

static int by_id(const void *a, const void *b) {
    uint32_t x = (*(zbrt_call_t *const *)a)->id, y = (*(zbrt_call_t *const *)b)->id;
    return x < y ? -1 : x > y;
}

int zbrt_step(zbrt_t *e, uint32_t budget) {
    if (e == NULL) return ZBRT_E_ARGS;
    int n = 0;
    for (;;) {
        /* a round: the calls live now, in the order they were made */
        uint32_t k = 0, cap = 0;
        for (zbrt_call_t *c = e->live; c; c = c->next_live) cap++;
        zbrt_call_t **v = cap ? malloc(cap * sizeof(*v)) : NULL;
        if (cap && v == NULL) return n;
        for (zbrt_call_t *c = e->live; c; c = c->next_live) v[k++] = c;
        qsort(v, k, sizeof(*v), by_id);
        int ran = 0;
        for (uint32_t i = 0; i < k; i++) {
            if (budget && (uint32_t)n >= budget) {
                free(v);
                return n;
            }
            zbrt_call_t *c = v[i];
            if (!runnable(c)) continue;
            int rc = zbrt_run(c);
            n++;
            ran = 1;
            if (rc == ZBRT_REQS) serve_linked(c);
        }
        free(v);
        if (!ran) return n;
    }
}

/* A8a4: a host loop driving `calls` (NULL: every live call) found none can
 * run, no timer due and nothing for it to notify: the deadlock, a fatal
 * (pyvm _Loop.dead / deadlock, CallTable.waits). The message names what each
 * live one of `calls` waits on, unless it is the only one and started. */
int zbrt_deadlock(zbrt_t *e, zbrt_call_t *const *calls, uint32_t n) {
    if (e == NULL || (calls == NULL && n)) return ZBRT_E_ARGS;
    static const char dead[] = "deadlock: every running thread waits on a channel "
                               "that nothing can put to or get from";
    zbrt_call_t *all = e->live;
    uint32_t live = 0, unstarted = 0;
    for (uint32_t i = 0; calls ? i < n : all != NULL; i++) {
        zbrt_call_t *c = calls ? calls[i] : all;
        if (!calls) all = all->next_live;
        if (c->state != CALL_READY) continue;
        live++;
        if (!c->started || (c->traversal && e->trav != c)) unstarted++;   /* pyvm: no thread yet */
    }
    char m[ZBRT_ERR_MAX / 2];
    size_t k = (size_t)snprintf(m, sizeof(m), "%s", dead);
    if (live > 1 || unstarted) {
        k += (size_t)snprintf(m + k, sizeof(m) - k,
                              ", and no other call can run or put to it: ");
        const char *sep = "";
        all = e->live;
        for (uint32_t i = 0; k < sizeof(m) && (calls ? i < n : all != NULL); i++) {
            zbrt_call_t *c = calls ? calls[i] : all;
            if (!calls) all = all->next_live;
            if (c->state != CALL_READY) continue;
            const zbrt_req_t *r = c->in_wait_reqs ? &c->wait_reqs : &c->req;
            const char *on = r->on == ZBRT_ON_EVENT ? "an event" : r->on == ZBRT_ON_TIME
                             ? "TIME" : r->on == ZBRT_ON_REQS ? "REQS" : "TURN";
            if (c->traversal && e->trav != c)
                k += (size_t)snprintf(m + k, sizeof(m) - k, "%s%s (queued behind traversal %s)",
                                      sep, c->call, e->trav ? e->trav->call : "?");
            else if (c->started && r->status == ZBRT_WAIT)
                k += (size_t)snprintf(m + k, sizeof(m) - k, "%s%s (waits on %s)", sep, c->call, on);
            else
                k += (size_t)snprintf(m + k, sizeof(m) - k, "%s%s", sep, c->call);
            sep = ", ";
        }
    }
    char esc[ZBRT_ERR_MAX / 2];
    json_escape(esc, sizeof(esc), m);
    char err[ZBRT_ERR_MAX];
    snprintf(err, sizeof(err),
             "{\"message\":\"%s\",\"status\":%d,\"halted_op\":0,\"call\":\"\","
             "\"coro\":null,\"pc\":null,\"src_ref\":null,\"file\":null,\"line\":null,"
             "\"col\":null,\"thread\":null}", esc, ZBRT_ERROR);
    fatal(e, 0, "", "", err);
    return ZBRT_OK;
}

int zbrt_done(zbrt_call_t *h) {
    return h && h->state != CALL_READY ? 1 : 0;
}

int zbrt_end_status(zbrt_call_t *h) {
    if (h == NULL) return ZBRT_E_ARGS;
    return h->state == CALL_DONE ? ZBRT_DONE : h->state == CALL_ERROR ? ZBRT_ERROR : ZBRT_E_STATE;
}

int zbrt_on_done(zbrt_call_t *h, zbrt_done_f fn, void *ud) {
    if (h == NULL || fn == NULL) return ZBRT_E_ARGS;
    if (h->state != CALL_READY) {
        fn(ud, h, h->state == CALL_DONE ? ZBRT_DONE : ZBRT_ERROR);
        return ZBRT_OK;
    }
    void *p = realloc(h->done_fns, (h->n_done + 1) * sizeof(*h->done_fns));
    if (p == NULL) return ZBRT_E_ARGS;
    h->done_fns = p;
    h->done_fns[h->n_done].fn = fn;
    h->done_fns[h->n_done].ud = ud;
    h->n_done++;
    return ZBRT_OK;
}

uint32_t zbrt_call_id(zbrt_call_t *h) {
    return h ? h->id : 0;
}

int zbrt_fail(zbrt_call_t *h, uint32_t req_id, const char *msg) {
    if (h == NULL) return ZBRT_E_ARGS;
    if (h->state != CALL_READY || out_find(h, req_id, 0) == NULL) {
        set_err(h->err, ZBRT_E_STATE, 0, "request %u is not outstanding", (unsigned)req_id);
        return ZBRT_E_STATE;
    }
    call_err(h, msg ? msg : "error");
    h->failed = 1;
    h->in_wait_reqs = 0;
    return ZBRT_OK;
}

int zbrt_add_listener(zbrt_t *e, zbrt_listener_f fn, void *ud) {
    if (e == NULL || fn == NULL) return ZBRT_E_ARGS;
    void *p = realloc(e->listeners, (e->n_listeners + 1) * sizeof(*e->listeners));
    if (p == NULL) return ZBRT_E_ARGS;
    e->listeners = p;
    e->listeners[e->n_listeners].fn = fn;
    e->listeners[e->n_listeners++].ud = ud;
    return ZBRT_OK;
}

int zbrt_remove_listener(zbrt_t *e, zbrt_listener_f fn, void *ud) {
    if (e == NULL) return ZBRT_E_ARGS;
    for (uint32_t i = 0; i < e->n_listeners; i++)
        if (e->listeners[i].fn == fn && e->listeners[i].ud == ud) {
            memmove(&e->listeners[i], &e->listeners[i + 1],
                    (e->n_listeners - i - 1) * sizeof(*e->listeners));
            e->n_listeners--;
            return ZBRT_OK;
        }
    return ZBRT_E_ARGS;
}

/* A call's ERROR JSON: set_err's fields and where the first error happened,
 * {"call", "coro", "pc"} (coro and pc null when no frame halted, as for a
 * deadlock), and its source as pyvm's VMError has it: "src_ref" (the
 * instruction's PROV record, else its coroutine's) and that record's "file",
 * "line", "col" (null when the image has no PROV). "thread" is null. */
static void set_call_err(zbrt_call_t *h) {
    const zbc_image_t *img = &h->e->img;
    char loc[64], src[320];
    snprintf(src, sizeof(src), "\"src_ref\":null,\"file\":null,\"line\":null,\"col\":null");
    if (h->yield.err_coro != 0xFFFFFFFFu) {
        snprintf(loc, sizeof(loc), "\"coro\":%u,\"pc\":%u",
                 (unsigned)h->yield.err_coro, (unsigned)h->yield.err_pc);
        uint32_t pc = h->yield.err_coro < img->coro_count
                      ? img->coros[h->yield.err_coro].code_start + h->yield.err_pc : 0xFFFFFFFFu;
        uint32_t sr = zbc_image_src_ref(img, h->yield.err_coro, pc);
        const zbc_prov *p = zbc_image_prov(img, sr);
        if (p) {
            const char *path = zbc_image_file(img, p->file);
            char file[200];
            if (path) {
                char esc[196];
                json_escape(esc, sizeof(esc), path);
                snprintf(file, sizeof(file), "\"%s\"", esc);
            } else {
                snprintf(file, sizeof(file), "null");
            }
            snprintf(src, sizeof(src), "\"src_ref\":%u,\"file\":%s,\"line\":%u,\"col\":%u",
                     (unsigned)sr, file, (unsigned)p->line, (unsigned)p->col);
        }
    } else {
        snprintf(loc, sizeof(loc), "\"coro\":null,\"pc\":null");
    }
    /* An unsat solve: "solve" (its SOLVE index) and "pins" ([[var, value]]). */
    char solve[1200];
    solve[0] = 0;
    if (h->yield.err_infer_node != 0xFFFFFFFFu) {
        snprintf(solve, sizeof(solve), ",\"act\":%u,\"infer\":{\"node\":%u,\"tried\":%u}",
                 (unsigned)h->yield.err_act, (unsigned)h->yield.err_infer_node,
                 (unsigned)h->yield.err_infer_tried);
    } else if (h->yield.err_solve != 0xFFFFFFFFu) {
        size_t n = (size_t)snprintf(solve, sizeof(solve), ",\"solve\":%u,\"pins\":[",
                                    (unsigned)h->yield.err_solve);
        for (uint32_t i = 0; i < h->yield.err_npin && n + 48 < sizeof(solve); i++)
            n += (size_t)snprintf(solve + n, sizeof(solve) - n, "%s[%u,%lld]", i ? "," : "",
                                  (unsigned)h->yield.err_pin_var[i],
                                  (long long)h->yield.err_pin_val[i]);
        snprintf(solve + n, sizeof(solve) - n, "]");
    } else if (h->yield.err_par != 0xFFFFFFFFu) {
        snprintf(solve, sizeof(solve), ",\"act\":%u,\"par\":%u,\"branch\":%u,\"node\":%u",
                 (unsigned)h->yield.err_act, (unsigned)h->yield.err_par,
                 (unsigned)h->yield.err_par_branch, (unsigned)h->yield.err_par_node);
    } else if (h->yield.err_act != 0xFFFFFFFFu) {
        size_t n = (size_t)snprintf(solve, sizeof(solve), ",\"act\":%u,\"cone\":%u,\"enabled\":[",
                                    (unsigned)h->yield.err_act, (unsigned)h->yield.err_cone);
        for (uint32_t i = 0; i < h->yield.err_nen && n + 16 < sizeof(solve); i++)
            n += (size_t)snprintf(solve + n, sizeof(solve) - n, "%s%u", i ? "," : "",
                                  (unsigned)h->yield.err_en[i]);
        n += (size_t)snprintf(solve + n, sizeof(solve) - n, "],\"pins\":[");
        for (uint32_t i = 0; i < h->yield.err_npin && n + 48 < sizeof(solve); i++)
            n += (size_t)snprintf(solve + n, sizeof(solve) - n, "%s[%u,%lld]", i ? "," : "",
                                  (unsigned)h->yield.err_pin_var[i],
                                  (long long)h->yield.err_pin_val[i]);
        snprintf(solve + n, sizeof(solve) - n, "]");
    }
    /* error()/fatal(): its text, as pyvm says it (F6.11f) */
    char msg[2 * sizeof(h->yield.err_text)];
    if (h->yield.err_text[0])
        json_escape(msg, sizeof(msg), h->yield.err_text);
    else if (h->yield.err_infer == 1)
        snprintf(msg, sizeof(msg), "%s (%d): no object fits a buffer input and no action "
                 "can be inferred to produce one",
                 zbc_status_name(h->res.status), h->res.status);
    else if (h->yield.err_infer == 2)
        snprintf(msg, sizeof(msg), "%s (%d): a state input may need an inferred writer, "
                 "and none was tried", zbc_status_name(h->res.status), h->res.status);
    else
        snprintf(msg, sizeof(msg), "%s (%d)", zbc_status_name(h->res.status), h->res.status);
    snprintf(h->err, ZBRT_ERR_MAX,
             "{\"message\":\"%s\",\"status\":%d,\"halted_op\":%d,"
             "\"call\":\"%s\",%s,%s,\"thread\":null%s}",
             msg, ZBRT_ERROR,
             h->res.halted_op, h->call, loc, src, solve);
}

int zbrt_dbg_enable(zbrt_t *e, int on) {
    if (e == NULL) return ZBRT_E_ARGS;
    e->dbg_on = on != 0;
    return ZBRT_OK;
}

int zbrt_dbg_set_breaks(zbrt_t *e, const uint32_t *id_coro_pc, uint32_t n,
                         uint8_t *verified) {
    if (e == NULL || (n && id_coro_pc == NULL)) return ZBRT_E_ARGS;
    if (n > ZBC_DBG_MAX_BREAKS) {
        set_err(e->err, ZBRT_E_ARGS, 0, "more than %d breakpoints", ZBC_DBG_MAX_BREAKS);
        return ZBRT_E_ARGS;
    }
    zbc_dbg_t *d = &e->dbg;
    d->n_breaks = 0;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t id = id_coro_pc[3 * i], coro = id_coro_pc[3 * i + 1], pc = id_coro_pc[3 * i + 2];
        int ok = coro < e->img.coro_count && pc < e->img.coros[coro].code_count;
        if (verified) verified[i] = (uint8_t)ok;
        if (!ok) continue;
        d->breaks[d->n_breaks].id = id;
        d->breaks[d->n_breaks].coro = coro;
        d->breaks[d->n_breaks].pc = pc;
        d->n_breaks++;
    }
    return ZBRT_OK;
}

int zbrt_dbg_set_watches(zbrt_t *e, const zbrt_watch_t *w, uint32_t n) {
    if (e == NULL || (n && w == NULL)) return ZBRT_E_ARGS;
    if (n > ZBC_DBG_MAX_WATCHES) {
        set_err(e->err, ZBRT_E_ARGS, 0, "more than %d watches", ZBC_DBG_MAX_WATCHES);
        return ZBRT_E_ARGS;
    }
    for (uint32_t i = 0; i < n; i++) {
        if (w[i].size == 0 || (w[i].rw & ~3u) || w[i].rw == 0) {
            set_err(e->err, ZBRT_E_ARGS, 0, "watch %u: bad size or rw", (unsigned)w[i].id);
            return ZBRT_E_ARGS;
        }
    }
    zbc_dbg_t *d = &e->dbg;
    for (uint32_t i = 0; i < n; i++) d->watches[i] = w[i];
    d->n_watches = n;
    if (n == 0) d->pend.n_hits = 0;
    return ZBRT_OK;
}

int zbrt_dbg_set_stop_on(zbrt_t *e, uint32_t kinds) {
    if (e == NULL || (kinds & ~(uint32_t)ZBRT_STOP_ON_ERROR)) return ZBRT_E_ARGS;
    e->dbg.stop_on_error = (kinds & ZBRT_STOP_ON_ERROR) != 0;
    return ZBRT_OK;
}

const zbc_image_t *zbrt_image(zbrt_t *e) {
    return e != NULL ? &e->img : NULL;
}

int zbrt_dbg_pause(zbrt_t *e) {
    if (e == NULL) return ZBRT_E_ARGS;
    e->dbg.pause = 1;
    return ZBRT_OK;
}

int zbrt_dbg_resume(zbrt_call_t *h, int kind) {
    if (h == NULL || kind < ZBRT_RESUME || kind > ZBRT_STEP_OUT) return ZBRT_E_ARGS;
    zbc_yield_t *y = &h->yield;
    if (h->state != CALL_READY || y->state != ZBC_YIELD_STOP) {
        set_err(h->err, ZBRT_E_STATE, 0, "the call is not stopped");
        return ZBRT_E_STATE;
    }
    zbc_dbg_t *d = &h->e->dbg;
    d->step_kind = kind;
    d->step_thread = kind ? y->thread : NULL;
    d->step_depth = d->stop.depth;
    d->step_thread_done = 0;
    y->state = ZBC_YIELD_NONE;
    /* The stopped thread runs next, from the instruction it stopped at. */
    zsp_thread_t *t = (zsp_thread_t *)y->thread;
    y->thread = NULL;
    y->frame = NULL;
    zsp_timebase_t *tb = h->tb;
    tb->active++;
    t->flags &= ~ZSP_THREAD_FLAGS_BLOCKED;
    t->next = tb->ready_head;
    tb->ready_head = t;
    if (tb->ready_tail == NULL) tb->ready_tail = t;
    return ZBRT_OK;
}

const zbrt_stop_t *zbrt_dbg_stop(zbrt_call_t *h) {
    if (h == NULL || h->state != CALL_READY || h->yield.state != ZBC_YIELD_STOP) return NULL;
    return &h->e->dbg.stop;
}

uint32_t zbrt_dbg_threads(zbrt_call_t *h, uint32_t *ids, uint32_t cap) {
    if (zbrt_dbg_stop(h) == NULL) return 0;
    return zbc_dbg_threads(&h->e->dbg, ids, cap);
}

uint32_t zbrt_dbg_frames(zbrt_call_t *h, uint32_t thread_id, zbrt_frame_t *out,
                          uint32_t cap) {
    if (zbrt_dbg_stop(h) == NULL) return 0;
    return zbc_dbg_frames(&h->e->dbg, thread_id, out, cap);
}

int zbrt_dbg_frame(zbrt_call_t *h, uint32_t frame_id, zbrt_frame_t *out) {
    if (out == NULL) return ZBRT_E_ARGS;
    if (zbrt_dbg_stop(h) == NULL) return ZBRT_E_STATE;
    return zbc_dbg_frame(&h->e->dbg, frame_id, out) ? ZBRT_OK : ZBRT_E_ARGS;
}

const zbrt_req_t *zbrt_request(zbrt_call_t *h) {
    if (h != NULL && h->state == CALL_READY && h->in_wait_reqs) return &h->wait_reqs;
    if (h == NULL || h->state != CALL_READY) return NULL;
    /* a WAIT (TIME or EVENT) while requests are out: its status, not a
     * taken request's (A10b2) */
    if (h->yield.state == ZBC_YIELD_STOP || h->yield.state == ZBC_YIELD_WAIT) return &h->req;
    /* the oldest open request not taken, else the oldest taken */
    struct zbrt_out_s *o = out_find(h, 0, 1), *t = NULL;
    if (o != NULL) return &o->req;
    for (uint32_t i = 0; i < ZBRT_MAX_OUT; i++)
        if (h->out[i].used && (t == NULL || h->out[i].req.req_id < t->req.req_id))
            t = &h->out[i];
    if (t != NULL) return &t->req;
    if (h->yield.state != ZBC_YIELD_WAIT) return NULL;
    return &h->req;
}

const zbrt_req_t *zbrt_take(zbrt_call_t *h) {
    if (h == NULL || h->state != CALL_READY) return NULL;
    struct zbrt_out_s *o = out_find(h, 0, 1);
    if (o == NULL) return NULL;
    o->taken = 1;
    return &o->req;
}

int zbrt_complete(zbrt_call_t *h, uint32_t req_id, const uint8_t *data, size_t len) {
    if (h == NULL) return ZBRT_E_ARGS;
    struct zbrt_out_s *o = h->state == CALL_READY ? out_find(h, req_id, 0) : NULL;
    zbc_yield_t *y = o ? &o->y : NULL;
    if (o == NULL) {
        set_err(h->err, ZBRT_E_STATE, 0, "request %u is not outstanding", (unsigned)req_id);
        return ZBRT_E_STATE;
    }
    /* A read answers with its data (its size, or a u64); a write with
     * nothing; an import with its result when it has one (one u64, or one
     * per leaf of a struct result: F6.4b2). */
    size_t want = (y->kind == ZBC_YIELD_ACCESS) ? (y->is_write ? 0 : y->size)
                : ((y->flags & ZBC_F_HAS_RET) ? 8u * (y->n_ret ? y->n_ret : 1u) : 0);
    if (len != want && !(want != 0 && want <= 8 && len == 8)) {
        set_err(h->err, ZBRT_E_STATE, 0, "answer is %u bytes, the request wants %u",
                (unsigned)len, (unsigned)want);
        return ZBRT_E_STATE;
    }
    if (len && data == NULL) return ZBRT_E_ARGS;
    uint64_t v = 0;
    for (size_t i = len > 8 ? 8 : len; i > 0; i--) v = (v << 8) | data[i - 1];
    y->value = v;
    for (size_t k = 0; 8 * k + 8 <= len && k < ZBC_CALL_MAX_ARGS; k++) {
        uint64_t w = 0;
        for (int b = 7; b >= 0; b--) w = (w << 8) | data[8 * k + (size_t)b];
        y->values[k] = w;
    }
    zbc_frame_answer(y->frame, y->value, y->values,
                     (uint32_t)(len / 8 < ZBC_CALL_MAX_ARGS ? len / 8 : ZBC_CALL_MAX_ARGS));
    zsp_thread_t *t = (zsp_thread_t *)y->thread;
    o->used = 0;
    h->yield.n_out = --h->n_out;
    h->in_wait_reqs = 0;
    /* The asking thread runs next, as if the answer had come inline. */
    zsp_timebase_t *tb = h->tb;
    tb->active++;
    t->flags &= ~ZSP_THREAD_FLAGS_BLOCKED;
    t->next = tb->ready_head;
    tb->ready_head = t;
    if (tb->ready_tail == NULL) tb->ready_tail = t;
    return ZBRT_OK;
}

size_t zbrt_result(zbrt_call_t *h, uint8_t *buf, size_t cap) {
    if (h == NULL || h->state != CALL_DONE || !h->has_ret) return 0;
    if (buf != NULL) {
        for (size_t i = 0; i < 8 && i < cap; i++) buf[i] = (uint8_t)(h->res.retval >> (8 * i));
    }
    return 8;
}

/* The slot of field `name` in an action-object layout ([[name, desc], ...]
 * in slot order, the ENTRY's obj), or -1. */
static int64_t layout_slot(const char *p, const char *name) {
    size_t nl = strlen(name);
    int64_t n = -1;
    int depth = 0, first = 0;          /* first: the next string is a name */
    for (; p && *p; p++) {
        if (*p == '"') {
            const char *s = ++p;
            for (; *p && *p != '"'; p++) if (*p == '\\' && p[1]) p++;
            if (first && (size_t)(p - s) == nl && !strncmp(s, name, nl)) return n;
            first = 0;
            if (!*p) break;
        }
        else if (*p == '[' || *p == '{') {
            if (++depth == 2 && *p == '[') { n++; first = 1; }
        }
        else if (*p == ']' || *p == '}') depth--;
    }
    return -1;
}

int zbrt_call_field(zbrt_call_t *h, const char *name, uint64_t *out) {
    if (h == NULL || name == NULL) return ZBRT_E_ARGS;
    if (h->state != CALL_DONE) {
        set_err(h->err, ZBRT_E_STATE, 0, "field '%s' read before the call is done", name);
        return ZBRT_E_STATE;
    }
    int64_t i = h->layout ? layout_slot(h->layout, name) : -1;
    if (i < 0 || (uint64_t)i >= h->obj.n) {
        char esc[128];
        json_escape(esc, sizeof(esc), name);
        set_err(h->err, ZBRT_E_ARGS, 0, "no field '%s' in the call's action object", esc);
        return ZBRT_E_ARGS;
    }
    if (out) *out = h->obj.slots[i];
    return ZBRT_OK;
}

int zbrt_call_status(zbrt_call_t *h, int *halted_op, uint64_t *now) {
    if (h == NULL) return ZBRT_E_ARGS;
    if (halted_op) *halted_op = h->res.halted_op;
    if (now) *now = h->res.now;
    return h->res.status;
}

void zbrt_call_end(zbrt_call_t *h) {
    if (h == NULL) return;
    if (h->e != NULL && h->e->trav == h) h->e->trav = NULL;
    if (h->e != NULL) {
        for (zbrt_call_t **p = &h->e->live; *p; p = &(*p)->next_live)
            if (*p == h) { *p = h->next_live; break; }
        if (h->obj_h && h->obj_h < h->e->n_objs && h->e->objs[h->obj_h].call == h)
            h->e->objs[h->obj_h].call = NULL;    /* the handle's call is over */
    }
    irq_drop(h);
    if (h->tb != NULL)
        zsp_timebase_destroy(h->tb);   /* drops threads that never finished */
    if (h->e != NULL) zbc_stims_drop(&h->e->stims, &h->host);
    free(h->own_slots);
    free(h->done_fns);
    free(h);
}

const char *zbrt_error(zbrt_t *e, zbrt_call_t *h) {
    if (h != NULL) return h->err[0] ? h->err : NULL;
    if (e != NULL) return e->err[0] ? e->err : NULL;
    return g_load_err[0] ? g_load_err : NULL;
}

void zbrt_free(zbrt_t *e) {
    if (e == NULL) return;
    zbc_files_close_all();
    free(e->bound);
    free(e->qbuf);
    free(e->host_apis);
    free(e->links);
    free(e->listeners);
    for (uint32_t i = 1; i < e->n_objs; i++) obj_kill(e, i);
    for (uint32_t i = 1; i < e->n_objs; i++) free(e->objs[i].dead);
    free(e->objs);
    free(e->cobj);
    free(e->data);
    free(e->top);
    zbc_stims_clear(&e->stims);
    free(e);
}
