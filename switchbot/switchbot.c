/* SwitchBot plugin for Harmony-NG (Cloud OpenAPI v1.1).
 *
 * Supports Curtains (Gen 1/2/3, 0-100% slider + QuietDrift/Performance/Default mode + grouping),
 * Roller Shades, Blind Tilt, Hub IR appliances, Scenes, Locks, and Switches.
 *
 * Every HTTPS request runs asynchronously through the Hub's hub_fetch binary with CA verification
 * (/data/harmony/cacert.pem) and LD_LIBRARY_PATH=/data/harmony/lib. Request headers (including
 * Token and HMAC-SHA256 signature) travel in 0600 RAM tmpfs files and are never logged. */
#include "plugin.h"
#include "hub_devices.h"
#include "events.h"
#include "bearssl.h"
#include "json.h"

#define ID "switchbot"
#ifndef API
#define API "https://api.switch-bot.com"
#endif
#ifndef HUB_FETCH
#define HUB_FETCH "/data/harmony/bin/hub_fetch"
#endif
#ifndef DAY_MAX
#define DAY_MAX 9000
#endif
#ifndef POLL_BURST_MS
#define POLL_BURST_MS 3000
#endif
#ifndef POLL_BURST_FOR_MS
#define POLL_BURST_FOR_MS 18000
#endif
#ifndef HEARTBEAT_MS
#define HEARTBEAT_MS 25000
#endif
#ifndef REPORT_GAP_MS
#define REPORT_GAP_MS 1100
#endif
#ifndef GATHER_MS
#define GATHER_MS 150
#endif
#ifndef REPLY_MS
#define REPLY_MS 4700
#endif
#ifndef PAIR_MS
#define PAIR_MS 27000
#endif
#ifndef FETCH_TIMEOUT_S
#define FETCH_TIMEOUT_S "10"
#endif
#ifndef QUOTA_BACKOFF_MS
#define QUOTA_BACKOFF_MS 60000
#endif
#define QUOTA_BACKOFF_MAX_MS (30 * 60 * 1000)
#define CATALOG_COOLDOWN_MS 60000
#define BODY_MAX 262143

#define MAX_HUB_DEVS 16
#define MAX_TARGETS 4
#define MAX_SB_DEVS 32
#define MAX_REQS 8
#define FETCHES 6

typedef enum {
    KIND_UNKNOWN = 0,
    KIND_CURTAIN,
    KIND_ROLLER_SHADE,
    KIND_BLIND_TILT,
    KIND_IR,
    KIND_SCENE,
    KIND_LOCK,
    KIND_SWITCH
} sb_kind_t;

typedef enum {
    MODE_DEFAULT = 0,
    MODE_PERF = 1,
    MODE_QUIET = 2
} sb_mode_t;

typedef enum {
    P_CMD = 0,
    P_STATUS,
    P_CATALOG_DEVS,
    P_PAIR_DEVS,
    P_PAIR_SCENES,
    P_SETUP_DEVS,
    P_SETUP_SCENES
} fetch_purpose_t;

#define MAX_PICK_ITEMS 32
#define PAIR_STATUS_MAX 3900
#define SETUP_MS 12000

typedef struct {
    char id[64];
    char label[64];
    char detail[96];
} sb_pick_item_t;

typedef struct {
    char sb_id[68];
    char sb_name[64];
    char sb_type[40];
    sb_kind_t kind;
    int in_catalog;
    int known;
    int available;
    int slide_pos;        /* Raw SwitchBot value: 0=open, 100=closed */
    int moving;
    int battery;          /* -1 unknown */
    int power;            /* -1 unknown, 0 off/unlocked, 1 on/locked */
    int fails;
    int target_sb_pos;    /* -1 none */
    int active_target;    /* 1 if currently targeted by any Hub device command burst */
    uint64_t last_poll_ms;
    uint64_t next_poll_ms;
    uint64_t burst_until_ms;
    uint64_t retry_after_ms;
    char tok[160];
    char sec[160];
} sb_target_t;

typedef struct {
    int used;
    int seen;
    int report;           /* stateSource == "plugin" */
    char id[64];
    char name[64];
    char token[160];
    char secret[160];
    char raw_ids[300];
    int n_targets;
    struct {
        char id[68];
        int is_scene;
    } targets[MAX_TARGETS];
    sb_kind_t cfg_kind;   /* KIND_UNKNOWN means auto */
    sb_mode_t cfg_mode;
    sb_mode_t mode;
    int step;             /* 1..100 */
    int invert;
    int poll_s;           /* 0 disables, else 30..3600 */
    int allow_unlock;
    int last_pct;         /* Last commanded or reported Harmony open % (0..100), -1 none */
    int cmd_inflight;     /* Active command requests for this Hub device */
} hub_dev_t;

typedef struct {
    int used;
    char req_id[32];
    char hub_id[64];
    char cmd_name[32];
    int remaining;
    int ok;
    char reason[160];
    uint64_t deadline_ms;
    int is_cover_move;
    int target_sb_pos;
} cmd_req_t;

typedef struct {
    int fd;               /* -1 free */
    pid_t pid;
    fetch_purpose_t purpose;
    int req_idx;          /* for P_CMD */
    int target_idx;       /* for P_CMD / P_STATUS */
    int hub_idx;          /* for P_CMD / P_STATUS / pairing */
    int is_pair;
    char *buf;
    size_t n;
    size_t room;
    uint64_t started_ms;
} fetch_t;

static int s_sock = -1;
static int s_listed = 0;
static int s_dirty = 0;
static uint64_t s_dirty_at = 0;
static uint64_t s_report_sent = 0;
static uint64_t s_list_at = 0;
static uint64_t s_due = 0;
static uint64_t s_session = 0;
static uint64_t s_seq = 0;
static char s_tmp[80];

static char s_acct_tok[160];
static char s_acct_sec[160];
static uint64_t s_day_at = 0;
static long s_day_n = 0;
static uint64_t s_backoff_until = 0;
static uint64_t s_backoff_ms = QUOTA_BACKOFF_MS;
static uint64_t s_catalog_tried_ms = 0;
static int s_catalog_need = 0;
static int s_catalog_inflight = 0;

static hub_dev_t s_hdev[MAX_HUB_DEVS];
static sb_target_t s_sb[MAX_SB_DEVS];
static cmd_req_t s_reqs[MAX_REQS];
static fetch_t s_fetch[FETCHES];

/* Discovery (start_pair) state */
static int s_pair_active = 0;
static uint64_t s_pair_until = 0;
static char s_pair_hub_id[64];
static char s_pair_raw_ids[300];
static char s_pair_tok[160];
static char s_pair_sec[160];
static int s_pair_save_creds = 0;
static char s_pair_msg[1000];
static int s_pair_curtains = 0;
static char s_pair_first_curtain[68];
static int s_pair_count = 0;
static sb_pick_item_t s_pair_items[MAX_PICK_ITEMS];
static int s_pair_nitems = 0;

/* Setup RPC state */
static int s_setup_active = 0;
static uint64_t s_setup_until = 0;
static char s_setup_req_id[64];
static char s_setup_tok[160];
static char s_setup_sec[160];
static int s_setup_save_creds = 0;
static int s_setup_clear_fields = 0;
static char s_setup_msg[1200];
static int s_setup_count = 0;

static void trim_ws(char *s) {
    if (!s) return;
    size_t start = 0;
    while (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n') start++;
    size_t len = strlen(s + start);
    if (start) memmove(s, s + start, len + 1);
    while (len && (s[len - 1] == ' ' || s[len - 1] == '\t' || s[len - 1] == '\r' || s[len - 1] == '\n'))
        s[--len] = '\0';
}

static void due(uint64_t t) {
    if (t < s_due) s_due = t;
}

static void mark_dirty(void) {
    if (!s_dirty) s_dirty_at = plg_mono_ms();
    s_dirty = 1;
}

static const char *mode_name(sb_mode_t m) {
    if (m == MODE_PERF) return "Standard";
    if (m == MODE_QUIET) return "QuietDrift";
    return "Default";
}

static const char *mode_param(sb_mode_t m) {
    if (m == MODE_PERF) return "0";
    if (m == MODE_QUIET) return "1";
    return "ff";
}

static int parse_mode(const char *s, sb_mode_t *out) {
    if (!s || !s[0]) return 0;
    if (plg_streq(s, "ff") || plg_streq(s, "default")) {
        *out = MODE_DEFAULT;
        return 1;
    }
    if (plg_streq(s, "0") || plg_streq(s, "standard") || plg_streq(s, "performance") || plg_streq(s, "fast")) {
        *out = MODE_PERF;
        return 1;
    }
    if (plg_streq(s, "1") || plg_streq(s, "quietdrift") || plg_streq(s, "quiet") || plg_streq(s, "silent")) {
        *out = MODE_QUIET;
        return 1;
    }
    return 0;
}

static sb_kind_t parse_kind(const char *s) {
    if (!s || !s[0] || plg_streq(s, "auto")) return KIND_UNKNOWN;
    if (plg_streq(s, "curtain") || plg_streq(s, "curtain3")) return KIND_CURTAIN;
    if (plg_streq(s, "roller_shade") || plg_streq(s, "roller") || plg_streq(s, "shade")) return KIND_ROLLER_SHADE;
    if (plg_streq(s, "blind_tilt") || plg_streq(s, "blind") || plg_streq(s, "tilt")) return KIND_BLIND_TILT;
    if (plg_streq(s, "ir") || plg_streq(s, "infrared")) return KIND_IR;
    if (plg_streq(s, "scene")) return KIND_SCENE;
    if (plg_streq(s, "lock")) return KIND_LOCK;
    if (plg_streq(s, "switch") || plg_streq(s, "bot") || plg_streq(s, "plug")) return KIND_SWITCH;
    return KIND_UNKNOWN;
}

static sb_kind_t kind_from_sb_type(const char *t, int is_ir, int is_scene) {
    if (is_scene) return KIND_SCENE;
    if (is_ir) return KIND_IR;
    if (!t || !t[0]) return KIND_UNKNOWN;
    if (plg_streq(t, "Curtain") || plg_streq(t, "Curtain3") || plg_streq(t, "Curtain 3")) return KIND_CURTAIN;
    if (plg_streq(t, "Roller Shade")) return KIND_ROLLER_SHADE;
    if (plg_streq(t, "Blind Tilt")) return KIND_BLIND_TILT;
    if (plg_prefix(t, "Smart Lock") || plg_prefix(t, "Lock")) return KIND_LOCK;
    if (plg_streq(t, "Bot") || plg_prefix(t, "Plug") || plg_prefix(t, "Relay Switch") ||
        plg_prefix(t, "Color Bulb") || plg_prefix(t, "Strip Light"))
        return KIND_SWITCH;
    return KIND_UNKNOWN;
}

static int is_cover_kind(sb_kind_t k) {
    return k == KIND_CURTAIN || k == KIND_ROLLER_SHADE || k == KIND_BLIND_TILT || k == KIND_UNKNOWN;
}

static int harmony_to_sb(int pct, int invert) {
    if (pct < 0) pct = 0;
    if (pct > 100) pct = 100;
    return invert ? pct : (100 - pct);
}

static int sb_to_harmony(int sb_pos, int invert) {
    if (sb_pos < 0) sb_pos = 0;
    if (sb_pos > 100) sb_pos = 100;
    return invert ? sb_pos : (100 - sb_pos);
}

static int is_safe_id(const char *s) {
    size_t n = 0;
    if (!s || !s[0]) return 0;
    for (; s[n]; n++) {
        unsigned char c = (unsigned char)s[n];
        if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '-' || c == '_'))
            return 0;
    }
    return n >= 1 && n <= 64;
}

/* Strip colons only for 17-char MAC addresses (XX:XX:XX:XX:XX:XX -> XXXXXXXXXXXX); preserve
 * hyphens and case for Hub IR remote IDs and scene IDs. */
static int normalize_target(const char *in, char *out, size_t sz, int *is_scene) {
    *is_scene = 0;
    while (*in == ' ' || *in == '\t') in++;
    size_t len = strlen(in);
    while (len && (in[len - 1] == ' ' || in[len - 1] == '\t')) len--;
    if (!len) return 0;
    if (len > 6 && strncasecmp(in, "scene:", 6) == 0) {
        *is_scene = 1;
        in += 6;
        len -= 6;
        while (len && (*in == ' ' || *in == '\t')) in++, len--;
    }
    if (len >= sz) return 0;
    if (!*is_scene && len == 17) {
        int mac = 1;
        for (size_t i = 0; i < 17; i++) {
            if (i % 3 == 2) {
                if (in[i] != ':') {
                    mac = 0;
                    break;
                }
            } else if (plg_hex_nibble(in[i]) < 0) {
                mac = 0;
                break;
            }
        }
        if (mac) {
            size_t o = 0;
            for (size_t i = 0; i < 17 && o + 1 < sz; i++) {
                if (in[i] != ':') out[o++] = (char)toupper((unsigned char)in[i]);
            }
            out[o] = '\0';
            return is_safe_id(out);
        }
    }
    memcpy(out, in, len);
    out[len] = '\0';
    return is_safe_id(out);
}

static int parse_targets(hub_dev_t *d, const char *raw) {
    char buf[300];
    snprintf(buf, sizeof(buf), "%s", raw ? raw : "");
    d->n_targets = 0;
    char *p = buf;
    while (*p && d->n_targets < MAX_TARGETS) {
        char *comma = strchr(p, ',');
        if (comma) *comma = '\0';
        char id[68];
        int is_scene = 0;
        if (normalize_target(p, id, sizeof(id), &is_scene)) {
            int dup = 0;
            for (int i = 0; i < d->n_targets; i++) {
                if (strcmp(d->targets[i].id, id) == 0 && d->targets[i].is_scene == is_scene) {
                    dup = 1;
                    break;
                }
            }
            if (!dup) {
                snprintf(d->targets[d->n_targets].id, sizeof(d->targets[0].id), "%s", id);
                d->targets[d->n_targets].is_scene = is_scene;
                d->n_targets++;
            }
        }
        if (!comma) break;
        p = comma + 1;
    }
    return d->n_targets;
}

/* ---- Credentials ---- */

static const char *auth_path(void) {
    static char p[220];
    snprintf(p, sizeof(p), "%s/auth", plg_data_dir(ID));
    return p;
}

static void line_of(const char *text, int idx, char *out, size_t sz) {
    out[0] = '\0';
    while (idx-- > 0 && text) text = strchr(text, '\n') ? strchr(text, '\n') + 1 : NULL;
    if (!text) return;
    size_t n = strcspn(text, "\r\n");
    if (n && n < sz) {
        memcpy(out, text, n);
        out[n] = '\0';
    }
}

static void creds_load(void) {
    char buf[400];
    if (plg_read_file(auth_path(), buf, sizeof(buf)) > 0) {
        line_of(buf, 0, s_acct_tok, sizeof(s_acct_tok));
        line_of(buf, 1, s_acct_sec, sizeof(s_acct_sec));
    }
}

static void creds_save(const char *tok_in, const char *sec_in) {
    char tok[160], sec[160];
    if (!tok_in || !sec_in) return;
    snprintf(tok, sizeof(tok), "%s", tok_in);
    snprintf(sec, sizeof(sec), "%s", sec_in);
    trim_ws(tok);
    trim_ws(sec);
    if (!tok[0] || !sec[0]) return;
    if (strcmp(tok, s_acct_tok) == 0 && strcmp(sec, s_acct_sec) == 0) return;
    if (strpbrk(tok, "\r\n") || strpbrk(sec, "\r\n")) return;
    snprintf(s_acct_tok, sizeof(s_acct_tok), "%s", tok);
    snprintf(s_acct_sec, sizeof(s_acct_sec), "%s", sec);
    char text[360];
    int n = snprintf(text, sizeof(text), "%s\n%s\n", s_acct_tok, s_acct_sec);
    if (n > 0 && (size_t)n < sizeof(text)) {
        if (plg_write_file(auth_path(), text, 0600) != 0)
            printf("[-] " ID ": failed to persist credentials\n");
    }
}

static int creds_for_dev(const hub_dev_t *d, const char **tok, const char **sec) {
    if (d && d->token[0] && d->secret[0]) {
        *tok = d->token;
        *sec = d->secret;
        return 1;
    }
    if (s_acct_tok[0] && s_acct_sec[0]) {
        *tok = s_acct_tok;
        *sec = s_acct_sec;
        return 1;
    }
    return 0;
}

/* ---- Quota ---- */

static void quota_roll(uint64_t now) {
    if (!s_day_at || now - s_day_at >= 86400000ULL) {
        s_day_at = now;
        s_day_n = 0;
    }
}

static int in_backoff(uint64_t now) {
    return s_backoff_until && now < s_backoff_until;
}

static void trigger_backoff(uint64_t now) {
    s_backoff_until = now + s_backoff_ms;
    if (s_backoff_ms < QUOTA_BACKOFF_MAX_MS) {
        s_backoff_ms *= 2;
        if (s_backoff_ms > QUOTA_BACKOFF_MAX_MS) s_backoff_ms = QUOTA_BACKOFF_MAX_MS;
    }
}

/* ---- Physical SwitchBot target table ---- */

static int sb_find(const char *id) {
    for (int i = 0; i < MAX_SB_DEVS; i++) {
        if (s_sb[i].sb_id[0] && strcmp(s_sb[i].sb_id, id) == 0) return i;
    }
    return -1;
}

static int sb_ensure(const char *id, int is_scene) {
    int i = sb_find(id);
    if (i >= 0) {
        if (is_scene && s_sb[i].kind == KIND_UNKNOWN) s_sb[i].kind = KIND_SCENE;
        return i;
    }
    for (i = 0; i < MAX_SB_DEVS; i++) {
        if (!s_sb[i].sb_id[0]) {
            memset(&s_sb[i], 0, sizeof(s_sb[i]));
            snprintf(s_sb[i].sb_id, sizeof(s_sb[i].sb_id), "%s", id);
            s_sb[i].kind = is_scene ? KIND_SCENE : KIND_UNKNOWN;
            s_sb[i].battery = -1;
            s_sb[i].power = -1;
            s_sb[i].target_sb_pos = -1;
            s_sb[i].available = 1;
            return i;
        }
    }
    return -1;
}

static sb_kind_t effective_kind(const hub_dev_t *d, const sb_target_t *t) {
    if (d && d->cfg_kind != KIND_UNKNOWN) return d->cfg_kind;
    if (t) return t->kind;
    return KIND_UNKNOWN;
}

static int pollable_kind(sb_kind_t k) {
    return k == KIND_CURTAIN || k == KIND_ROLLER_SHADE || k == KIND_BLIND_TILT || k == KIND_LOCK || k == KIND_SWITCH;
}

/* ---- hub_fetch async runner ---- */

static const char *tmp_file(char kind, int slot) {
    static char p[3][112];
    static int rot = 0;
    rot = (rot + 1) % 3;
    snprintf(p[rot], sizeof(p[rot]), "%s/%c%d", s_tmp, kind, slot);
    return p[rot];
}

static void fetch_close(int i) {
    fetch_t *f = &s_fetch[i];
    if (f->fd >= 0) close(f->fd);
    if (f->pid > 0) {
        kill(f->pid, SIGKILL);
        while (waitpid(f->pid, NULL, 0) < 0 && errno == EINTR) {}
    }
    free(f->buf);
    *f = (fetch_t){.fd = -1};
    unlink(tmp_file('h', i));
    unlink(tmp_file('d', i));
}

static int build_headers(const char *tok, const char *sec, char *out, size_t sz) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    unsigned long long ms = (unsigned long long)ts.tv_sec * 1000ULL + (unsigned long long)ts.tv_nsec / 1000000ULL;
    unsigned char rnd[16];
    if (plg_random(rnd, sizeof(rnd)) != 0) return -1;
    rnd[6] = (unsigned char)((rnd[6] & 0x0F) | 0x40);
    rnd[8] = (unsigned char)((rnd[8] & 0x3F) | 0x80);
    char nonce[40];
    snprintf(nonce, sizeof(nonce),
             "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             rnd[0], rnd[1], rnd[2], rnd[3], rnd[4], rnd[5], rnd[6], rnd[7],
             rnd[8], rnd[9], rnd[10], rnd[11], rnd[12], rnd[13], rnd[14], rnd[15]);
    char msg[260];
    int mlen = snprintf(msg, sizeof(msg), "%s%llu%s", tok, ms, nonce);
    if (mlen <= 0 || (size_t)mlen >= sizeof(msg)) return -1;
    br_hmac_key_context kc;
    br_hmac_context hc;
    unsigned char mac[32];
    char sign_b64[64];
    br_hmac_key_init(&kc, &br_sha256_vtable, sec, strlen(sec));
    br_hmac_init(&hc, &kc, 0);
    br_hmac_update(&hc, msg, (size_t)mlen);
    br_hmac_out(&hc, mac);
    plg_base64(mac, sizeof(mac), sign_b64, sizeof(sign_b64));
    int n = snprintf(out, sz,
                     "Authorization: %s\n"
                     "sign: %s\n"
                     "t: %llu\n"
                     "nonce: %s\n"
                     "User-Agent: Harmony-NG\n"
                     "Content-Type: application/json; charset=utf8\n",
                     tok, sign_b64, ms, nonce);
    return (n > 0 && (size_t)n < sz) ? 0 : -1;
}

static int fetch_alloc(void) {
    for (int i = 0; i < FETCHES; i++) {
        if (s_fetch[i].fd < 0) return i;
    }
    return -1;
}

static int fetch_start(int slot, fetch_purpose_t purpose, const char *tok, const char *sec,
                       const char *method, const char *path, const char *body,
                       int req_idx, int target_idx, int hub_idx, int is_pair) {
    if (slot < 0 || !tok || !tok[0] || !sec || !sec[0]) return -1;
    char url[400], headers[512];
    int ulen = snprintf(url, sizeof(url), API "%s", path);
    if (ulen <= 0 || (size_t)ulen >= sizeof(url)) return -1;
    if (build_headers(tok, sec, headers, sizeof(headers)) != 0) return -1;
    char hf[112], df[112], sf[112];
    snprintf(hf, sizeof(hf), "%s/h%d", s_tmp, slot);
    snprintf(df, sizeof(df), "%s/d%d", s_tmp, slot);
    snprintf(sf, sizeof(sf), "%s/s%d", s_tmp, slot);
    fetch_close(slot);
    unlink(sf);
    if (plg_write_file(hf, headers, 0600) != 0) return -1;
    if (body && plg_write_file(df, body, 0600) != 0) {
        unlink(hf);
        return -1;
    }
    int p[2];
    if (pipe(p) != 0) {
        unlink(hf);
        if (body) unlink(df);
        return -1;
    }
    char *arg[24];
    int n = 0;
    arg[n++] = (char *)HUB_FETCH;
    arg[n++] = "--ca";
    arg[n++] = "/data/harmony/cacert.pem";
    arg[n++] = "--max";
    arg[n++] = "262143";
    arg[n++] = "--no-redirect";
    arg[n++] = "-o";
    arg[n++] = "-";
    arg[n++] = "-T";
    arg[n++] = (char *)FETCH_TIMEOUT_S;
    arg[n++] = "-X";
    arg[n++] = (char *)method;
    arg[n++] = "--header-file";
    arg[n++] = hf;
    if (body) {
        arg[n++] = "--data-file";
        arg[n++] = df;
    }
    arg[n++] = "--status-file";
    arg[n++] = sf;
    arg[n++] = url;
    arg[n] = NULL;
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        signal(SIGTERM, SIG_DFL);
        signal(SIGINT, SIG_DFL);
        dup2(p[1], 1);
        int none = open("/dev/null", O_RDWR);
        if (none >= 0) {
            dup2(none, 0);
            dup2(none, 2);
            if (none > 2) close(none);
        }
        for (int fd = 3; fd < 64; fd++) close(fd);
        setenv("LD_LIBRARY_PATH", "/data/harmony/lib", 1);
        execv(arg[0], arg);
        _exit(127);
    }
    close(p[1]);
    if (pid < 0) {
        close(p[0]);
        unlink(hf);
        if (body) unlink(df);
        return -1;
    }
    uint64_t now = plg_mono_ms();
    quota_roll(now);
    s_day_n++;
    s_fetch[slot] = (fetch_t){
        .fd = p[0],
        .pid = pid,
        .purpose = purpose,
        .req_idx = req_idx,
        .target_idx = target_idx,
        .hub_idx = hub_idx,
        .is_pair = is_pair,
        .started_ms = now
    };
    return 0;
}

/* ---- Replies & pairing status ---- */

static void send_reply(const char *req_id, int ok, const char *reason) {
    if (!req_id || !req_id[0]) return;
    plg_msg_t m;
    memset(&m, 0, sizeof(m));
    snprintf(m.id, sizeof(m.id), "%s", req_id);
    plg_reply(s_sock, &m, ok, reason);
}

static void pick_item_add(const char *id, const char *label, const char *detail) {
    if (s_pair_nitems >= MAX_PICK_ITEMS || !id || !id[0]) return;
    if (strlen(id) >= sizeof(s_pair_items[0].id) || strpbrk(id, ",;= \t\r\n")) return;
    sb_pick_item_t *it = &s_pair_items[s_pair_nitems++];
    snprintf(it->id, sizeof(it->id), "%s", id);
    snprintf(it->label, sizeof(it->label), "%s", label && label[0] ? label : id);
    snprintf(it->detail, sizeof(it->detail), "%s", detail ? detail : "");
}

static void pair_finish(int ok, const char *msg, const char *config_json) {
    static char esc[1200], text[PAIR_STATUS_MAX + 64];
    s_pair_active = 0;
    s_pair_until = 0;
    s_pair_save_creds = 0;
    mkdir("/tmp/plugins", 0755);
    plg_json_escape(msg ? msg : "", esc, sizeof(esc));
    int pos = snprintf(text, sizeof(text),
                       "{\"ok\": %s, \"action\": \"start_pair\", \"stage\": \"%s\", \"message\": \"%s\"",
                       ok ? "true" : "false", ok ? "done" : "error", esc);
    if (pos < 0) return;
    if (config_json && config_json[0] && pos + (int)strlen(config_json) + 20 < PAIR_STATUS_MAX) {
        pos += snprintf(text + pos, (size_t)(PAIR_STATUS_MAX - pos), ", \"config\": {%s}", config_json);
    }
    if (ok && s_pair_nitems > 0 && pos + 20 < PAIR_STATUS_MAX) {
        pos += snprintf(text + pos, (size_t)(PAIR_STATUS_MAX - pos), ", \"items\": [");
        int wrote = 0;
        for (int i = 0; i < s_pair_nitems; i++) {
            char eid[140], elab[140], edet[200], item_json[520];
            plg_json_escape(s_pair_items[i].id, eid, sizeof(eid));
            plg_json_escape(s_pair_items[i].label, elab, sizeof(elab));
            plg_json_escape(s_pair_items[i].detail, edet, sizeof(edet));
            int n = snprintf(item_json, sizeof(item_json),
                             "%s{\"id\":\"%s\",\"label\":\"%s\",\"detail\":\"%s\"}",
                             wrote ? "," : "", eid, elab, edet);
            if (n <= 0 || pos + n + 8 >= PAIR_STATUS_MAX) break;
            memcpy(text + pos, item_json, (size_t)n);
            pos += n;
            wrote++;
        }
        pos += snprintf(text + pos, (size_t)(sizeof(text) - (size_t)pos), "]");
    }
    snprintf(text + pos, (size_t)(sizeof(text) - (size_t)pos), "}\n");
    plg_write_file("/tmp/plugins/" ID ".status", text, 0644);
}

static void msg_append(char *dst, size_t dst_sz, int *count, const char *name, const char *type, const char *id) {
    size_t len = strlen(dst);
    (*count)++;
    if (len + 4 >= dst_sz) return;
    char line[180];
    int n = snprintf(line, sizeof(line), "%s%s [%s] = %s", len ? "; " : "", name, type, id);
    if (n <= 0) return;
    if (len + (size_t)n + 1 < dst_sz) {
        memcpy(dst + len, line, (size_t)n + 1);
    }
}

static void send_setup_reply(const char *req_id, int ok, const char *reason, const char *data_json) {
    if (!req_id || !req_id[0]) return;
    static char id_esc[140], rsn_esc[320], buf[4096];
    plg_json_escape(req_id, id_esc, sizeof(id_esc));
    plg_json_escape(reason ? reason : "", rsn_esc, sizeof(rsn_esc));
    int pos = snprintf(buf, sizeof(buf), "{\"id\":\"%s\",\"ok\":%s", id_esc, ok ? "true" : "false");
    if (pos < 0) return;
    if (rsn_esc[0] && pos + (int)strlen(rsn_esc) + 16 < (int)sizeof(buf)) {
        pos += snprintf(buf + pos, sizeof(buf) - (size_t)pos, ",\"reason\":\"%s\"", rsn_esc);
    }
    if (data_json && data_json[0] && pos + (int)strlen(data_json) + 12 < (int)sizeof(buf)) {
        pos += snprintf(buf + pos, sizeof(buf) - (size_t)pos, ",\"data\":%s", data_json);
    }
    snprintf(buf + pos, sizeof(buf) - (size_t)pos, "}");
    plg_hub_sendto(s_sock, buf);
}

static void setup_finish(int ok, const char *reason, const char *data_json) {
    char rid[64];
    snprintf(rid, sizeof(rid), "%s", s_setup_req_id);
    s_setup_active = 0;
    s_setup_until = 0;
    s_setup_req_id[0] = '\0';
    s_setup_tok[0] = s_setup_sec[0] = '\0';
    s_setup_save_creds = 0;
    s_setup_clear_fields = 0;
    send_setup_reply(rid, ok, reason, data_json);
}

static void req_finish_if_done(int ridx) {
    cmd_req_t *r = &s_reqs[ridx];
    if (!r->used || r->remaining > 0) return;
    if (!r->ok && r->reason[0]) printf("[-] " ID ": device %s: %s: %s\n", r->hub_id, r->cmd_name, r->reason);
    send_reply(r->req_id, r->ok, r->ok ? NULL : (r->reason[0] ? r->reason : "SwitchBot request failed"));
    for (int i = 0; i < MAX_HUB_DEVS; i++) {
        if (s_hdev[i].used && strcmp(s_hdev[i].id, r->hub_id) == 0 && s_hdev[i].cmd_inflight > 0)
            s_hdev[i].cmd_inflight--;
    }
    r->used = 0;
}

static void req_record(int ridx, int ok, const char *reason) {
    if (ridx < 0 || ridx >= MAX_REQS || !s_reqs[ridx].used) return;
    cmd_req_t *r = &s_reqs[ridx];
    if (!ok) {
        r->ok = 0;
        if (!r->reason[0] && reason && reason[0]) snprintf(r->reason, sizeof(r->reason), "%s", reason);
    }
    if (r->remaining > 0) r->remaining--;
    req_finish_if_done(ridx);
}

/* ---- API response handling ---- */

static int contains_ci(const char *hay, const char *needle) {
    if (!hay || !needle || !needle[0]) return 0;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; p++) {
        if (strncasecmp(p, needle, nlen) == 0) return 1;
    }
    return 0;
}

static void describe_error(int http_code, const char *body, char *out, size_t sz, int *rate_limited) {
    char msg[128] = "";
    long sc = body && body[0] ? sb_num(body, "statusCode", 0) : 0;
    sb_text(body, "message", msg, sizeof(msg));
    *rate_limited = 0;
    if (http_code == 429) {
        *rate_limited = 1;
        snprintf(out, sz, "SwitchBot rate limit reached (HTTP 429)");
        return;
    }
    if (http_code == 401 || (sc == 190 && (contains_ci(msg, "auth") || contains_ci(msg, "sign") || contains_ci(msg, "token")))) {
        snprintf(out, sz, "SwitchBot auth failed (check Token, Secret, and Hub clock)");
        return;
    }
    if (sc == 190 && (contains_ci(msg, "limit") || contains_ci(msg, "quota") || contains_ci(msg, "exceed") || contains_ci(msg, "too many"))) {
        *rate_limited = 1;
        snprintf(out, sz, "SwitchBot daily limit reached (statusCode 190)");
        return;
    }
    if (http_code == 0) {
        snprintf(out, sz, "SwitchBot API unreachable");
        return;
    }
    if (sc == 151) {
        snprintf(out, sz, "SwitchBot device type error (151)");
        return;
    }
    if (sc == 152) {
        snprintf(out, sz, "SwitchBot device not found (152)");
        return;
    }
    if (sc == 160) {
        snprintf(out, sz, "Command not supported by device (160)");
        return;
    }
    if (sc == 161) {
        snprintf(out, sz, "SwitchBot device offline (161)");
        return;
    }
    if (sc == 171) {
        snprintf(out, sz, "SwitchBot Hub offline (171)");
        return;
    }
    if (sc && msg[0]) snprintf(out, sz, "SwitchBot error %ld: %s", sc, msg);
    else if (sc) snprintf(out, sz, "SwitchBot error %ld", sc);
    else if (http_code != 200) snprintf(out, sz, "SwitchBot HTTP %d", http_code);
    else snprintf(out, sz, "SwitchBot returned invalid response");
}

static int is_controllable_sb_type(const char *t) {
    if (!t || !t[0]) return 1;
    if (plg_prefix(t, "Hub") || plg_streq(t, "Remote") || contains_ci(t, "remote") ||
        plg_prefix(t, "Keypad") || plg_prefix(t, "Meter") || plg_streq(t, "WoIOSensor") ||
        contains_ci(t, "sensor") || plg_streq(t, "Water Detector") ||
        contains_ci(t, "cam") || contains_ci(t, "doorbell")) {
        return 0;
    }
    return 1;
}

/* record_mode: 0 none, 1 pairing (with Pick List items), 2 setup RPC */
static void parse_catalog_devices(const char *resp, int record_mode) {
    const char *body = sb_val(resp, "body");
    if (!body) return;
    const char *list = sb_val(body, "deviceList");
    for (const char *o = sb_item(list, NULL); o; o = sb_item(list, o)) {
        char id[68], name[64], dtype[40];
        sb_str(o, "deviceId", id, sizeof(id));
        sb_text(o, "deviceName", name, sizeof(name));
        sb_text(o, "deviceType", dtype, sizeof(dtype));
        if (!is_safe_id(id)) continue;
        int idx = sb_ensure(id, 0);
        if (idx >= 0) {
            s_sb[idx].in_catalog = 1;
            if (name[0]) snprintf(s_sb[idx].sb_name, sizeof(s_sb[idx].sb_name), "%s", name);
            if (dtype[0]) snprintf(s_sb[idx].sb_type, sizeof(s_sb[idx].sb_type), "%s", dtype);
            sb_kind_t k = kind_from_sb_type(dtype, 0, 0);
            if (k != KIND_UNKNOWN) s_sb[idx].kind = k;
        }
        const char *label = name[0] ? name : id;
        const char *kind_label = dtype[0] ? dtype : "device";
        if (!is_controllable_sb_type(dtype)) {
            if (record_mode == 1) {
                printf("[*] " ID ": skipped non-controllable %s [%s] = %s\n", label, kind_label, id);
            }
            continue;
        }
        if (record_mode == 1) {
            printf("[*] " ID ": found %s [%s] = %s\n", label, kind_label, id);
            msg_append(s_pair_msg, sizeof(s_pair_msg), &s_pair_count, label, kind_label, id);
            pick_item_add(id, label, kind_label);
            if (plg_streq(dtype, "Curtain") || plg_streq(dtype, "Curtain3") || plg_streq(dtype, "Curtain 3")) {
                if (!s_pair_first_curtain[0]) snprintf(s_pair_first_curtain, sizeof(s_pair_first_curtain), "%s", id);
                s_pair_curtains++;
            }
        } else if (record_mode == 2) {
            printf("[*] " ID ": setup found %s [%s] = %s\n", label, kind_label, id);
            msg_append(s_setup_msg, sizeof(s_setup_msg), &s_setup_count, label, kind_label, id);
        }
    }
    const char *ir = sb_val(body, "infraredRemoteList");
    for (const char *o = sb_item(ir, NULL); o; o = sb_item(ir, o)) {
        char id[68], name[64], dtype[40], detail[64];
        sb_str(o, "deviceId", id, sizeof(id));
        sb_text(o, "deviceName", name, sizeof(name));
        sb_text(o, "remoteType", dtype, sizeof(dtype));
        if (!is_safe_id(id)) continue;
        int idx = sb_ensure(id, 0);
        if (idx >= 0) {
            s_sb[idx].in_catalog = 1;
            s_sb[idx].kind = KIND_IR;
            if (name[0]) snprintf(s_sb[idx].sb_name, sizeof(s_sb[idx].sb_name), "%s", name);
            snprintf(s_sb[idx].sb_type, sizeof(s_sb[idx].sb_type), "%s", dtype[0] ? dtype : "IR");
        }
        const char *label = name[0] ? name : id;
        const char *kind_label = dtype[0] ? dtype : "IR";
        snprintf(detail, sizeof(detail), "%s (IR)", kind_label);
        if (record_mode == 1) {
            printf("[*] " ID ": found IR %s [%s] = %s\n", label, kind_label, id);
            msg_append(s_pair_msg, sizeof(s_pair_msg), &s_pair_count, label, kind_label, id);
            pick_item_add(id, label, detail);
        } else if (record_mode == 2) {
            printf("[*] " ID ": setup found IR %s [%s] = %s\n", label, kind_label, id);
            msg_append(s_setup_msg, sizeof(s_setup_msg), &s_setup_count, label, kind_label, id);
        }
    }
    mark_dirty();
}

static void parse_catalog_scenes(const char *resp, int record_mode) {
    const char *arr = sb_val(resp, "body");
    for (const char *o = sb_item(arr, NULL); o; o = sb_item(arr, o)) {
        char id[68], name[64], scene_id[80];
        sb_str(o, "sceneId", id, sizeof(id));
        sb_text(o, "sceneName", name, sizeof(name));
        if (!is_safe_id(id)) continue;
        int idx = sb_ensure(id, 1);
        if (idx >= 0) {
            s_sb[idx].in_catalog = 1;
            s_sb[idx].kind = KIND_SCENE;
            if (name[0]) snprintf(s_sb[idx].sb_name, sizeof(s_sb[idx].sb_name), "%s", name);
            snprintf(s_sb[idx].sb_type, sizeof(s_sb[idx].sb_type), "Scene");
        }
        const char *label = name[0] ? name : id;
        snprintf(scene_id, sizeof(scene_id), "scene:%s", id);
        if (record_mode == 1) {
            printf("[*] " ID ": found Scene %s = %s\n", label, scene_id);
            msg_append(s_pair_msg, sizeof(s_pair_msg), &s_pair_count, label, "Scene", scene_id);
            pick_item_add(scene_id, label, "Scene");
        } else if (record_mode == 2) {
            printf("[*] " ID ": setup found Scene %s = %s\n", label, scene_id);
            msg_append(s_setup_msg, sizeof(s_setup_msg), &s_setup_count, label, "Scene", scene_id);
        }
    }
}

static void finish_pair_success(void) {
    char cfg_json[128] = "";
    char msg[1200];
    /* Ignore stale credentials in status output; only report hub discovery items. */
    if (s_pair_raw_ids[0] == '\0' && s_pair_curtains == 1 && s_pair_first_curtain[0]) {
        char esc[100];
        plg_json_escape(s_pair_first_curtain, esc, sizeof(esc));
        snprintf(cfg_json, sizeof(cfg_json), "\"device_id\": \"%s\"", esc);
    }
    if (s_pair_count == 0) {
        snprintf(msg, sizeof(msg), "No SwitchBot devices or scenes found on this account.");
    } else if (s_pair_curtains > 1) {
        snprintf(msg, sizeof(msg),
                 "Found %d item(s). Tick multiple curtains to group them: %s",
                 s_pair_count, s_pair_msg);
    } else {
        snprintf(msg, sizeof(msg), "Found %d item(s): %s", s_pair_count, s_pair_msg);
    }
    pair_finish(1, msg, cfg_json);
}

static void finish_setup_success(void) {
    static char msg[1400], esc[1600], data[2048];
    const char *prefix = s_setup_clear_fields ? "Connected! " : "";
    if (s_setup_count == 0) {
        snprintf(msg, sizeof(msg), "%sNo SwitchBot devices or scenes found on this account.", prefix);
    } else {
        snprintf(msg, sizeof(msg), "%sFound %d SwitchBot item(s): %s", prefix, s_setup_count, s_setup_msg);
    }
    plg_json_escape(msg, esc, sizeof(esc));
    if (s_setup_clear_fields) {
        snprintf(data, sizeof(data),
                 "{\"message\":\"%s\",\"values\":{\"token\":\"\",\"secret\":\"\"},\"device_config\":{\"device_id\":\"\"}}",
                 esc);
    } else {
        snprintf(data, sizeof(data),
                 "{\"message\":\"%s\",\"device_config\":{\"device_id\":\"\"}}",
                 esc);
    }
    setup_finish(1, NULL, data);
}

static int target_min_poll_s(const char *sb_id) {
    int min_poll_s = 0;
    for (int h = 0; h < MAX_HUB_DEVS; h++) {
        hub_dev_t *d = &s_hdev[h];
        if (!d->used || d->poll_s == 0) continue;
        for (int j = 0; j < d->n_targets; j++) {
            if (strcmp(d->targets[j].id, sb_id) == 0 && !d->targets[j].is_scene) {
                if (!min_poll_s || d->poll_s < min_poll_s) min_poll_s = d->poll_s;
            }
        }
    }
    return min_poll_s;
}

static void handle_status_resp(int tidx, int http_code, const char *resp) {
    if (tidx < 0 || tidx >= MAX_SB_DEVS || !s_sb[tidx].sb_id[0]) return;
    sb_target_t *t = &s_sb[tidx];
    uint64_t now = plg_mono_ms();
    t->last_poll_ms = now;
    long sc = http_code == 200 ? sb_num(resp, "statusCode", 0) : 0;
    if (http_code != 200 || sc != 100) {
        int rl = 0;
        char err[160];
        describe_error(http_code, resp, err, sizeof(err), &rl);
        if (rl) trigger_backoff(now);
        t->fails++;
        if (t->fails >= 2 || http_code == 0 || sc == 161 || sc == 171) {
            if (t->available) {
                t->available = 0;
                mark_dirty();
            }
        }
        printf("[-] " ID ": status %s: %s\n", t->sb_id, err);
        return;
    }
    s_backoff_ms = QUOTA_BACKOFF_MS;
    t->fails = 0;
    const char *body = sb_val(resp, "body");
    if (!body) return;
    char dtype[40];
    sb_text(body, "deviceType", dtype, sizeof(dtype));
    if (dtype[0]) {
        snprintf(t->sb_type, sizeof(t->sb_type), "%s", dtype);
        sb_kind_t k = kind_from_sb_type(dtype, 0, 0);
        if (k != KIND_UNKNOWN) t->kind = k;
    }
    int changed = !t->available;
    t->available = 1;
    long bat = sb_num(body, "battery", -1);
    if (bat >= 0 && bat <= 100) t->battery = (int)bat;
    double pos = -1;
    if (sb_num_ok(body, "slidePosition", &pos) && pos >= 0 && pos <= 100) {
        int ip = (int)(pos + 0.5);
        if (!t->known || t->slide_pos != ip) changed = 1;
        t->slide_pos = ip;
        t->known = 1;
    }
    int moving = sb_bool(body, "moving", 0);
    t->moving = moving;
    char lock_st[24], pwr[16];
    sb_str(body, "lockState", lock_st, sizeof(lock_st));
    sb_str(body, "power", pwr, sizeof(pwr));
    if (lock_st[0]) {
        int p = plg_streq(lock_st, "locked") ? 1 : plg_streq(lock_st, "unlocked") ? 0 : -1;
        if (t->power != p) changed = 1;
        t->power = p;
        t->known = 1;
    } else if (pwr[0]) {
        int p = plg_streq(pwr, "on") ? 1 : plg_streq(pwr, "off") ? 0 : -1;
        if (t->power != p) changed = 1;
        t->power = p;
        t->known = 1;
    }
    /* Stop burst polling early once movement stops and target is reached (or within 2%). */
    if (t->burst_until_ms && !moving) {
        if (t->target_sb_pos < 0 || abs(t->slide_pos - t->target_sb_pos) <= 2) {
            int mp = target_min_poll_s(t->sb_id);
            t->burst_until_ms = 0;
            t->target_sb_pos = -1;
            t->next_poll_ms = mp > 0 ? now + (uint64_t)mp * 1000ULL : 0;
        }
    }
    if (changed) mark_dirty();
}

static void on_fetch_done(const fetch_t *f, int http_code, const char *body) {
    uint64_t now = plg_mono_ms();
    if (f->purpose == P_STATUS) {
        handle_status_resp(f->target_idx, http_code, body);
        return;
    }
    if (f->purpose == P_CMD) {
        long sc = http_code == 200 ? sb_num(body, "statusCode", 0) : 0;
        if (http_code == 200 && sc == 100) {
            s_backoff_ms = QUOTA_BACKOFF_MS;
            if (f->target_idx >= 0 && f->target_idx < MAX_SB_DEVS) {
                sb_target_t *t = &s_sb[f->target_idx];
                t->available = 1;
                t->fails = 0;
                if (f->req_idx >= 0 && f->req_idx < MAX_REQS && s_reqs[f->req_idx].is_cover_move) {
                    t->target_sb_pos = s_reqs[f->req_idx].target_sb_pos;
                    t->burst_until_ms = now + POLL_BURST_FOR_MS;
                    t->next_poll_ms = now + POLL_BURST_MS;
                }
            }
            req_record(f->req_idx, 1, NULL);
        } else {
            int rl = 0;
            char err[160];
            describe_error(http_code, body, err, sizeof(err), &rl);
            if (rl) trigger_backoff(now);
            if (http_code == 0 && f->target_idx >= 0 && f->target_idx < MAX_SB_DEVS) {
                s_sb[f->target_idx].available = 0;
                mark_dirty();
            }
            req_record(f->req_idx, 0, err);
        }
        return;
    }
    if (f->purpose == P_CATALOG_DEVS) {
        s_catalog_inflight = 0;
        long sc = http_code == 200 ? sb_num(body, "statusCode", 0) : 0;
        if (http_code == 200 && sc == 100) {
            s_backoff_ms = QUOTA_BACKOFF_MS;
            parse_catalog_devices(body, 0);
            s_catalog_need = 0;
        } else {
            int rl = 0;
            char err[160];
            describe_error(http_code, body, err, sizeof(err), &rl);
            if (rl) trigger_backoff(now);
            printf("[-] " ID ": catalog refresh: %s\n", err);
        }
        return;
    }
    if (f->purpose == P_PAIR_DEVS) {
        long sc = http_code == 200 ? sb_num(body, "statusCode", 0) : 0;
        if (http_code != 200 || sc != 100) {
            int rl = 0;
            char err[160];
            s_pair_save_creds = 0;
            if (http_code == 401 || http_code == 403) {
                snprintf(err, sizeof(err),
                         "SwitchBot rejected your OpenAPI Token or Secret (HTTP %d). Check them and try again.",
                         http_code);
            } else {
                describe_error(http_code, body, err, sizeof(err), &rl);
                if (rl) trigger_backoff(now);
            }
            if (s_pair_active) pair_finish(0, err, "");
            return;
        }
        s_backoff_ms = QUOTA_BACKOFF_MS;
        if (s_pair_save_creds) {
            creds_save(s_pair_tok, s_pair_sec);
            s_pair_save_creds = 0;
        }
        parse_catalog_devices(body, 1);
        int slot = fetch_alloc();
        if (slot < 0 || fetch_start(slot, P_PAIR_SCENES, s_pair_tok, s_pair_sec, "GET", "/v1.1/scenes", NULL,
                                    -1, -1, f->hub_idx, 1) != 0) {
            if (s_pair_active) finish_pair_success();
        }
        return;
    }
    if (f->purpose == P_PAIR_SCENES) {
        long sc = http_code == 200 ? sb_num(body, "statusCode", 0) : 0;
        if (http_code == 200 && sc == 100) {
            parse_catalog_scenes(body, 1);
        } else {
            int rl = 0;
            char err[160];
            describe_error(http_code, body, err, sizeof(err), &rl);
            if (rl) trigger_backoff(now);
            printf("[-] " ID ": scenes list: %s\n", err);
        }
        if (s_pair_active) finish_pair_success();
        return;
    }
    if (f->purpose == P_SETUP_DEVS) {
        long sc = http_code == 200 ? sb_num(body, "statusCode", 0) : 0;
        if (http_code != 200 || sc != 100) {
            int rl = 0;
            char err[160];
            describe_error(http_code, body, err, sizeof(err), &rl);
            if (rl) trigger_backoff(now);
            if (s_setup_active) setup_finish(0, err, NULL);
            return;
        }
        s_backoff_ms = QUOTA_BACKOFF_MS;
        if (s_setup_save_creds) creds_save(s_setup_tok, s_setup_sec);
        parse_catalog_devices(body, 2);
        int slot = fetch_alloc();
        if (slot < 0 || fetch_start(slot, P_SETUP_SCENES, s_setup_tok, s_setup_sec, "GET", "/v1.1/scenes", NULL,
                                    -1, -1, -1, 0) != 0) {
            if (s_setup_active) finish_setup_success();
        }
        return;
    }
    if (f->purpose == P_SETUP_SCENES) {
        long sc = http_code == 200 ? sb_num(body, "statusCode", 0) : 0;
        if (http_code == 200 && sc == 100) {
            parse_catalog_scenes(body, 2);
        } else {
            int rl = 0;
            char err[160];
            describe_error(http_code, body, err, sizeof(err), &rl);
            if (rl) trigger_backoff(now);
            printf("[-] " ID ": setup scenes list: %s\n", err);
        }
        if (s_setup_active) finish_setup_success();
    }
}

static void fetch_read(int i) {
    fetch_t *f = &s_fetch[i];
    if (f->room - f->n < 4096) {
        char *more = f->room < BODY_MAX ? realloc(f->buf, f->room + 16384) : NULL;
        if (!more) {
            fetch_t copy = *f;
            fetch_close(i);
            on_fetch_done(&copy, 0, "");
            return;
        }
        f->buf = more;
        f->room += 16384;
    }
    ssize_t r = read(f->fd, f->buf + f->n, f->room - f->n - 1);
    if (r < 0 && errno == EINTR) return;
    if (r > 0) {
        f->n += (size_t)r;
        return;
    }
    fetch_t copy = *f;
    char sf[112], st[400];
    snprintf(sf, sizeof(sf), "%s/s%d", s_tmp, i);
    f->buf = NULL;
    f->pid = 0;
    fetch_close(i);
    if (copy.buf) copy.buf[copy.n] = '\0';
    while (waitpid(copy.pid, NULL, 0) < 0 && errno == EINTR) {}
    int code = 0;
    if (plg_read_file(sf, st, sizeof(st)) > 0) {
        const char *p = strstr(st, "status=");
        if (p) code = atoi(p + 7);
        if (code / 100 == 2 && (p = strstr(st, "error=")) && p[6] && p[6] != '\n') code = 0;
    }
    on_fetch_done(&copy, code, copy.buf ? copy.buf : "");
    free(copy.buf);
}

/* ---- Inventory ---- */

static int hub_find(const char *id) {
    for (int i = 0; i < MAX_HUB_DEVS; i++) {
        if (s_hdev[i].used && strcmp(s_hdev[i].id, id) == 0) return i;
    }
    return -1;
}

static void on_inventory_device(const char *dev_in, const char *cfg_in) {
    /* inv_char() strips outer braces from each device and config object. */
    static char dev[4100], cfg[4100];
    snprintf(dev, sizeof(dev), "{%s}", dev_in ? dev_in : "");
    snprintf(cfg, sizeof(cfg), "{%s}", cfg_in ? cfg_in : "");
    char pid[64], hid[64], src[24];
    sb_str(dev, "plugin", pid, sizeof(pid));
    if (!pid[0]) sb_str(dev, "pluginId", pid, sizeof(pid));
    if (!pid[0]) {
        char dtype[80];
        sb_str(dev, "type", dtype, sizeof(dtype));
        if (plg_prefix(dtype, "plugin:")) snprintf(pid, sizeof(pid), "%s", dtype + 7);
    }
    if (strcmp(pid, ID) != 0) return;
    sb_str(dev, "id", hid, sizeof(hid));
    if (!hid[0]) return;
    int idx = hub_find(hid);
    if (idx < 0) {
        for (int i = 0; i < MAX_HUB_DEVS; i++) {
            if (!s_hdev[i].used) {
                idx = i;
                memset(&s_hdev[i], 0, sizeof(s_hdev[i]));
                s_hdev[i].used = 1;
                s_hdev[i].last_pct = -1;
                break;
            }
        }
    }
    if (idx < 0) return;
    hub_dev_t *d = &s_hdev[idx];
    d->seen = 1;
    snprintf(d->id, sizeof(d->id), "%s", hid);
    sb_text(dev, "name", d->name, sizeof(d->name));
    sb_str(dev, "stateSource", src, sizeof(src));
    d->report = strcmp(src, "plugin") == 0;

    char tok[160], sec[160], raw_ids[300], kind_s[32], mode_s[32];
    sb_str(cfg, "token", tok, sizeof(tok));
    sb_str(cfg, "secret", sec, sizeof(sec));
    trim_ws(tok);
    trim_ws(sec);
    if (tok[0] && sec[0]) {
        snprintf(d->token, sizeof(d->token), "%s", tok);
        snprintf(d->secret, sizeof(d->secret), "%s", sec);
        creds_save(tok, sec);
    } else {
        d->token[0] = d->secret[0] = '\0';
    }
    sb_str(cfg, "device_id", raw_ids, sizeof(raw_ids));
    snprintf(d->raw_ids, sizeof(d->raw_ids), "%s", raw_ids);
    parse_targets(d, raw_ids);

    sb_str(cfg, "device_kind", kind_s, sizeof(kind_s));
    d->cfg_kind = parse_kind(kind_s);

    sb_str(cfg, "mode", mode_s, sizeof(mode_s));
    sb_mode_t m = MODE_DEFAULT;
    if (parse_mode(mode_s, &m)) {
        if (m != d->cfg_mode || !s_listed) d->mode = m;
        d->cfg_mode = m;
    }

    long step = sb_num(cfg, "position_step", 10);
    d->step = (step >= 1 && step <= 100) ? (int)step : 10;
    d->invert = sb_bool(cfg, "invert_position", 0);
    long ps = sb_num(cfg, "poll_interval_s", 180);
    if (ps == 0) d->poll_s = 0;
    else if (ps < 30) d->poll_s = 30;
    else if (ps > 3600) d->poll_s = 3600;
    else d->poll_s = (int)ps;
    d->allow_unlock = sb_bool(cfg, "allow_unlock", 0);

    for (int i = 0; i < d->n_targets; i++) {
        int tidx = sb_ensure(d->targets[i].id, d->targets[i].is_scene);
        if (tidx >= 0) {
            const char *utok = NULL, *usec = NULL;
            if (creds_for_dev(d, &utok, &usec)) {
                snprintf(s_sb[tidx].tok, sizeof(s_sb[tidx].tok), "%s", utok);
                snprintf(s_sb[tidx].sec, sizeof(s_sb[tidx].sec), "%s", usec);
            }
            if (d->cfg_kind == KIND_UNKNOWN && !d->targets[i].is_scene && !s_sb[tidx].in_catalog)
                s_catalog_need = 1;
        }
    }
}

static void on_inventory_done(void) {
    for (int i = 0; i < MAX_HUB_DEVS; i++) {
        if (s_hdev[i].used && !s_hdev[i].seen) s_hdev[i].used = 0;
        s_hdev[i].seen = 0;
    }
    s_listed = 1;
    mark_dirty();
}

/* ---- State reporting ---- */

static int report_states(void) {
    static char all[4096];
    size_t n = 1;
    all[0] = '[';
    for (int i = 0; i < MAX_HUB_DEVS; i++) {
        hub_dev_t *d = &s_hdev[i];
        if (!d->used || !d->report) continue;
        int avail = 0, any_known = 0, pos_sum = 0, pos_cnt = 0;
        int power = -1;
        sb_kind_t k = d->cfg_kind;
        for (int j = 0; j < d->n_targets; j++) {
            int tidx = sb_find(d->targets[j].id);
            if (tidx < 0) continue;
            sb_target_t *t = &s_sb[tidx];
            if (k == KIND_UNKNOWN) k = t->kind;
            if (t->available) avail = 1;
            if (t->known) {
                any_known = 1;
                if (is_cover_kind(effective_kind(d, t))) {
                    pos_sum += sb_to_harmony(t->slide_pos, d->invert);
                    pos_cnt++;
                } else if (t->power >= 0) {
                    power = t->power;
                }
            }
        }
        if (k == KIND_IR || k == KIND_SCENE) avail = d->n_targets > 0;
        char id_esc[140], one[320];
        plg_json_escape(d->id, id_esc, sizeof(id_esc));
        int w = 0;
        if (is_cover_kind(k)) {
            char lvl[16] = "null";
            int pct = -1;
            if (pos_cnt > 0) pct = (pos_sum + pos_cnt / 2) / pos_cnt;
            else if (d->last_pct >= 0) pct = d->last_pct;
            if (pct >= 0 && any_known) {
                snprintf(lvl, sizeof(lvl), "%d.%02d", pct / 100, pct % 100);
            }
            w = snprintf(one, sizeof(one),
                         "%s{\"device\":\"%s\",\"available\":%s,\"power\":\"unknown\",\"level\":%s,\"mode\":\"%s\"}",
                         n > 1 ? "," : "", id_esc, avail ? "true" : "false", lvl, mode_name(d->mode));
        } else if (k == KIND_LOCK || k == KIND_SWITCH) {
            const char *ps = (!avail || power < 0) ? "unknown" : power ? "on" : "off";
            w = snprintf(one, sizeof(one),
                         "%s{\"device\":\"%s\",\"available\":%s,\"power\":\"%s\"}",
                         n > 1 ? "," : "", id_esc, avail ? "true" : "false", ps);
        } else {
            w = snprintf(one, sizeof(one),
                         "%s{\"device\":\"%s\",\"available\":%s,\"power\":\"unknown\"}",
                         n > 1 ? "," : "", id_esc, avail ? "true" : "false");
        }
        if (w <= 0 || n + (size_t)w + 2 > sizeof(all)) break;
        memcpy(all + n, one, (size_t)w);
        n += (size_t)w;
    }
    if (n == 1) return 0;
    all[n++] = ']';
    all[n] = '\0';
    return plg_state_send(s_sock, ID, s_session, ++s_seq, all);
}

/* ---- Polling scheduler ---- */

static int target_in_flight(int tidx, fetch_purpose_t p) {
    for (int i = 0; i < FETCHES; i++) {
        if (s_fetch[i].fd >= 0 && s_fetch[i].purpose == p && s_fetch[i].target_idx == tidx) return 1;
    }
    return 0;
}

static void poll_tick(uint64_t now) {
    quota_roll(now);
    if (in_backoff(now)) {
        due(s_backoff_until);
        return;
    }
    if (s_catalog_need && !s_catalog_inflight && s_day_n < DAY_MAX - 500 &&
        (!s_catalog_tried_ms || now >= s_catalog_tried_ms + CATALOG_COOLDOWN_MS) &&
        s_acct_tok[0] && s_acct_sec[0]) {
        int slot = fetch_alloc();
        if (slot >= 0) {
            s_catalog_tried_ms = now;
            if (fetch_start(slot, P_CATALOG_DEVS, s_acct_tok, s_acct_sec, "GET", "/v1.1/devices", NULL,
                            -1, -1, -1, 0) == 0) {
                s_catalog_inflight = 1;
            }
        }
    }
    if (s_day_n >= DAY_MAX - 500) return;
    for (int i = 0; i < MAX_SB_DEVS; i++) {
        sb_target_t *t = &s_sb[i];
        if (!t->sb_id[0] || !pollable_kind(t->kind)) continue;
        const char *ptok = t->tok[0] ? t->tok : s_acct_tok;
        const char *psec = t->sec[0] ? t->sec : s_acct_sec;
        if (!ptok[0] || !psec[0]) continue;
        int min_poll_s = 0;
        int wanted = 0;
        for (int h = 0; h < MAX_HUB_DEVS; h++) {
            hub_dev_t *d = &s_hdev[h];
            if (!d->used || (!d->report && !t->burst_until_ms) || d->poll_s == 0) continue;
            for (int j = 0; j < d->n_targets; j++) {
                if (strcmp(d->targets[j].id, t->sb_id) == 0 && !d->targets[j].is_scene) {
                    if (effective_kind(d, t) == KIND_IR || effective_kind(d, t) == KIND_SCENE) continue;
                    wanted = 1;
                    if (!min_poll_s || d->poll_s < min_poll_s) min_poll_s = d->poll_s;
                }
            }
        }
        if (!wanted) continue;
        if (t->burst_until_ms && now >= t->burst_until_ms) {
            t->burst_until_ms = 0;
            t->target_sb_pos = -1;
        }
        uint64_t interval = t->burst_until_ms ? POLL_BURST_MS : (uint64_t)min_poll_s * 1000ULL;
        if (!t->next_poll_ms) {
            t->next_poll_ms = now;
        }
        if (now < t->next_poll_ms) {
            due(t->next_poll_ms);
            continue;
        }
        if (target_in_flight(i, P_STATUS)) continue;
        int slot = fetch_alloc();
        if (slot < 0) break;
        char path[120];
        snprintf(path, sizeof(path), "/v1.1/devices/%s/status", t->sb_id);
        t->next_poll_ms = now + interval;
        fetch_start(slot, P_STATUS, ptok, psec, "GET", path, NULL, -1, i, -1, 0);
        due(t->next_poll_ms);
    }
}

/* ---- Command execution ---- */

static int req_alloc(const char *req_id, const char *hub_id, const char *cmd_name, int n_targets,
                     int is_cover_move, int target_sb_pos) {
    for (int i = 0; i < MAX_REQS; i++) {
        if (!s_reqs[i].used) {
            memset(&s_reqs[i], 0, sizeof(s_reqs[i]));
            s_reqs[i].used = 1;
            snprintf(s_reqs[i].req_id, sizeof(s_reqs[i].req_id), "%s", req_id ? req_id : "");
            snprintf(s_reqs[i].hub_id, sizeof(s_reqs[i].hub_id), "%s", hub_id ? hub_id : "");
            snprintf(s_reqs[i].cmd_name, sizeof(s_reqs[i].cmd_name), "%s", cmd_name ? cmd_name : "");
            s_reqs[i].remaining = n_targets;
            s_reqs[i].ok = 1;
            s_reqs[i].deadline_ms = plg_mono_ms() + REPLY_MS;
            s_reqs[i].is_cover_move = is_cover_move;
            s_reqs[i].target_sb_pos = target_sb_pos;
            return i;
        }
    }
    return -1;
}

static int current_open_pct(const hub_dev_t *d) {
    int sum = 0, cnt = 0;
    for (int i = 0; i < d->n_targets; i++) {
        int tidx = sb_find(d->targets[i].id);
        if (tidx >= 0 && s_sb[tidx].known && is_cover_kind(effective_kind(d, &s_sb[tidx]))) {
            sum += sb_to_harmony(s_sb[tidx].slide_pos, d->invert);
            cnt++;
        }
    }
    if (cnt > 0) return (sum + cnt / 2) / cnt;
    if (d->last_pct >= 0) return d->last_pct;
    return 50;
}

static void build_cover_body(sb_kind_t k, int pct, int invert, sb_mode_t mode, char *body, size_t sz, int *sb_pos_out) {
    int sb_pos = harmony_to_sb(pct, invert);
    *sb_pos_out = sb_pos;
    if (k == KIND_BLIND_TILT) {
        if (pct >= 100) snprintf(body, sz, "{\"command\":\"fullyOpen\",\"parameter\":\"default\",\"commandType\":\"command\"}");
        else if (pct <= 0) snprintf(body, sz, "{\"command\":\"closeDown\",\"parameter\":\"default\",\"commandType\":\"command\"}");
        else {
            int even = (sb_pos / 2) * 2;
            if (even < 2) even = 2;
            if (even > 98) even = 98;
            snprintf(body, sz, "{\"command\":\"setPosition\",\"parameter\":\"down;%d\",\"commandType\":\"command\"}", even);
        }
    } else {
        snprintf(body, sz, "{\"command\":\"setPosition\",\"parameter\":\"0,%s,%d\",\"commandType\":\"command\"}",
                 mode_param(mode), sb_pos);
    }
}

static int is_safe_cmd_text(const char *s) {
    if (!s || !s[0] || strlen(s) > 64) return 0;
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c < 0x20 || c == '"' || c == '\\' || c == 0x7F) return 0;
    }
    return 1;
}

static void handle_command(const char *buf, const plg_msg_t *m) {
    const char *cfg = sb_val(buf, "config");
    char tok[160], sec[160], raw_ids[300], kind_s[32], mode_s[32], opt[40];
    sb_str(cfg, "token", tok, sizeof(tok));
    sb_str(cfg, "secret", sec, sizeof(sec));
    trim_ws(tok);
    trim_ws(sec);

    if (strcmp(m->action, "start_pair") == 0) {
        sb_str(cfg, "device_id", raw_ids, sizeof(raw_ids));
        snprintf(s_pair_hub_id, sizeof(s_pair_hub_id), "%s", m->device_id);
        snprintf(s_pair_raw_ids, sizeof(s_pair_raw_ids), "%s", raw_ids);
        s_pair_tok[0] = s_pair_sec[0] = '\0';
        s_pair_save_creds = 0;
        s_pair_msg[0] = '\0';
        s_pair_first_curtain[0] = '\0';
        s_pair_curtains = 0;
        s_pair_count = 0;
        s_pair_nitems = 0;
        if (tok[0] && sec[0]) {
            snprintf(s_pair_tok, sizeof(s_pair_tok), "%s", tok);
            snprintf(s_pair_sec, sizeof(s_pair_sec), "%s", sec);
            s_pair_save_creds = 1;
        } else if (s_acct_tok[0] && s_acct_sec[0]) {
            snprintf(s_pair_tok, sizeof(s_pair_tok), "%s", s_acct_tok);
            snprintf(s_pair_sec, sizeof(s_pair_sec), "%s", s_acct_sec);
        }
        if (!s_pair_tok[0] || !s_pair_sec[0]) {
            pair_finish(0, "No SwitchBot credentials saved yet. Paste your OpenAPI Token and Secret above and tap Choose SwitchBot devices (or open Settings > Plugins > SwitchBot > Setup).", "");
            return;
        }
        int slot = fetch_alloc();
        if (slot < 0) {
            pair_finish(0, "SwitchBot plugin is busy; try Discover again in a moment.", "");
            return;
        }
        s_pair_active = 1;
        s_pair_until = plg_mono_ms() + PAIR_MS;
        if (fetch_start(slot, P_PAIR_DEVS, s_pair_tok, s_pair_sec, "GET", "/v1.1/devices", NULL,
                        -1, -1, hub_find(m->device_id), 1) != 0) {
            pair_finish(0, "Could not start hub_fetch for SwitchBot discovery.", "");
        }
        return;
    }
    if (strcmp(m->action, "finish_pair") == 0) {
        return;
    }
    if (tok[0] && sec[0] && (!s_acct_tok[0] || !s_acct_sec[0])) {
        creds_save(tok, sec);
    }

    const char *cmd = m->command;
    if (m->is_release) {
        send_reply(m->id, 1, NULL);
        return;
    }
    if (m->stale) {
        send_reply(m->id, 0, "repeat waited too long");
        return;
    }

    int is_step = plg_streq(cmd, "PositionUp") || plg_streq(cmd, "PositionDown");
    if (m->is_repeat && !is_step) {
        send_reply(m->id, 1, NULL);
        return;
    }

    /* Find or create transient hub device entry if inventory hasn't caught up yet. */
    int hidx = hub_find(m->device_id);
    hub_dev_t tmp;
    hub_dev_t *d = NULL;
    if (hidx >= 0) {
        d = &s_hdev[hidx];
    } else {
        memset(&tmp, 0, sizeof(tmp));
        snprintf(tmp.id, sizeof(tmp.id), "%s", m->device_id);
        tmp.last_pct = -1;
        tmp.step = 10;
        tmp.poll_s = 180;
        d = &tmp;
    }
    if (tok[0] && sec[0]) {
        snprintf(d->token, sizeof(d->token), "%s", tok);
        snprintf(d->secret, sizeof(d->secret), "%s", sec);
    }
    sb_str(cfg, "device_id", raw_ids, sizeof(raw_ids));
    if (raw_ids[0] && strcmp(raw_ids, d->raw_ids) != 0) {
        snprintf(d->raw_ids, sizeof(d->raw_ids), "%s", raw_ids);
        parse_targets(d, raw_ids);
    }
    sb_str(cfg, "device_kind", kind_s, sizeof(kind_s));
    if (kind_s[0] && hidx < 0) d->cfg_kind = parse_kind(kind_s);
    sb_str(cfg, "mode", mode_s, sizeof(mode_s));
    if (mode_s[0] && hidx < 0) {
        sb_mode_t m0 = MODE_DEFAULT;
        if (parse_mode(mode_s, &m0)) d->mode = d->cfg_mode = m0;
    }
    if (hidx < 0) {
        long st = sb_num(cfg, "position_step", 10);
        d->step = (st >= 1 && st <= 100) ? (int)st : 10;
        d->invert = sb_bool(cfg, "invert_position", 0);
        d->allow_unlock = sb_bool(cfg, "allow_unlock", 0);
    }

    if (plg_streq(cmd, "Mode")) {
        sb_str(buf, "option", opt, sizeof(opt));
        sb_mode_t next = MODE_DEFAULT;
        if (!parse_mode(opt, &next)) {
            send_reply(m->id, 0, "Mode must be Default, Standard, or QuietDrift");
            return;
        }
        d->mode = next;
        mark_dirty();
        send_reply(m->id, 1, NULL);
        return;
    }

    if (plg_streq(cmd, "Refresh")) {
        uint64_t now = plg_mono_ms();
        for (int i = 0; i < d->n_targets; i++) {
            int tidx = sb_ensure(d->targets[i].id, d->targets[i].is_scene);
            if (tidx >= 0) {
                const char *utok = NULL, *usec = NULL;
                if (creds_for_dev(d, &utok, &usec)) {
                    snprintf(s_sb[tidx].tok, sizeof(s_sb[tidx].tok), "%s", utok);
                    snprintf(s_sb[tidx].sec, sizeof(s_sb[tidx].sec), "%s", usec);
                }
                s_sb[tidx].next_poll_ms = now;
            }
        }
        send_reply(m->id, 1, NULL);
        return;
    }

    const char *utok = NULL, *usec = NULL;
    if (!creds_for_dev(d, &utok, &usec)) {
        send_reply(m->id, 0, "SwitchBot Token and Secret are not configured");
        return;
    }

    if (m->is_repeat && d->cmd_inflight > 0) {
        send_reply(m->id, 0, "previous command still in flight");
        return;
    }

    uint64_t now = plg_mono_ms();
    quota_roll(now);
    if (in_backoff(now)) {
        send_reply(m->id, 0, "SwitchBot API rate limit cooldown active");
        return;
    }
    if (s_day_n >= DAY_MAX) {
        send_reply(m->id, 0, "SwitchBot daily API limit guard reached");
        return;
    }

    /* Scene:<id> works even if device_id is empty. */
    if (plg_prefix(cmd, "Scene:") && cmd[6]) {
        char sid[68];
        int is_sc = 0;
        if (!normalize_target(cmd + 6, sid, sizeof(sid), &is_sc)) {
            send_reply(m->id, 0, "invalid scene id");
            return;
        }
        int ridx = req_alloc(m->id, d->id, cmd, 1, 0, -1);
        int slot = fetch_alloc();
        char path[120];
        snprintf(path, sizeof(path), "/v1.1/scenes/%s/execute", sid);
        if (ridx < 0 || slot < 0 || fetch_start(slot, P_CMD, utok, usec, "POST", path, "{}", ridx, -1, hidx, 0) != 0) {
            if (ridx >= 0) s_reqs[ridx].used = 0;
            send_reply(m->id, 0, "could not start SwitchBot request");
        }
        return;
    }

    if (d->n_targets == 0) {
        send_reply(m->id, 0, "Set device_id in SwitchBot device settings (use Discover to list IDs)");
        return;
    }

    /* Pre-validate command and parameters. */
    int want_pct = -1;
    int is_cover_move = 0;
    sb_mode_t use_mode = d->mode;
    if (plg_streq(cmd, "Position")) {
        double v = -1;
        if (!sb_num_ok(buf, "value", &v) || v < 0 || v > 100) {
            send_reply(m->id, 0, "Position needs a value from 0 to 100");
            return;
        }
        want_pct = (int)(v + 0.5);
        is_cover_move = 1;
    } else if (plg_streq(cmd, "Position25")) {
        want_pct = 25;
        is_cover_move = 1;
    } else if (plg_streq(cmd, "Position50")) {
        want_pct = 50;
        is_cover_move = 1;
    } else if (plg_streq(cmd, "Position75")) {
        want_pct = 75;
        is_cover_move = 1;
    } else if (plg_streq(cmd, "PositionUp")) {
        want_pct = current_open_pct(d) + d->step;
        if (want_pct > 100) want_pct = 100;
        is_cover_move = 1;
    } else if (plg_streq(cmd, "PositionDown")) {
        want_pct = current_open_pct(d) - d->step;
        if (want_pct < 0) want_pct = 0;
        is_cover_move = 1;
    } else if (plg_streq(cmd, "QuietOpen")) {
        want_pct = 100;
        use_mode = MODE_QUIET;
        is_cover_move = 1;
    } else if (plg_streq(cmd, "QuietClose")) {
        want_pct = 0;
        use_mode = MODE_QUIET;
        is_cover_move = 1;
    } else if (plg_streq(cmd, "FastOpen")) {
        want_pct = 100;
        use_mode = MODE_PERF;
        is_cover_move = 1;
    } else if (plg_streq(cmd, "FastClose")) {
        want_pct = 0;
        use_mode = MODE_PERF;
        is_cover_move = 1;
    }

    /* Check Unlock guard before allocating a request. */
    if (plg_streq(cmd, "Unlock") && !d->allow_unlock) {
        send_reply(m->id, 0, "Unlock disabled: enable allow_unlock in device settings");
        return;
    }
    if ((plg_streq(cmd, "Close") || plg_streq(cmd, "PowerOff")) && !d->allow_unlock) {
        int tidx0 = sb_find(d->targets[0].id);
        if (effective_kind(d, tidx0 >= 0 ? &s_sb[tidx0] : NULL) == KIND_LOCK) {
            send_reply(m->id, 0, "Unlock disabled: enable allow_unlock in device settings");
            return;
        }
    }

    int target_sb_pos = is_cover_move ? harmony_to_sb(want_pct, d->invert) : -1;
    int ridx = req_alloc(m->id, d->id, cmd, d->n_targets, is_cover_move, target_sb_pos);
    if (ridx < 0) {
        send_reply(m->id, 0, "too many SwitchBot requests in flight");
        return;
    }
    d->cmd_inflight++;

    for (int i = 0; i < d->n_targets; i++) {
        int tidx = sb_ensure(d->targets[i].id, d->targets[i].is_scene);
        if (tidx >= 0) {
            snprintf(s_sb[tidx].tok, sizeof(s_sb[tidx].tok), "%s", utok);
            snprintf(s_sb[tidx].sec, sizeof(s_sb[tidx].sec), "%s", usec);
        }
        sb_kind_t k = effective_kind(d, tidx >= 0 ? &s_sb[tidx] : NULL);
        if (d->targets[i].is_scene) k = KIND_SCENE;

        char path[120], body[256];
        int send_ok = 0;
        if (k == KIND_SCENE || plg_streq(cmd, "RunScene")) {
            snprintf(path, sizeof(path), "/v1.1/scenes/%s/execute", d->targets[i].id);
            strcpy(body, "{}");
            send_ok = 1;
        } else {
            snprintf(path, sizeof(path), "/v1.1/devices/%s/commands", d->targets[i].id);
            if (is_cover_move) {
                int sp = -1;
                build_cover_body(k, want_pct, d->invert, use_mode, body, sizeof(body), &sp);
                s_reqs[ridx].target_sb_pos = sp;
                send_ok = 1;
            } else if (plg_streq(cmd, "Open") || plg_streq(cmd, "PowerOn")) {
                if (is_cover_kind(k)) {
                    int sp = -1;
                    build_cover_body(k, 100, d->invert, use_mode, body, sizeof(body), &sp);
                    s_reqs[ridx].is_cover_move = 1;
                    s_reqs[ridx].target_sb_pos = sp;
                    want_pct = 100;
                } else if (k == KIND_LOCK) {
                    strcpy(body, "{\"command\":\"lock\",\"parameter\":\"default\",\"commandType\":\"command\"}");
                } else {
                    strcpy(body, "{\"command\":\"turnOn\",\"parameter\":\"default\",\"commandType\":\"command\"}");
                }
                send_ok = 1;
            } else if (plg_streq(cmd, "Close") || plg_streq(cmd, "PowerOff")) {
                if (is_cover_kind(k)) {
                    int sp = -1;
                    build_cover_body(k, 0, d->invert, use_mode, body, sizeof(body), &sp);
                    s_reqs[ridx].is_cover_move = 1;
                    s_reqs[ridx].target_sb_pos = sp;
                    want_pct = 0;
                } else if (k == KIND_LOCK) {
                    strcpy(body, "{\"command\":\"unlock\",\"parameter\":\"default\",\"commandType\":\"command\"}");
                } else {
                    strcpy(body, "{\"command\":\"turnOff\",\"parameter\":\"default\",\"commandType\":\"command\"}");
                }
                send_ok = 1;
            } else if (plg_streq(cmd, "Pause")) {
                strcpy(body, "{\"command\":\"pause\",\"parameter\":\"default\",\"commandType\":\"command\"}");
                send_ok = 1;
            } else if (plg_streq(cmd, "Toggle")) {
                if (is_cover_kind(k)) {
                    int np = current_open_pct(d) > 50 ? 0 : 100;
                    int sp = -1;
                    build_cover_body(k, np, d->invert, use_mode, body, sizeof(body), &sp);
                    s_reqs[ridx].is_cover_move = 1;
                    s_reqs[ridx].target_sb_pos = sp;
                    want_pct = np;
                } else if (k == KIND_SWITCH && tidx >= 0 && plg_streq(s_sb[tidx].sb_type, "Bot")) {
                    strcpy(body, "{\"command\":\"press\",\"parameter\":\"default\",\"commandType\":\"command\"}");
                } else if (k == KIND_SWITCH) {
                    strcpy(body, "{\"command\":\"toggle\",\"parameter\":\"default\",\"commandType\":\"command\"}");
                } else {
                    strcpy(body, "{\"command\":\"turnOn\",\"parameter\":\"default\",\"commandType\":\"command\"}");
                }
                send_ok = 1;
            } else if (plg_streq(cmd, "Lock")) {
                strcpy(body, "{\"command\":\"lock\",\"parameter\":\"default\",\"commandType\":\"command\"}");
                send_ok = 1;
            } else if (plg_streq(cmd, "Unlock")) {
                strcpy(body, "{\"command\":\"unlock\",\"parameter\":\"default\",\"commandType\":\"command\"}");
                send_ok = 1;
            } else if (plg_streq(cmd, "FanLow")) {
                strcpy(body, "{\"command\":\"lowSpeed\",\"parameter\":\"default\",\"commandType\":\"command\"}");
                send_ok = 1;
            } else if (plg_streq(cmd, "FanMedium")) {
                strcpy(body, "{\"command\":\"middleSpeed\",\"parameter\":\"default\",\"commandType\":\"command\"}");
                send_ok = 1;
            } else if (plg_streq(cmd, "FanHigh")) {
                strcpy(body, "{\"command\":\"highSpeed\",\"parameter\":\"default\",\"commandType\":\"command\"}");
                send_ok = 1;
            } else if (plg_streq(cmd, "FanSwing")) {
                strcpy(body, "{\"command\":\"swing\",\"parameter\":\"default\",\"commandType\":\"command\"}");
                send_ok = 1;
            } else if (plg_prefix(cmd, "Ir:") && is_safe_cmd_text(cmd + 3)) {
                snprintf(body, sizeof(body), "{\"command\":\"%s\",\"parameter\":\"default\",\"commandType\":\"command\"}", cmd + 3);
                send_ok = 1;
            } else if (plg_prefix(cmd, "Custom:") && is_safe_cmd_text(cmd + 7)) {
                snprintf(body, sizeof(body), "{\"command\":\"%s\",\"parameter\":\"default\",\"commandType\":\"customize\"}", cmd + 7);
                send_ok = 1;
            } else {
                req_record(ridx, 0, "the plugin has no such command");
                continue;
            }
        }
        int slot = fetch_alloc();
        if (!send_ok || slot < 0 ||
            fetch_start(slot, P_CMD, utok, usec, "POST", path, body, ridx, tidx, hidx, 0) != 0) {
            req_record(ridx, 0, "could not start SwitchBot request");
        }
    }
    if (want_pct >= 0) d->last_pct = want_pct;
}

static void handle_setup(const char *buf, const plg_msg_t *m) {
    char req_id[64];
    sb_str(buf, "request_id", req_id, sizeof(req_id));
    if (!req_id[0]) return;
    if (strcmp(m->action, "status") == 0) {
        if (s_acct_tok[0] && s_acct_sec[0]) {
            send_setup_reply(req_id, 1, NULL,
                             "{\"message\":\"SwitchBot credentials are saved. Click Refresh Devices to check your account, or enter new values and click Save & Discover.\"}");
        } else {
            send_setup_reply(req_id, 1, NULL,
                             "{\"message\":\"Not connected yet. Paste your OpenAPI Token and Secret and click Save & Discover.\"}");
        }
        return;
    }
    if (strcmp(m->action, "connect") != 0 && strcmp(m->action, "discover") != 0) {
        send_setup_reply(req_id, 0, "Unsupported setup action", NULL);
        return;
    }
    if (s_setup_active) {
        send_setup_reply(req_id, 0, "Another SwitchBot setup request is still running", NULL);
        return;
    }
    const char *params = sb_val(buf, "params");
    char tok[160] = "", sec[160] = "";
    int save_creds = 0;
    int clear_fields = 0;
    if (strcmp(m->action, "connect") == 0) {
        sb_str(params, "token", tok, sizeof(tok));
        sb_str(params, "secret", sec, sizeof(sec));
        trim_ws(tok);
        trim_ws(sec);
        if (!tok[0] && !sec[0]) {
            if (!s_acct_tok[0] || !s_acct_sec[0]) {
                send_setup_reply(req_id, 0, "Enter both your SwitchBot OpenAPI Token and Secret.", NULL);
                return;
            }
            snprintf(tok, sizeof(tok), "%s", s_acct_tok);
            snprintf(sec, sizeof(sec), "%s", s_acct_sec);
        } else if (!tok[0] || !sec[0]) {
            send_setup_reply(req_id, 0, "Enter both your SwitchBot OpenAPI Token and Secret.", NULL);
            return;
        } else {
            save_creds = 1;
            clear_fields = 1;
        }
    } else {
        if (!s_acct_tok[0] || !s_acct_sec[0]) {
            send_setup_reply(req_id, 0, "No SwitchBot credentials saved yet. Enter Token and Secret and click Save & Discover.", NULL);
            return;
        }
        snprintf(tok, sizeof(tok), "%s", s_acct_tok);
        snprintf(sec, sizeof(sec), "%s", s_acct_sec);
    }
    int slot = fetch_alloc();
    if (slot < 0) {
        send_setup_reply(req_id, 0, "SwitchBot plugin is busy; try again in a moment.", NULL);
        return;
    }
    s_setup_active = 1;
    s_setup_until = plg_mono_ms() + SETUP_MS;
    snprintf(s_setup_req_id, sizeof(s_setup_req_id), "%s", req_id);
    snprintf(s_setup_tok, sizeof(s_setup_tok), "%s", tok);
    snprintf(s_setup_sec, sizeof(s_setup_sec), "%s", sec);
    s_setup_save_creds = save_creds;
    s_setup_clear_fields = clear_fields;
    s_setup_msg[0] = '\0';
    s_setup_count = 0;
    if (fetch_start(slot, P_SETUP_DEVS, s_setup_tok, s_setup_sec, "GET", "/v1.1/devices", NULL,
                    -1, -1, -1, 0) != 0) {
        setup_finish(0, "Could not start hub_fetch for SwitchBot setup.", NULL);
    }
}

static void handle_datagram(const char *buf) {
    char event[32];
    if (plg_event(buf, event, sizeof(event))) {
        if (strcmp(event, "config_changed") == 0 && plg_json_has(buf, "files", "devices"))
            s_list_at = 0;
        return;
    }
    plg_msg_t m;
    plg_parse(buf, &m);
    if (strcmp(m.command, "setup") == 0) {
        handle_setup(buf, &m);
        return;
    }
    handle_command(buf, &m);
}

int main(int argc, char **argv) {
    char path[128], buf[4096];
    static inv_t inv = {.fd = -1};
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    s_session = (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;

    for (int i = 0; i < FETCHES; i++) s_fetch[i].fd = -1;
    snprintf(s_tmp, sizeof(s_tmp), "/tmp/plugins/switchbot-%d", (int)getpid());
    mkdir("/tmp/plugins", 0755);
    mkdir(s_tmp, 0700);
    creds_load();

    s_sock = plg_open(argc, argv, ID, path, sizeof(path));
    if (s_sock < 0) return 1;

    struct pollfd p[2 + FETCHES];
    while (plg_running) {
        uint64_t now = plg_mono_ms();
        s_due = now + 1000;

        if (inv.fd < 0 && (now >= inv.next || !s_list_at)) {
            inv_start(&inv);
            s_list_at = now ? now : 1;
        }
        if (s_pair_active && now >= s_pair_until) {
            pair_finish(0, "SwitchBot discovery timed out.", "");
        }
        if (s_setup_active && now >= s_setup_until) {
            setup_finish(0, "SwitchBot setup request timed out.", NULL);
        }
        for (int i = 0; i < MAX_REQS; i++) {
            if (s_reqs[i].used && now >= s_reqs[i].deadline_ms) {
                s_reqs[i].ok = 0;
                if (!s_reqs[i].reason[0]) snprintf(s_reqs[i].reason, sizeof(s_reqs[i].reason), "SwitchBot request timed out");
                s_reqs[i].remaining = 0;
                req_finish_if_done(i);
            }
        }
        for (int i = 0; i < FETCHES; i++) {
            if (s_fetch[i].fd >= 0 && now >= s_fetch[i].started_ms + 15000ULL) {
                fetch_t copy = s_fetch[i];
                fetch_close(i);
                on_fetch_done(&copy, 0, "");
            }
        }

        poll_tick(now);

        if (s_listed) {
            uint64_t at = s_dirty ? s_dirty_at + GATHER_MS : s_report_sent + HEARTBEAT_MS;
            if (at < s_report_sent + REPORT_GAP_MS) at = s_report_sent + REPORT_GAP_MS;
            if (now >= at) {
                s_dirty = report_states() != 0;
                s_report_sent = now;
            } else {
                due(at);
            }
        }

        p[0] = (struct pollfd){.fd = s_sock, .events = POLLIN};
        p[1] = (struct pollfd){.fd = inv.fd, .events = inv.sent ? POLLIN : POLLOUT};
        for (int i = 0; i < FETCHES; i++) {
            p[2 + i] = (struct pollfd){.fd = s_fetch[i].fd, .events = POLLIN};
        }
        now = plg_mono_ms();
        int timeout_ms = s_due > now ? (int)(s_due - now) : 0;
        if (timeout_ms > 1000) timeout_ms = 1000;
        int r = poll(p, 2 + FETCHES, timeout_ms);
        if (r < 0 && errno != EINTR) break;
        if (r < 0) continue;

        for (int i = 0; i < FETCHES; i++) {
            if (s_fetch[i].fd >= 0 && (p[2 + i].revents & (POLLIN | POLLHUP | POLLERR))) fetch_read(i);
        }
        if (inv.fd >= 0 && inv_step(&inv, p[1].revents, on_inventory_device)) on_inventory_done();
        if ((p[0].revents & POLLIN) && plg_recv(s_sock, buf, sizeof(buf), 0) > 0) handle_datagram(buf);
    }

    for (int i = 0; i < FETCHES; i++) {
        if (s_fetch[i].fd >= 0) fetch_close(i);
        char sf[112];
        snprintf(sf, sizeof(sf), "%s/s%d", s_tmp, i);
        unlink(sf);
    }
    rmdir(s_tmp);
    close(s_sock);
    unlink(path);
    printf("[*] " ID ": stopped\n");
    return 0;
}
