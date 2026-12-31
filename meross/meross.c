/* Meross plugin for Harmony-NG: 100% local-LAN control of Meross Wi-Fi lights (RGB + tunable
 * white 2700-6500 K, brightness, grouping) and smart plugs over HTTP (POST http://<ip>/config)
 * with automatic mDNS (_hap._tcp.local.) discovery.
 *
 * Optional one-time cloud sign-in (via the Hub's hub_fetch binary with CA verification against
 * /data/harmony/cacert.pem) retrieves only the shared local signing key and device catalog.
 * Email, password, and cloud token are immediately zeroed in memory and never written to disk
 * or logged. After setup (or with manual key + host), runtime control and live polling are
 * 100% local LAN with zero cloud traffic. */
#include "plugin.h"
#include "events.h"
#include "hub_devices.h"
#include "bearssl.h"
#include "json.h"

#include <time.h>

#define ID "meross"
#define MEROSS_SALT "23x17ahWarFH6w29"

#ifndef CLOUD_API
#define CLOUD_API "https://iotx-us.meross.com"
#endif
#ifndef ALLOW_INSECURE_CLOUD
#define ALLOW_INSECURE_CLOUD 0
#endif
#ifndef HUB_FETCH
#define HUB_FETCH "/data/harmony/bin/hub_fetch"
#endif
#ifndef CA_CERT
#define CA_CERT "/data/harmony/cacert.pem"
#endif
#ifndef FETCH_TIMEOUT_S
#define FETCH_TIMEOUT_S "10"
#endif
#ifndef MEROSS_PORT
#define MEROSS_PORT 80
#endif
#ifndef MDNS_ADDR
#define MDNS_ADDR "224.0.0.251"
#endif
#ifndef MDNS_PORT
#define MDNS_PORT 5353
#endif
#ifndef MDNS_SCAN_MS
#define MDNS_SCAN_MS 1200
#endif
#ifndef MDNS_COOLDOWN_MS
#define MDNS_COOLDOWN_MS 10000
#endif
#ifndef HTTP_TIMEOUT_MS
#define HTTP_TIMEOUT_MS 2000
#endif
#ifndef POLL_ACTIVE_MS
#define POLL_ACTIVE_MS 5000
#endif
#ifndef POLL_BURST_MS
#define POLL_BURST_MS 300
#endif
#ifndef POLL_BURST_FOR_MS
#define POLL_BURST_FOR_MS 3000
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
#ifndef SETUP_MS
#define SETUP_MS 15000
#endif
#ifndef MAX_CLOUD_BODY
#define MAX_CLOUD_BODY 262143
#endif
#ifndef MAX_HTTP_BODY
#define MAX_HTTP_BODY 16384
#endif

#define MAX_HUB_DEVS 16
#define MAX_TARGETS 8
#define MAX_DEVICES 64
#define MAX_MDNS 48
#define MAX_HTTP_JOBS 16
#define MAX_REQS 12
#define PAIR_STATUS_MAX 3900

typedef enum {
    CMODE_WHITE = 0,
    CMODE_COLOR = 1
} color_mode_t;

typedef enum {
    F_NONE = 0,
    F_SIGNIN,
    F_DEVLIST
} fetch_purpose_t;

typedef enum {
    FLOW_NONE = 0,
    FLOW_PAIR,
    FLOW_SETUP
} flow_kind_t;

typedef enum {
    JOB_POLL = 0,
    JOB_CMD,
    JOB_PROBE
} job_kind_t;

typedef enum {
    HS_CONNECT = 0,
    HS_SEND,
    HS_RECV
} http_state_t;

typedef struct {
    int used;
    char uuid[68];
    char name[64];
    char dev_type[32];
    char ip[16];
    int channels;
    int in_catalog;
    int is_light;
    int has_rgb;
    int has_temp;
    /* Live state */
    int known;
    int available;
    int fails;
    int on;                 /* 0/1 */
    int luminance;          /* 1..100 */
    int temperature;        /* 1..100 (1=2700K, 100=6500K) */
    int rgb;                /* 0xRRGGBB */
    int hue_deg;            /* 0..359 */
    color_mode_t cmode;
    int key_error;
    uint64_t next_poll_ms;
    uint64_t burst_until_ms;
    uint64_t last_seen_ms;
    char key_override[128];
} mr_dev_t;

typedef struct {
    int used;
    int seen;
    int report;
    char id[64];
    char name[64];
    char raw_ids[480];
    char host[64];
    char key[128];
    int has_cfg_key;
    int step;               /* 1..50 */
    int n_targets;
    char targets[MAX_TARGETS][68];
    int use_host_target;
    int cmd_inflight;
    /* Shadow state for fast step commands */
    int last_on;
    int last_lum;
    int last_temp;
    int last_hue;
    color_mode_t last_cmode;
    int last_known;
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
} cmd_req_t;

typedef struct {
    int fd;                 /* -1 free */
    http_state_t state;
    job_kind_t kind;
    int dev_idx;
    int req_idx;
    char ip[16];
    char req_buf[1400];
    size_t req_len;
    size_t req_sent;
    char resp[MAX_HTTP_BODY];
    size_t resp_len;
    uint64_t deadline_ms;
    /* Command context for shadow state updates */
    int is_power;
    int is_bright;
    int is_white;
    int is_color;
    int val_on;
    int val_lum;
    int val_temp;
    int val_rgb;
    int val_hue;
} http_job_t;

typedef struct {
    char instance[96];
    char host[128];
    char suffix[8];         /* lowercase 4-hex suffix */
    char ip[16];
    int is_meross;
    int probed;
    int port;
} mdns_entry_t;

typedef struct {
    int fd;                 /* -1 idle */
    pid_t pid;
    fetch_purpose_t purpose;
    flow_kind_t flow;
    char *buf;
    size_t n;
    size_t room;
    uint64_t started_ms;
    char url[256];
} fetch_t;

/* Global state */
static int s_sock = -1;
static int s_mdns_fd = -1;
static inv_t s_inv = { .fd = -1 };
static int s_inv_seen_bits[MAX_HUB_DEVS];
static int s_listed = 0;
static uint64_t s_list_at = 0;
static int s_dirty = 0;
static uint64_t s_dirty_at = 0;
static uint64_t s_report_sent = 0;
static uint64_t s_due = 0;
static uint64_t s_session = 0;
static uint64_t s_seq = 0;
static char s_tmp[96];

/* Stored local signing key (may be empty string if user explicitly set empty key) */
static int s_has_key = 0;
static char s_key[128];

static hub_dev_t s_hdev[MAX_HUB_DEVS];
static mr_dev_t s_dev[MAX_DEVICES];
static cmd_req_t s_reqs[MAX_REQS];
static http_job_t s_jobs[MAX_HTTP_JOBS];
static mdns_entry_t s_mdns[MAX_MDNS];
static int s_nmdns = 0;
static fetch_t s_fetch = { .fd = -1 };

/* mDNS scan state */
static int s_mdns_active = 0;
static uint64_t s_mdns_until = 0;
static uint64_t s_mdns_last_ms = 0;
static int s_mdns_waiting_flow = 0; /* FLOW_PAIR or FLOW_SETUP */
static int s_mdns_probing = 0;

/* Transient pairing / setup state (password/token zeroed immediately after use) */
static flow_kind_t s_flow = FLOW_NONE;
static uint64_t s_flow_until = 0;
static char s_flow_req_id[64];
static char s_flow_email[160];
static char s_flow_password[160];
static char s_flow_token[256];
static char s_flow_key[128];
static int s_flow_has_key = 0;
static int s_flow_save_key = 0;
static int s_flow_clear_fields = 0;
static char s_flow_domain[192];
static int s_flow_redirected = 0;
static char s_flow_host[64];
static int s_flow_cloud_count = 0;

/* ---- Utility helpers ---- */

static void mr_zero(void *p, size_t n) {
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}

static void copy_str(char *dst, size_t dst_sz, const char *src) {
    if (!dst || !dst_sz) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t n = strlen(src);
    if (n >= dst_sz) n = dst_sz - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static void trim_ws(char *s) {
    if (!s) return;
    size_t start = 0;
    while (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n') start++;
    size_t len = strlen(s + start);
    if (start) memmove(s, s + start, len + 1);
    while (len && (s[len - 1] == ' ' || s[len - 1] == '\t' || s[len - 1] == '\r' || s[len - 1] == '\n'))
        s[--len] = '\0';
}

static void lower_str(char *s) {
    for (; s && *s; s++) *s = (char)tolower((unsigned char)*s);
}

static void due(uint64_t t) {
    if (t < s_due) s_due = t;
}

static void mark_dirty(void) {
    if (!s_dirty) s_dirty_at = plg_mono_ms();
    s_dirty = 1;
}

static int64_t epoch_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)ts.tv_nsec / 1000000LL;
}

static void md5_hex(const void *data, size_t len, char out[33]) {
    static const char hex[] = "0123456789abcdef";
    br_md5_context ctx;
    unsigned char d[16];
    br_md5_init(&ctx);
    br_md5_update(&ctx, data, len);
    br_md5_out(&ctx, d);
    for (int i = 0; i < 16; i++) {
        out[i * 2] = hex[(d[i] >> 4) & 0xF];
        out[i * 2 + 1] = hex[d[i] & 0xF];
    }
    out[32] = '\0';
}

static void random_hex32(char out[33]) {
    static const char hex[] = "0123456789abcdef";
    unsigned char buf[16];
    if (plg_random(buf, sizeof(buf)) != 0) {
        uint64_t a = plg_mono_ms() ^ ((uint64_t)getpid() << 24);
        uint64_t b = (uint64_t)epoch_ms() ^ (a * 2654435761ULL);
        memcpy(buf, &a, 8);
        memcpy(buf + 8, &b, 8);
    }
    for (int i = 0; i < 16; i++) {
        out[i * 2] = hex[(buf[i] >> 4) & 0xF];
        out[i * 2 + 1] = hex[buf[i] & 0xF];
    }
    out[32] = '\0';
}

static int is_hex_str(const char *s, size_t len) {
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            return 0;
    }
    return 1;
}

static int is_safe_uuid(const char *s) {
    if (!s || !s[0]) return 0;
    size_t n = strlen(s);
    if (n < 4 || n >= 64) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!isalnum(c) && c != '-' && c != '_') return 0;
    }
    return 1;
}

static void uuid_suffix(const char *uuid, char out[8]) {
    out[0] = '\0';
    size_t n = uuid ? strlen(uuid) : 0;
    if (n < 4) return;
    if (!is_hex_str(uuid + n - 4, 4)) return;
    for (int i = 0; i < 4; i++) out[i] = (char)tolower((unsigned char)uuid[n - 4 + i]);
    out[4] = '\0';
}

static void extract_suffix_from_name(const char *name, char out[8]) {
    out[0] = '\0';
    if (!name || !name[0]) return;
    char tmp[128];
    snprintf(tmp, sizeof(tmp), "%s", name);
    /* Strip .local. or ._hap._tcp.local. suffixes */
    char *dot = strchr(tmp, '.');
    if (dot) *dot = '\0';
    size_t n = strlen(tmp);
    if (n >= 5 && tmp[n - 5] == '-' && is_hex_str(tmp + n - 4, 4)) {
        memcpy(out, tmp + n - 4, 4);
        out[4] = '\0';
        lower_str(out);
    }
}

/* ---- Device type classification & filtering ---- */

/* Return 0 for hubs and non-controllable sensors that should stay out of the Pick List. */
static int is_controllable_type(const char *dev_type) {
    if (!dev_type || !dev_type[0]) return 1;
    char t[32];
    snprintf(t, sizeof(t), "%s", dev_type);
    lower_str(t);
    if (strncmp(t, "msh", 3) == 0) return 0;   /* Hubs (MSH300, MSH400, ...) */
    if (strncmp(t, "ms100", 5) == 0) return 0; /* Temp/humidity sensor */
    if (strncmp(t, "ms200", 5) == 0) return 0; /* Door/window sensor */
    if (strncmp(t, "ms400", 5) == 0) return 0; /* Water leak sensor */
    if (strncmp(t, "ms405", 5) == 0) return 0;
    if (strncmp(t, "gs559", 5) == 0) return 0; /* Smoke alarm */
    if (strncmp(t, "mts", 3) == 0) return 0;   /* Hub-paired valves/thermostats */
    if (strncmp(t, "mst", 3) == 0) return 0;   /* Irrigation timer subdevice */
    return 1;
}

static void classify_type(const char *dev_type, int *is_light, int *has_rgb, int *has_temp) {
    char t[32];
    snprintf(t, sizeof(t), "%s", dev_type ? dev_type : "");
    lower_str(t);
    *is_light = 0;
    *has_rgb = 0;
    *has_temp = 0;
    if (strncmp(t, "msl", 3) == 0 || strncmp(t, "mod", 3) == 0 ||
        strncmp(t, "mdl", 3) == 0 || strncmp(t, "mld", 3) == 0 ||
        strncmp(t, "mgl", 3) == 0 || strncmp(t, "mpd", 3) == 0) {
        *is_light = 1;
        if (strncmp(t, "msl100", 6) == 0 || strncmp(t, "msl110", 6) == 0) {
            *has_rgb = 0;
            *has_temp = (strncmp(t, "msl110", 6) == 0);
        } else if (strncmp(t, "mpd", 3) == 0) {
            *has_rgb = 0;
            *has_temp = 0;
        } else {
            *has_rgb = 1;
            *has_temp = 1;
        }
    }
}

static int is_meross_hap_name(const char *name) {
    if (!name || !name[0]) return 0;
    char t[128];
    snprintf(t, sizeof(t), "%s", name);
    lower_str(t);
    if (strstr(t, "meross") != NULL) return 1;
    if (strncmp(t, "msl", 3) == 0 || strncmp(t, "mss", 3) == 0 ||
        strncmp(t, "msh", 3) == 0 || strncmp(t, "mod", 3) == 0 ||
        strncmp(t, "mdl", 3) == 0 || strncmp(t, "mld", 3) == 0 ||
        strncmp(t, "mgl", 3) == 0 || strncmp(t, "mop", 3) == 0 ||
        strncmp(t, "msg", 3) == 0 || strncmp(t, "mpd", 3) == 0) {
        return 1;
    }
    return 0;
}

/* ---- Color math ---- */

static int kelvin_to_mr_temp(int k) {
    if (k < 2700) k = 2700;
    if (k > 6500) k = 6500;
    int t = 1 + (int)(((k - 2700) * 99.0) / 3800.0 + 0.5);
    if (t < 1) t = 1;
    if (t > 100) t = 100;
    return t;
}

static int mr_temp_to_norm1000(int temp) {
    if (temp < 1) temp = 1;
    if (temp > 100) temp = 100;
    return (int)(((temp - 1) * 1000.0) / 99.0 + 0.5);
}

static int hue_to_rgb24(int hue_deg) {
    hue_deg %= 360;
    if (hue_deg < 0) hue_deg += 360;
    int sect = hue_deg / 60;
    int rem = hue_deg % 60;
    int up = (rem * 255 + 30) / 60;
    int down = 255 - up;
    int ri = 0, gi = 0, bi = 0;
    switch (sect) {
        case 0: ri = 255; gi = up;   bi = 0;    break;
        case 1: ri = down; gi = 255; bi = 0;    break;
        case 2: ri = 0;   gi = 255;  bi = up;   break;
        case 3: ri = 0;   gi = down; bi = 255;  break;
        case 4: ri = up;  gi = 0;    bi = 255;  break;
        default: ri = 255; gi = 0;   bi = down; break;
    }
    return (ri << 16) | (gi << 8) | bi;
}

static int rgb24_to_hue_deg(int rgb) {
    int r = (rgb >> 16) & 0xFF;
    int g = (rgb >> 8) & 0xFF;
    int b = rgb & 0xFF;
    int mx = r > g ? (r > b ? r : b) : (g > b ? g : b);
    int mn = r < g ? (r < b ? r : b) : (g < b ? g : b);
    int d = mx - mn;
    if (d == 0) return 0;
    int deg;
    if (mx == r) deg = (60 * (g - b)) / d;
    else if (mx == g) deg = 120 + (60 * (b - r)) / d;
    else deg = 240 + (60 * (r - g)) / d;
    deg %= 360;
    if (deg < 0) deg += 360;
    return deg;
}

/* ---- Device catalog & auth persistence (mode 0600, ZERO email/password/token) ---- */

static int dev_find(const char *uuid) {
    if (!uuid || !uuid[0]) return -1;
    for (int i = 0; i < MAX_DEVICES; i++) {
        if (s_dev[i].used && strcasecmp(s_dev[i].uuid, uuid) == 0) return i;
    }
    return -1;
}

static int dev_find_by_ip(const char *ip) {
    if (!ip || !ip[0]) return -1;
    for (int i = 0; i < MAX_DEVICES; i++) {
        if (s_dev[i].used && strcmp(s_dev[i].ip, ip) == 0) return i;
    }
    return -1;
}

static int dev_ensure(const char *uuid) {
    int idx = dev_find(uuid);
    if (idx >= 0) return idx;
    for (int i = 0; i < MAX_DEVICES; i++) {
        if (!s_dev[i].used) {
            memset(&s_dev[i], 0, sizeof(s_dev[i]));
            s_dev[i].used = 1;
            snprintf(s_dev[i].uuid, sizeof(s_dev[i].uuid), "%s", uuid);
            s_dev[i].channels = 1;
            s_dev[i].luminance = 100;
            s_dev[i].temperature = 50;
            s_dev[i].rgb = 0xFFFFFF;
            s_dev[i].cmode = CMODE_WHITE;
            return i;
        }
    }
    return -1;
}

static void auth_path(char *out, size_t sz) {
    snprintf(out, sz, "%s/auth", plg_data_dir(ID));
}

static void auth_save(void) {
    char path[200], tmp[220];
    auth_path(path, sizeof(path));
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return;
    (void)fchmod(fd, 0600);
    char line[512];
    int n = snprintf(line, sizeof(line), "has_key=%d\nkey=%s\n", s_has_key ? 1 : 0, s_has_key ? s_key : "");
    int ok = (n > 0 && write(fd, line, (size_t)n) == n);
    for (int i = 0; ok && i < MAX_DEVICES; i++) {
        if (!s_dev[i].used || !s_dev[i].uuid[0]) continue;
        char nm[64];
        snprintf(nm, sizeof(nm), "%s", s_dev[i].name);
        for (char *p = nm; *p; p++) {
            if (*p == '\t' || *p == '\r' || *p == '\n') *p = ' ';
        }
        n = snprintf(line, sizeof(line), "dev=%s\t%s\t%s\t%d\t%d\t%d\t%d\t%d\t%s\n",
                     s_dev[i].uuid, s_dev[i].dev_type, s_dev[i].ip, s_dev[i].channels,
                     s_dev[i].in_catalog, s_dev[i].is_light, s_dev[i].has_rgb, s_dev[i].has_temp, nm);
        if (n > 0 && (size_t)n < sizeof(line)) {
            ok = (write(fd, line, (size_t)n) == n);
        }
    }
    close(fd);
    if (!ok || rename(tmp, path) != 0) {
        unlink(tmp);
    }
}

static void auth_load(void) {
    char path[200];
    auth_path(path, sizeof(path));
    FILE *f = fopen(path, "r");
    if (!f) return;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        size_t l = strlen(line);
        while (l && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = '\0';
        if (strncmp(line, "has_key=", 8) == 0) {
            s_has_key = atoi(line + 8) ? 1 : 0;
        } else if (strncmp(line, "key=", 4) == 0) {
            copy_str(s_key, sizeof(s_key), line + 4);
            if (s_key[0]) s_has_key = 1;
        } else if (strncmp(line, "dev=", 4) == 0) {
            char *fields[9] = {0};
            int nf = 0;
            char *p = line + 4;
            fields[nf++] = p;
            while (*p && nf < 9) {
                if (*p == '\t') {
                    *p = '\0';
                    fields[nf++] = p + 1;
                }
                p++;
            }
            if (nf >= 9 && is_safe_uuid(fields[0])) {
                int idx = dev_ensure(fields[0]);
                if (idx >= 0) {
                    mr_dev_t *d = &s_dev[idx];
                    snprintf(d->dev_type, sizeof(d->dev_type), "%s", fields[1]);
                    snprintf(d->ip, sizeof(d->ip), "%s", fields[2]);
                    d->channels = atoi(fields[3]);
                    if (d->channels < 1) d->channels = 1;
                    d->in_catalog = atoi(fields[4]) ? 1 : 0;
                    d->is_light = atoi(fields[5]) ? 1 : 0;
                    d->has_rgb = atoi(fields[6]) ? 1 : 0;
                    d->has_temp = atoi(fields[7]) ? 1 : 0;
                    snprintf(d->name, sizeof(d->name), "%s", fields[8]);
                }
            }
        }
    }
    fclose(f);
}

/* ---- Replies, setup, pairing status ---- */

static void send_reply(const char *req_id, int ok, const char *reason) {
    if (!req_id || !req_id[0]) return;
    plg_msg_t m;
    memset(&m, 0, sizeof(m));
    copy_str(m.id, sizeof(m.id), req_id);
    plg_reply(s_sock, &m, ok, reason);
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

static void build_items_json(char *out, size_t sz, int *count_out, char *summary, size_t sum_sz) {
    int pos = 0, count = 0;
    if (sz) out[0] = '\0';
    if (sum_sz) summary[0] = '\0';
    for (int i = 0; i < MAX_DEVICES; i++) {
        mr_dev_t *d = &s_dev[i];
        if (!d->used || !d->uuid[0]) continue;
        if (!is_controllable_type(d->dev_type)) continue;
        char label[68], detail[96], eid[140], elab[140], edet[200], item[520];
        if (d->name[0]) snprintf(label, sizeof(label), "%s", d->name);
        else if (d->dev_type[0]) {
            char suf[8];
            uuid_suffix(d->uuid, suf);
            snprintf(label, sizeof(label), "%s%s%s", d->dev_type, suf[0] ? "-" : "", suf);
        } else {
            snprintf(label, sizeof(label), "%s", d->uuid);
        }
        const char *tlabel = d->dev_type[0] ? d->dev_type : (d->is_light ? "Light" : "Device");
        if (d->ip[0]) snprintf(detail, sizeof(detail), "%s · %s", tlabel, d->ip);
        else snprintf(detail, sizeof(detail), "%s · offline", tlabel);
        plg_json_escape(d->uuid, eid, sizeof(eid));
        plg_json_escape(label, elab, sizeof(elab));
        plg_json_escape(detail, edet, sizeof(edet));
        int n = snprintf(item, sizeof(item), "%s{\"id\":\"%s\",\"label\":\"%s\",\"detail\":\"%s\"}",
                         count ? "," : "", eid, elab, edet);
        if (n > 0 && pos + n + 2 < (int)sz) {
            memcpy(out + pos, item, (size_t)n + 1);
            pos += n;
        }
        if (sum_sz) {
            size_t slen = strlen(summary);
            if (slen + 4 < sum_sz) {
                char seg[128];
                int sn = snprintf(seg, sizeof(seg), "%s%s (%s)", slen ? ", " : "", label,
                                  d->ip[0] ? d->ip : "offline");
                if (sn > 0 && slen + (size_t)sn + 1 < sum_sz) {
                    memcpy(summary + slen, seg, (size_t)sn + 1);
                }
            }
        }
        count++;
    }
    if (count_out) *count_out = count;
}

static void flow_clear(void) {
    mr_zero(s_flow_email, sizeof(s_flow_email));
    mr_zero(s_flow_password, sizeof(s_flow_password));
    mr_zero(s_flow_token, sizeof(s_flow_token));
    mr_zero(s_flow_key, sizeof(s_flow_key));
    s_flow_req_id[0] = '\0';
    s_flow_domain[0] = '\0';
    s_flow_host[0] = '\0';
    s_flow_has_key = 0;
    s_flow_save_key = 0;
    s_flow_clear_fields = 0;
    s_flow_redirected = 0;
    s_flow_cloud_count = 0;
    s_flow = FLOW_NONE;
    s_flow_until = 0;
    s_mdns_waiting_flow = 0;
    s_mdns_probing = 0;
}

static void pair_write_status(int ok, const char *msg, const char *config_json, const char *items_inner) {
    static char esc[1024], text[PAIR_STATUS_MAX + 64];
    mkdir("/tmp/plugins", 0755);
    plg_json_escape(msg ? msg : "", esc, sizeof(esc));
    int pos = snprintf(text, sizeof(text),
                       "{\"ok\": %s, \"action\": \"start_pair\", \"stage\": \"%s\", \"message\": \"%s\"",
                       ok ? "true" : "false", ok ? "done" : "error", esc);
    if (pos < 0) return;
    if (config_json && config_json[0] && pos + (int)strlen(config_json) + 20 < PAIR_STATUS_MAX) {
        pos += snprintf(text + pos, (size_t)(PAIR_STATUS_MAX - pos), ", \"config\": {%s}", config_json);
    }
    if (ok && items_inner && items_inner[0] && pos + (int)strlen(items_inner) + 20 < PAIR_STATUS_MAX) {
        pos += snprintf(text + pos, (size_t)(PAIR_STATUS_MAX - pos), ", \"items\": [%s]", items_inner);
    }
    snprintf(text + pos, (size_t)(sizeof(text) - (size_t)pos), "}\n");
    plg_write_file("/tmp/plugins/" ID ".status", text, 0644);
}

static void flow_finish(int ok, const char *err_msg) {
    if (s_flow == FLOW_NONE) return;
    if (s_flow == FLOW_PAIR) {
        if (!ok) {
            pair_write_status(0, err_msg ? err_msg : "Meross discovery failed", "", "");
        } else {
            static char items[2600], summary[640], msg[900];
            int count = 0;
            build_items_json(items, sizeof(items), &count, summary, sizeof(summary));
            if (count > 0) {
                snprintf(msg, sizeof(msg), "Found %d Meross device%s on your account/LAN. Select one or more lights/plugs.",
                         count, count == 1 ? "" : "s");
                pair_write_status(1, msg, "", items);
            } else {
                pair_write_status(0, "No controllable Meross lights or plugs were found. Check your credentials or enter a manual IP address.", "", "");
            }
        }
    } else if (s_flow == FLOW_SETUP) {
        if (!ok) {
            send_setup_reply(s_flow_req_id, 0, err_msg ? err_msg : "Meross setup failed", NULL);
        } else {
            static char items[200], summary[800], msg[1000], emsg[1400], data[1600];
            int count = 0;
            build_items_json(items, sizeof(items), &count, summary, sizeof(summary));
            if (count > 0) {
                snprintf(msg, sizeof(msg), "Ready — %d controllable Meross device%s found: %s. Password was discarded; runtime control is 100%% local LAN.",
                         count, count == 1 ? "" : "s", summary);
            } else {
                snprintf(msg, sizeof(msg), "Local key saved. No controllable Meross lights or plugs were discovered yet.");
            }
            plg_json_escape(msg, emsg, sizeof(emsg));
            if (s_flow_clear_fields) {
                snprintf(data, sizeof(data), "{\"message\":\"%s\",\"clear_fields\":[\"email\",\"password\"]}", emsg);
            } else {
                snprintf(data, sizeof(data), "{\"message\":\"%s\"}", emsg);
            }
            send_setup_reply(s_flow_req_id, 1, NULL, data);
        }
    }
    flow_clear();
}

/* ---- Local signing key selection ---- */

static int get_key_for_dev(const hub_dev_t *hd, const mr_dev_t *d, const char **out_key) {
    if (hd && hd->has_cfg_key) {
        *out_key = hd->key;
        return 1;
    }
    if (d && d->key_override[0]) {
        *out_key = d->key_override;
        return 1;
    }
    if (s_flow != FLOW_NONE && s_flow_has_key) {
        *out_key = s_flow_key;
        return 1;
    }
    if (s_has_key) {
        *out_key = s_key;
        return 1;
    }
    *out_key = "";
    return 0;
}

/* ---- mDNS discovery (_hap._tcp.local., RFC 6762 PTR/SRV/A) ---- */

static void mdns_match_catalog(void) {
    int changed = 0;
    for (int i = 0; i < s_nmdns; i++) {
        if (!s_mdns[i].is_meross || !s_mdns[i].ip[0] || !s_mdns[i].suffix[0]) continue;
        for (int d = 0; d < MAX_DEVICES; d++) {
            if (!s_dev[d].used) continue;
            char dsuf[8];
            uuid_suffix(s_dev[d].uuid, dsuf);
            if (!dsuf[0] || strcmp(dsuf, s_mdns[i].suffix) != 0) continue;
            if (strcmp(s_dev[d].ip, s_mdns[i].ip) != 0) {
                snprintf(s_dev[d].ip, sizeof(s_dev[d].ip), "%s", s_mdns[i].ip);
                s_dev[d].fails = 0;
                s_dev[d].key_error = 0;
                changed = 1;
                printf("[+] " ID ": matched %s -> %s\n", s_dev[d].uuid, s_dev[d].ip);
            }
        }
    }
    if (changed) auth_save();
}

static mdns_entry_t *mdns_get_by_instance(const char *inst) {
    for (int i = 0; i < s_nmdns; i++) {
        if (strcasecmp(s_mdns[i].instance, inst) == 0) return &s_mdns[i];
    }
    if (s_nmdns >= MAX_MDNS) return NULL;
    mdns_entry_t *e = &s_mdns[s_nmdns++];
    memset(e, 0, sizeof(*e));
    copy_str(e->instance, sizeof(e->instance), inst);
    e->is_meross = is_meross_hap_name(inst);
    extract_suffix_from_name(inst, e->suffix);
    return e;
}

static int dns_read_name(const unsigned char *pkt, size_t pkt_len, size_t off, char *out, size_t out_sz, size_t *after) {
    size_t pos = off, opos = 0;
    int jumped = 0, steps = 0;
    if (after) *after = off;
    if (out_sz) out[0] = '\0';
    while (pos < pkt_len && steps++ < 64) {
        unsigned char l = pkt[pos];
        if (l == 0) {
            if (!jumped && after) *after = pos + 1;
            if (opos > 0 && out[opos - 1] == '.') out[opos - 1] = '\0';
            else if (out_sz) out[opos] = '\0';
            return 0;
        }
        if ((l & 0xC0) == 0xC0) {
            if (pos + 1 >= pkt_len) return -1;
            size_t ptr = ((size_t)(l & 0x3F) << 8) | pkt[pos + 1];
            if (ptr >= pkt_len) return -1;
            if (!jumped && after) *after = pos + 2;
            jumped = 1;
            pos = ptr;
            continue;
        }
        if (l & 0xC0) return -1;
        pos++;
        if (pos + l > pkt_len) return -1;
        if (opos + l + 2 < out_sz) {
            memcpy(out + opos, pkt + pos, l);
            opos += l;
            out[opos++] = '.';
        }
        pos += l;
    }
    return -1;
}

static void mdns_parse_packet(const unsigned char *pkt, size_t len) {
    if (len < 12) return;
    unsigned qd = ((unsigned)pkt[4] << 8) | pkt[5];
    unsigned an = ((unsigned)pkt[6] << 8) | pkt[7];
    unsigned ns = ((unsigned)pkt[8] << 8) | pkt[9];
    unsigned ar = ((unsigned)pkt[10] << 8) | pkt[11];
    unsigned total = an + ns + ar;
    size_t off = 12;
    char name[192], rname[192];

    for (unsigned i = 0; i < qd; i++) {
        size_t next = 0;
        if (dns_read_name(pkt, len, off, name, sizeof(name), &next) != 0) return;
        if (next + 4 > len) return;
        off = next + 4;
    }

    /* Pass 1: collect PTR & SRV records */
    size_t rec_start = off;
    for (unsigned i = 0; i < total; i++) {
        size_t next = 0;
        if (dns_read_name(pkt, len, off, name, sizeof(name), &next) != 0) return;
        if (next + 10 > len) return;
        unsigned rtype = ((unsigned)pkt[next] << 8) | pkt[next + 1];
        unsigned rdlen = ((unsigned)pkt[next + 8] << 8) | pkt[next + 9];
        size_t rdata = next + 10;
        if (rdata + rdlen > len) return;
        if (rtype == 12 && strcasecmp(name, "_hap._tcp.local") == 0) {
            size_t dummy = 0;
            if (dns_read_name(pkt, len, rdata, rname, sizeof(rname), &dummy) == 0) {
                mdns_get_by_instance(rname);
            }
        } else if (rtype == 33 && rdlen >= 6) {
            unsigned port = ((unsigned)pkt[rdata + 4] << 8) | pkt[rdata + 5];
            size_t dummy = 0;
            if (dns_read_name(pkt, len, rdata + 6, rname, sizeof(rname), &dummy) == 0) {
                mdns_entry_t *e = mdns_get_by_instance(name);
                if (e) {
                    copy_str(e->host, sizeof(e->host), rname);
                    e->port = (int)port;
                    if (is_meross_hap_name(rname)) e->is_meross = 1;
                    if (!e->suffix[0]) extract_suffix_from_name(rname, e->suffix);
                }
            }
        }
        off = rdata + rdlen;
    }

    /* Pass 2: attach A records (IPv4) to matching hostnames */
    off = rec_start;
    for (unsigned i = 0; i < total; i++) {
        size_t next = 0;
        if (dns_read_name(pkt, len, off, name, sizeof(name), &next) != 0) return;
        if (next + 10 > len) return;
        unsigned rtype = ((unsigned)pkt[next] << 8) | pkt[next + 1];
        unsigned rdlen = ((unsigned)pkt[next + 8] << 8) | pkt[next + 9];
        size_t rdata = next + 10;
        if (rdata + rdlen > len) return;
        if (rtype == 1 && rdlen == 4) {
            char ip[16];
            if (inet_ntop(AF_INET, pkt + rdata, ip, sizeof(ip))) {
                for (int k = 0; k < s_nmdns; k++) {
                    if (s_mdns[k].host[0] && strcasecmp(s_mdns[k].host, name) == 0) {
                        snprintf(s_mdns[k].ip, sizeof(s_mdns[k].ip), "%s", ip);
                    }
                }
            }
        }
        off = rdata + rdlen;
    }
}

static void mdns_close(void) {
    if (s_mdns_fd >= 0) {
        close(s_mdns_fd);
        s_mdns_fd = -1;
    }
    s_mdns_active = 0;
}

static void mdns_start(int for_flow) {
    uint64_t now = plg_mono_ms();
    if (!for_flow && s_mdns_last_ms && now < s_mdns_last_ms + MDNS_COOLDOWN_MS) return;
    if (s_mdns_active) {
        if (for_flow) s_mdns_waiting_flow = (int)s_flow;
        return;
    }
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    struct sockaddr_in bind_addr;
    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    bind_addr.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) != 0) {
        close(fd);
        return;
    }
    /* Standard RFC 6762 PTR query for _hap._tcp.local. with QU (unicast response) bit */
    static const unsigned char q[] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x04, '_', 'h', 'a', 'p',
        0x04, '_', 't', 'c', 'p',
        0x05, 'l', 'o', 'c', 'a', 'l',
        0x00,
        0x00, 0x0C, /* QTYPE = PTR */
        0x80, 0x01  /* QCLASS = IN | QU */
    };
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons((uint16_t)MDNS_PORT);
    inet_pton(AF_INET, MDNS_ADDR, &dst.sin_addr);
    (void)sendto(fd, q, sizeof(q), 0, (struct sockaddr *)&dst, sizeof(dst));
    s_mdns_fd = fd;
    s_mdns_active = 1;
    s_mdns_last_ms = now;
    s_mdns_until = now + MDNS_SCAN_MS;
    s_nmdns = 0;
    if (for_flow) s_mdns_waiting_flow = (int)s_flow;
    due(s_mdns_until);
}

static void mdns_read(void) {
    if (s_mdns_fd < 0) return;
    unsigned char buf[2048];
    for (;;) {
        ssize_t n = recvfrom(s_mdns_fd, buf, sizeof(buf), 0, NULL, NULL);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) break;
            break;
        }
        if (n > 0) mdns_parse_packet(buf, (size_t)n);
    }
}

/* ---- Local HTTP client (POST http://<ip>/config) ---- */

static void job_close(http_job_t *j) {
    if (j->fd >= 0) {
        close(j->fd);
        j->fd = -1;
    }
}

static int job_alloc(void) {
    for (int i = 0; i < MAX_HTTP_JOBS; i++) {
        if (s_jobs[i].fd < 0) return i;
    }
    return -1;
}

static int job_start(int slot, job_kind_t kind, int dev_idx, int req_idx, const char *ip,
                     const char *key, const char *method, const char *ns, const char *payload_json) {
    if (slot < 0 || !ip || !ip[0]) return -1;
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons((uint16_t)MEROSS_PORT);
    if (inet_pton(AF_INET, ip, &sin.sin_addr) != 1) return -1;

    char msg_id[33], ts_s[24], sign_in[256], sign[33], body[1024];
    int64_t ts = (int64_t)time(NULL);
    random_hex32(msg_id);
    snprintf(ts_s, sizeof(ts_s), "%lld", (long long)ts);
    snprintf(sign_in, sizeof(sign_in), "%s%s%s", msg_id, key ? key : "", ts_s);
    md5_hex(sign_in, strlen(sign_in), sign);

    int blen = snprintf(body, sizeof(body),
                        "{\"header\":{\"from\":\"http://%s/config\",\"messageId\":\"%s\","
                        "\"method\":\"%s\",\"namespace\":\"%s\",\"payloadVersion\":1,"
                        "\"sign\":\"%s\",\"timestamp\":%lld},\"payload\":%s}",
                        ip, msg_id, method, ns, sign, (long long)ts, payload_json ? payload_json : "{}");
    if (blen <= 0 || (size_t)blen >= sizeof(body)) return -1;

    http_job_t *j = &s_jobs[slot];
    memset(j, 0, sizeof(*j));
    j->fd = -1;
    j->kind = kind;
    j->dev_idx = dev_idx;
    j->req_idx = req_idx;
    snprintf(j->ip, sizeof(j->ip), "%s", ip);
    int rlen = snprintf(j->req_buf, sizeof(j->req_buf),
                        "POST /config HTTP/1.1\r\n"
                        "Host: %s:%d\r\n"
                        "Content-Type: application/json\r\n"
                        "Content-Length: %d\r\n"
                        "Connection: close\r\n\r\n%s",
                        ip, MEROSS_PORT, blen, body);
    if (rlen <= 0 || (size_t)rlen >= sizeof(j->req_buf)) return -1;
    j->req_len = (size_t)rlen;

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    int rc = connect(fd, (struct sockaddr *)&sin, sizeof(sin));
    if (rc == 0) {
        j->state = HS_SEND;
    } else if (errno == EINPROGRESS) {
        j->state = HS_CONNECT;
    } else {
        close(fd);
        return -1;
    }
    j->fd = fd;
    j->deadline_ms = plg_mono_ms() + HTTP_TIMEOUT_MS;
    due(j->deadline_ms);
    return 0;
}

static void decode_chunked_inplace(char *body) {
    char *src = body, *dst = body;
    while (*src) {
        char *end = NULL;
        unsigned long clen = strtoul(src, &end, 16);
        if (end == src) break;
        while (*end && *end != '\n') end++;
        if (*end == '\n') end++;
        if (clen == 0) break;
        size_t avail = strlen(end);
        if (clen > avail) clen = (unsigned long)avail;
        memmove(dst, end, clen);
        dst += clen;
        src = end + clen;
        if (*src == '\r') src++;
        if (*src == '\n') src++;
    }
    *dst = '\0';
}

static int parse_http_response(char *raw, size_t len, const char **body_out) {
    if (len < 12) return -1;
    raw[len] = '\0';
    if (strncmp(raw, "HTTP/", 5) != 0) return -1;
    const char *sp = strchr(raw, ' ');
    int code = sp ? atoi(sp + 1) : -1;
    char *hdr_end = strstr(raw, "\r\n\r\n");
    if (!hdr_end) return -1;
    *hdr_end = '\0';
    int chunked = 0;
    for (const char *p = raw; *p; p++) {
        if (strncasecmp(p, "transfer-encoding:", 18) == 0) {
            for (const char *q = p + 18; *q && *q != '\r' && *q != '\n'; q++) {
                if (strncasecmp(q, "chunked", 7) == 0) { chunked = 1; break; }
            }
            if (chunked) break;
        }
    }
    char *body = hdr_end + 4;
    if (chunked) decode_chunked_inplace(body);
    *body_out = body;
    return code;
}

static void update_dev_from_system_all(mr_dev_t *d, const char *payload) {
    const char *all = mr_val(payload, "all");
    const char *sys = mr_val(all, "system");
    const char *hw = mr_val(sys, "hardware");
    if (hw) {
        char hw_uuid[68], hw_type[32];
        mr_str(hw, "uuid", hw_uuid, sizeof(hw_uuid));
        mr_str(hw, "type", hw_type, sizeof(hw_type));
        if (hw_uuid[0] && !d->uuid[0]) snprintf(d->uuid, sizeof(d->uuid), "%s", hw_uuid);
        if (hw_type[0]) {
            snprintf(d->dev_type, sizeof(d->dev_type), "%s", hw_type);
            int il = 0, hr = 0, ht = 0;
            classify_type(hw_type, &il, &hr, &ht);
            if (il) d->is_light = 1;
            if (hr) d->has_rgb = 1;
            if (ht) d->has_temp = 1;
        }
    }
    const char *digest = mr_val(all, "digest");
    if (!digest) return;
    int got_on = -1;
    const char *tx = mr_val(digest, "togglex");
    if (tx) {
        if (*tx == '[') {
            const char *first = mr_item(tx, NULL);
            if (first) got_on = (int)mr_num(first, "onoff", -1);
        } else if (*tx == '{') {
            got_on = (int)mr_num(tx, "onoff", -1);
        }
    }
    const char *lt = mr_val(digest, "light");
    if (lt) {
        d->is_light = 1;
        if (got_on < 0) got_on = (int)mr_num(lt, "onoff", -1);
        long lum = mr_num(lt, "luminance", -1);
        if (lum >= 1 && lum <= 100) d->luminance = (int)lum;
        long temp = mr_num(lt, "temperature", -1);
        if (temp >= 1 && temp <= 100) d->temperature = (int)temp;
        double rgb_d = -1;
        int has_rgb_val = mr_num_ok(lt, "rgb", &rgb_d) && rgb_d >= 0;
        if (has_rgb_val) {
            d->rgb = (int)rgb_d & 0xFFFFFF;
            d->hue_deg = rgb24_to_hue_deg(d->rgb);
            d->has_rgb = 1;
        }
        long cap = mr_num(lt, "capacity", -1);
        if (cap >= 0) {
            if (cap & 1) d->cmode = CMODE_COLOR;
            else if (cap & 2) d->cmode = CMODE_WHITE;
        } else if (temp >= 1 && temp <= 100) {
            d->cmode = CMODE_WHITE;
            d->has_temp = 1;
        } else if (has_rgb_val && d->rgb != 0) {
            d->cmode = CMODE_COLOR;
        }
    }
    if (got_on >= 0) d->on = got_on ? 1 : 0;
    d->known = 1;
    d->available = 1;
    d->fails = 0;
    d->key_error = 0;
    d->last_seen_ms = plg_mono_ms();
}

static void req_finish_if_done(int ridx) {
    cmd_req_t *r = &s_reqs[ridx];
    if (!r->used || r->remaining > 0) return;
    if (!r->ok && r->reason[0]) printf("[-] " ID ": device %s: %s: %s\n", r->hub_id, r->cmd_name, r->reason);
    send_reply(r->req_id, r->ok, r->ok ? NULL : (r->reason[0] ? r->reason : "Meross request failed"));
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

static int job_inflight_for_dev(int dev_idx, job_kind_t kind) {
    for (int i = 0; i < MAX_HTTP_JOBS; i++) {
        if (s_jobs[i].fd >= 0 && s_jobs[i].dev_idx == dev_idx && s_jobs[i].kind == kind) return 1;
    }
    return 0;
}

static int probes_inflight(void) {
    for (int i = 0; i < MAX_HTTP_JOBS; i++) {
        if (s_jobs[i].fd >= 0 && s_jobs[i].kind == JOB_PROBE) return 1;
    }
    return 0;
}

static void job_complete(http_job_t *j, int ok_io) {
    uint64_t now = plg_mono_ms();
    const char *body = NULL;
    int code = ok_io ? parse_http_response(j->resp, j->resp_len, &body) : -1;
    mr_dev_t *d = (j->dev_idx >= 0 && j->dev_idx < MAX_DEVICES && s_dev[j->dev_idx].used) ? &s_dev[j->dev_idx] : NULL;

    if (j->kind == JOB_PROBE) {
        if (code == 200 && body) {
            const char *hdr = mr_val(body, "header");
            char method[24];
            mr_str(hdr, "method", method, sizeof(method));
            const char *payload = mr_val(body, "payload");
            if (strcasecmp(method, "ERROR") == 0) {
                const char *err = mr_val(payload, "error");
                long ec = mr_num(err, "code", 0);
                if (ec == 5001) {
                    printf("[-] " ID ": probe %s sign error (5001)\n", j->ip);
                }
            } else if (payload) {
                const char *all = mr_val(payload, "all");
                const char *hw = mr_val(mr_val(all, "system"), "hardware");
                char hw_uuid[68], hw_type[32];
                mr_str(hw, "uuid", hw_uuid, sizeof(hw_uuid));
                mr_str(hw, "type", hw_type, sizeof(hw_type));
                if (is_safe_uuid(hw_uuid)) {
                    int idx = dev_ensure(hw_uuid);
                    if (idx >= 0) {
                        mr_dev_t *pd = &s_dev[idx];
                        snprintf(pd->ip, sizeof(pd->ip), "%s", j->ip);
                        if (hw_type[0]) snprintf(pd->dev_type, sizeof(pd->dev_type), "%s", hw_type);
                        update_dev_from_system_all(pd, payload);
                        auth_save();
                        mark_dirty();
                    }
                }
            }
        }
        job_close(j);
        return;
    }

    if (code == 200 && body) {
        const char *hdr = mr_val(body, "header");
        char method[24];
        mr_str(hdr, "method", method, sizeof(method));
        const char *payload = mr_val(body, "payload");
        if (strcasecmp(method, "ERROR") == 0) {
            const char *err = mr_val(payload, "error");
            long ec = mr_num(err, "code", 0);
            const char *msg = (ec == 5001) ? "Meross local key mismatch (code 5001)" : "Meross device returned an error";
            if (d) {
                if (ec == 5001) d->key_error = 1;
                d->available = 0;
                mark_dirty();
            }
            if (j->kind == JOB_CMD) req_record(j->req_idx, 0, msg);
            job_close(j);
            return;
        }
        if (j->kind == JOB_POLL && d && payload) {
            int old_on = d->on, old_lum = d->luminance, old_temp = d->temperature;
            int old_hue = d->hue_deg, old_avail = d->available, old_known = d->known;
            color_mode_t old_cm = d->cmode;
            update_dev_from_system_all(d, payload);
            if (!old_known || old_avail != d->available || old_on != d->on ||
                old_lum != d->luminance || old_temp != d->temperature ||
                old_hue != d->hue_deg || old_cm != d->cmode) {
                mark_dirty();
            }
        } else if (j->kind == JOB_CMD) {
            if (d) {
                if (j->is_power) d->on = j->val_on;
                if (j->is_bright) {
                    d->luminance = j->val_lum;
                    d->on = 1;
                }
                if (j->is_white) {
                    d->temperature = j->val_temp;
                    d->cmode = CMODE_WHITE;
                    d->on = 1;
                }
                if (j->is_color) {
                    d->rgb = j->val_rgb;
                    d->hue_deg = j->val_hue;
                    d->cmode = CMODE_COLOR;
                    d->on = 1;
                }
                d->available = 1;
                d->known = 1;
                d->fails = 0;
                d->burst_until_ms = now + POLL_BURST_FOR_MS;
                d->next_poll_ms = now + POLL_BURST_MS;
                mark_dirty();
            }
            req_record(j->req_idx, 1, NULL);
        }
    } else {
        if (d) {
            d->fails++;
            if (d->fails >= 2 && d->available) {
                d->available = 0;
                mark_dirty();
            }
            /* Trigger mDNS refresh so DHCP IP changes heal automatically */
            mdns_start(0);
        }
        if (j->kind == JOB_CMD) req_record(j->req_idx, 0, "could not reach Meross device on LAN");
    }
    job_close(j);
}

/* ---- Cloud one-time sign-in (ONLY via hub_fetch during setup/start_pair) ---- */

static void fetch_close(void) {
    if (s_fetch.fd >= 0) {
        close(s_fetch.fd);
        s_fetch.fd = -1;
    }
    if (s_fetch.pid > 0) {
        kill(s_fetch.pid, SIGTERM);
        int st = 0;
        if (waitpid(s_fetch.pid, &st, WNOHANG) == 0) {
            kill(s_fetch.pid, SIGKILL);
            while (waitpid(s_fetch.pid, &st, 0) < 0 && errno == EINTR) {}
        }
        s_fetch.pid = 0;
    }
    free(s_fetch.buf);
    s_fetch.buf = NULL;
    s_fetch.n = s_fetch.room = 0;
    char hf[128], df[128], sf[128];
    snprintf(hf, sizeof(hf), "%s/h", s_tmp);
    snprintf(df, sizeof(df), "%s/d", s_tmp);
    snprintf(sf, sizeof(sf), "%s/s", s_tmp);
    unlink(hf);
    unlink(df);
    unlink(sf);
}

static int valid_cloud_domain(const char *dom) {
    if (!dom || !dom[0]) return 0;
    if (strncmp(dom, "https://", 8) == 0) return 1;
#if ALLOW_INSECURE_CLOUD
    if (strncmp(dom, "http://", 7) == 0) return 1;
#endif
    return 0;
}

static int cloud_start_post(fetch_purpose_t purpose, const char *base_url, const char *path,
                            const char *params_b64, const char *bearer_token) {
    char url[320], nonce[33], ts_s[24], sign_in[1024], sign[33];
    char headers[512], body[1024];
    int64_t ts = epoch_ms();
    random_hex32(nonce);
    snprintf(ts_s, sizeof(ts_s), "%lld", (long long)ts);
    int slen = snprintf(sign_in, sizeof(sign_in), "%s%s%s%s", MEROSS_SALT, ts_s, nonce, params_b64);
    if (slen <= 0 || (size_t)slen >= sizeof(sign_in)) return -1;
    md5_hex(sign_in, (size_t)slen, sign);
    mr_zero(sign_in, sizeof(sign_in));

    /* Strip trailing slash from base_url */
    char clean_base[220];
    copy_str(clean_base, sizeof(clean_base), base_url);
    size_t bl = strlen(clean_base);
    while (bl && clean_base[bl - 1] == '/') clean_base[--bl] = '\0';
    int ulen = snprintf(url, sizeof(url), "%s%s", clean_base, path);
    if (ulen <= 0 || (size_t)ulen >= sizeof(url)) return -1;

    if (bearer_token && bearer_token[0]) {
        snprintf(headers, sizeof(headers),
                 "Content-Type: application/json\n"
                 "Authorization: Basic %s\n"
                 "User-Agent: Harmony-NG\n",
                 bearer_token);
    } else {
        snprintf(headers, sizeof(headers),
                 "Content-Type: application/json\n"
                 "User-Agent: Harmony-NG\n");
    }
    int n = snprintf(body, sizeof(body),
                     "{\"timestamp\":%lld,\"nonce\":\"%s\",\"params\":\"%s\",\"sign\":\"%s\"}",
                     (long long)ts, nonce, params_b64, sign);
    if (n <= 0 || (size_t)n >= sizeof(body)) {
        mr_zero(headers, sizeof(headers));
        return -1;
    }

    fetch_close();
    mkdir(s_tmp, 0700);
    char hf[128], df[128], sf[128];
    snprintf(hf, sizeof(hf), "%s/h", s_tmp);
    snprintf(df, sizeof(df), "%s/d", s_tmp);
    snprintf(sf, sizeof(sf), "%s/s", s_tmp);
    unlink(sf);
    if (plg_write_file(hf, headers, 0600) != 0) {
        mr_zero(headers, sizeof(headers));
        return -1;
    }
    mr_zero(headers, sizeof(headers));
    if (plg_write_file(df, body, 0600) != 0) {
        unlink(hf);
        mr_zero(body, sizeof(body));
        return -1;
    }
    mr_zero(body, sizeof(body));

    int p[2];
    if (pipe(p) != 0) {
        unlink(hf);
        unlink(df);
        return -1;
    }
    char *arg[24];
    int a = 0;
    arg[a++] = (char *)HUB_FETCH;
    arg[a++] = "--ca";
    arg[a++] = (char *)CA_CERT;
    arg[a++] = "--max";
    arg[a++] = "262143";
    arg[a++] = "--no-redirect";
    arg[a++] = "-o";
    arg[a++] = "-";
    arg[a++] = "-T";
    arg[a++] = (char *)FETCH_TIMEOUT_S;
    arg[a++] = "-X";
    arg[a++] = "POST";
    arg[a++] = "--header-file";
    arg[a++] = hf;
    arg[a++] = "--data-file";
    arg[a++] = df;
    arg[a++] = "--status-file";
    arg[a++] = sf;
    arg[a++] = url;
    arg[a] = NULL;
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
        unlink(df);
        return -1;
    }
    int rflags = fcntl(p[0], F_GETFL, 0);
    if (rflags >= 0) fcntl(p[0], F_SETFL, rflags | O_NONBLOCK);
    s_fetch.fd = p[0];
    s_fetch.pid = pid;
    s_fetch.purpose = purpose;
    s_fetch.flow = s_flow;
    s_fetch.started_ms = plg_mono_ms();
    snprintf(s_fetch.url, sizeof(s_fetch.url), "%s", clean_base);
    return 0;
}

static int cloud_start_signin(const char *domain) {
    char pw_md5[33], em_esc[320], req_json[512], params_b64[720];
    md5_hex(s_flow_password, strlen(s_flow_password), pw_md5);
    plg_json_escape(s_flow_email, em_esc, sizeof(em_esc));
    int n = snprintf(req_json, sizeof(req_json),
                     "{\"email\":\"%s\",\"password\":\"%s\",\"accountCountryCode\":\"US\",\"encryption\":1,\"agree\":0}",
                     em_esc, pw_md5);
    mr_zero(pw_md5, sizeof(pw_md5));
    mr_zero(em_esc, sizeof(em_esc));
    if (n <= 0 || (size_t)n >= sizeof(req_json)) return -1;
    plg_base64((const unsigned char *)req_json, (size_t)n, params_b64, sizeof(params_b64));
    mr_zero(req_json, sizeof(req_json));
    return cloud_start_post(F_SIGNIN, domain, "/v1/Auth/signIn", params_b64, NULL);
}

static void start_post_cloud_discovery(void) {
    /* Cloud email, password, and token are no longer needed — wipe them right now. */
    mr_zero(s_flow_email, sizeof(s_flow_email));
    mr_zero(s_flow_password, sizeof(s_flow_password));
    mr_zero(s_flow_token, sizeof(s_flow_token));
    if (s_flow_host[0]) {
        /* Also probe explicit host IP if user gave one */
        int slot = job_alloc();
        if (slot >= 0) {
            const char *k = s_flow_has_key ? s_flow_key : s_key;
            job_start(slot, JOB_PROBE, -1, -1, s_flow_host, k, "GET", "Appliance.System.All", "{}");
        }
    }
    mdns_start(1);
    if (!s_mdns_active) {
        flow_finish(1, NULL);
    }
}

static void fetch_finish(int http_code, const char *body, fetch_purpose_t purpose) {
    if (purpose == F_SIGNIN) {
        if (http_code != 200 || !body || !body[0]) {
            flow_finish(0, "Could not reach Meross cloud for one-time sign-in.");
            return;
        }
        long st = mr_num(body, "apiStatus", -1);
        const char *data = mr_val(body, "data");
        if (st == 1030 && !s_flow_redirected) {
            char redir[192];
            mr_str(data, "domain", redir, sizeof(redir));
            if (valid_cloud_domain(redir)) {
                s_flow_redirected = 1;
                snprintf(s_flow_domain, sizeof(s_flow_domain), "%s", redir);
                if (cloud_start_signin(s_flow_domain) == 0) return;
            }
            flow_finish(0, "Meross regional redirect failed.");
            return;
        }
        if (st != 0 || !data) {
            char info[96] = "", msg[180];
            mr_text(body, "info", info, sizeof(info));
            if (info[0]) {
                snprintf(msg, sizeof(msg), "Meross sign-in failed (status %ld: %s).", st, info);
            } else {
                snprintf(msg, sizeof(msg), "Meross sign-in failed (status %ld). Check your email and password.", st);
            }
            flow_finish(0, msg);
            return;
        }
        char key[128], tok[256], dom[192];
        mr_str(data, "key", key, sizeof(key));
        mr_str(data, "token", tok, sizeof(tok));
        mr_str(data, "domain", dom, sizeof(dom));
        if (!tok[0]) {
            mr_zero(key, sizeof(key));
            flow_finish(0, "Meross sign-in response omitted auth token.");
            return;
        }
        snprintf(s_flow_key, sizeof(s_flow_key), "%s", key);
        s_flow_has_key = 1;
        snprintf(s_flow_token, sizeof(s_flow_token), "%s", tok);
        if (valid_cloud_domain(dom)) snprintf(s_flow_domain, sizeof(s_flow_domain), "%s", dom);
        mr_zero(key, sizeof(key));
        mr_zero(tok, sizeof(tok));
        /* Password is no longer needed as soon as sign-in succeeds */
        mr_zero(s_flow_email, sizeof(s_flow_email));
        mr_zero(s_flow_password, sizeof(s_flow_password));
        /* Fetch device list immediately with Basic token */
        if (cloud_start_post(F_DEVLIST, s_flow_domain, "/v1/Device/devList", "e30=", s_flow_token) != 0) {
            flow_finish(0, "Could not start Meross device list fetch.");
        }
        return;
    }

    if (purpose == F_DEVLIST) {
        mr_zero(s_flow_token, sizeof(s_flow_token));
        if (http_code != 200 || !body || !body[0]) {
            flow_finish(0, "Could not fetch Meross device list.");
            return;
        }
        long st = mr_num(body, "apiStatus", -1);
        if (st != 0) {
            char msg[128];
            snprintf(msg, sizeof(msg), "Meross device list failed (status %ld).", st);
            flow_finish(0, msg);
            return;
        }
        /* Persist ONLY the shared local signing key + UUID catalog */
        snprintf(s_key, sizeof(s_key), "%s", s_flow_key);
        s_has_key = 1;
        const char *arr = mr_val(body, "data");
        int found = 0;
        for (const char *o = mr_item(arr, NULL); o; o = mr_item(arr, o)) {
            char uuid[68], name[64], dtype[32];
            mr_str(o, "uuid", uuid, sizeof(uuid));
            mr_text(o, "devName", name, sizeof(name));
            mr_str(o, "deviceType", dtype, sizeof(dtype));
            if (!is_safe_uuid(uuid)) continue;
            if (!is_controllable_type(dtype)) continue;
            int idx = dev_ensure(uuid);
            if (idx < 0) continue;
            mr_dev_t *d = &s_dev[idx];
            d->in_catalog = 1;
            if (name[0]) snprintf(d->name, sizeof(d->name), "%s", name);
            if (dtype[0]) snprintf(d->dev_type, sizeof(d->dev_type), "%s", dtype);
            int il = 0, hr = 0, ht = 0;
            classify_type(dtype, &il, &hr, &ht);
            d->is_light = il;
            d->has_rgb = hr;
            d->has_temp = ht;
            int ch = 0;
            const char *chs = mr_val(o, "channels");
            for (const char *c = mr_item(chs, NULL); c; c = mr_item(chs, c)) ch++;
            d->channels = ch > 0 ? ch : 1;
            found++;
        }
        s_flow_cloud_count = found;
        auth_save();
        printf("[+] " ID ": saved local key and %d controllable device(s) (credentials discarded)\n", found);
        start_post_cloud_discovery();
    }
}

static void fetch_read(void) {
    if (s_fetch.fd < 0) return;
    char tmp[4096];
    for (;;) {
        ssize_t r = read(s_fetch.fd, tmp, sizeof(tmp));
        if (r < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            break;
        }
        if (r == 0) break;
        if (s_fetch.n + (size_t)r + 1 > s_fetch.room) {
            size_t nr = s_fetch.room ? s_fetch.room * 2 : 8192;
            while (nr < s_fetch.n + (size_t)r + 1) nr *= 2;
            if (nr > MAX_CLOUD_BODY + 1) nr = MAX_CLOUD_BODY + 1;
            if (s_fetch.n + 1 >= nr) continue;
            char *nb = realloc(s_fetch.buf, nr);
            if (!nb) break;
            s_fetch.buf = nb;
            s_fetch.room = nr;
        }
        size_t take = (size_t)r;
        if (s_fetch.n + take + 1 > s_fetch.room) take = s_fetch.room - s_fetch.n - 1;
        memcpy(s_fetch.buf + s_fetch.n, tmp, take);
        s_fetch.n += take;
        s_fetch.buf[s_fetch.n] = '\0';
    }
    int st = 0;
    if (s_fetch.pid > 0) {
        while (waitpid(s_fetch.pid, &st, 0) < 0 && errno == EINTR) {}
        s_fetch.pid = 0;
    }
    int code = 0;
    char sf[128], sbuf[256];
    snprintf(sf, sizeof(sf), "%s/s", s_tmp);
    if (plg_read_file(sf, sbuf, sizeof(sbuf)) > 0) {
        const char *p = strstr(sbuf, "status=");
        code = p ? atoi(p + 7) : atoi(sbuf);
        const char *e = strstr(sbuf, "error=");
        if (code / 100 == 2 && e && e[6] && e[6] != '\n' && e[6] != '\r') code = 0;
    }
    fetch_purpose_t purpose = s_fetch.purpose;
    char *body = s_fetch.buf;
    s_fetch.buf = NULL;
    s_fetch.n = s_fetch.room = 0;
    fetch_close();
    fetch_finish(code, body ? body : "", purpose);
    if (body) {
        mr_zero(body, strlen(body));
        free(body);
    }
}

/* ---- Hub inventory parsing ---- */

static void parse_targets(hub_dev_t *hd, const char *raw) {
    hd->n_targets = 0;
    hd->use_host_target = 0;
    if (!raw || !raw[0]) return;
    char copy[480];
    snprintf(copy, sizeof(copy), "%s", raw);
    char *p = copy;
    while (*p && hd->n_targets < MAX_TARGETS) {
        while (*p == ' ' || *p == ',' || *p == ';') p++;
        if (!*p) break;
        char *start = p;
        while (*p && *p != ',' && *p != ';') p++;
        if (*p) *p++ = '\0';
        trim_ws(start);
        if (is_safe_uuid(start)) {
            copy_str(hd->targets[hd->n_targets++], sizeof(hd->targets[0]), start);
            dev_ensure(start);
        }
    }
}

static int hub_find(const char *id) {
    if (!id || !id[0]) return -1;
    for (int i = 0; i < MAX_HUB_DEVS; i++) {
        if (s_hdev[i].used && strcmp(s_hdev[i].id, id) == 0) return i;
    }
    return -1;
}

static hub_dev_t *hub_ensure(const char *id) {
    int idx = hub_find(id);
    if (idx >= 0) return &s_hdev[idx];
    for (int i = 0; i < MAX_HUB_DEVS; i++) {
        if (!s_hdev[i].used) {
            memset(&s_hdev[i], 0, sizeof(s_hdev[i]));
            s_hdev[i].used = 1;
            snprintf(s_hdev[i].id, sizeof(s_hdev[i].id), "%s", id);
            s_hdev[i].step = 5;
            s_hdev[i].last_lum = 100;
            s_hdev[i].last_temp = 50;
            s_hdev[i].last_cmode = CMODE_WHITE;
            return &s_hdev[i];
        }
    }
    return NULL;
}

static void on_inv_device(const char *dev, const char *cfg) {
    char p1[32], p2[32], p3[40], id[64], name[64], raw_ids[480], host[64], key[128], ss[32];
    plg_json_str(dev, "plugin", p1, sizeof(p1));
    plg_json_str(dev, "pluginId", p2, sizeof(p2));
    plg_json_str(dev, "type", p3, sizeof(p3));
    int is_ours = (strcmp(p1, ID) == 0 || strcmp(p2, ID) == 0 || strcmp(p3, "plugin:" ID) == 0);
    if (!is_ours) return;
    plg_json_str(dev, "id", id, sizeof(id));
    if (!id[0]) return;
    hub_dev_t *hd = hub_ensure(id);
    if (!hd) return;
    hd->seen = 1;
    s_inv_seen_bits[hd - s_hdev] = 1;
    plg_json_str(dev, "name", name, sizeof(name));
    if (name[0]) snprintf(hd->name, sizeof(hd->name), "%s", name);
    plg_json_str(dev, "stateSource", ss, sizeof(ss));
    int rep = (strcmp(ss, "plugin") == 0);
    if (rep != hd->report) mark_dirty();
    hd->report = rep;
    /* inv_char() strips outer braces from both dev and cfg, so use plg_json_* here */
    plg_json_str(cfg, "device_id", raw_ids, sizeof(raw_ids));
    plg_json_str(cfg, "host", host, sizeof(host));
    if (!host[0]) plg_json_str(cfg, "ip_address", host, sizeof(host));
    trim_ws(host);
    if (strcmp(raw_ids, hd->raw_ids) != 0) {
        snprintf(hd->raw_ids, sizeof(hd->raw_ids), "%s", raw_ids);
        parse_targets(hd, raw_ids);
        mark_dirty();
    }
    if (strcmp(host, hd->host) != 0) {
        snprintf(hd->host, sizeof(hd->host), "%s", host);
        mark_dirty();
    }
    if (strstr(cfg, "\"key\":") != NULL) {
        plg_json_str(cfg, "key", key, sizeof(key));
        trim_ws(key);
        snprintf(hd->key, sizeof(hd->key), "%s", key);
        hd->has_cfg_key = 1;
        mr_zero(key, sizeof(key));
    }
    long st = plg_json_int(cfg, "brightness_step", 5);
    hd->step = (st >= 1 && st <= 50) ? (int)st : 5;
    /* If host is supplied directly, attach it to target device(s) */
    if (hd->host[0]) {
        if (hd->n_targets == 1) {
            int tidx = dev_ensure(hd->targets[0]);
            if (tidx >= 0 && !s_dev[tidx].ip[0]) {
                copy_str(s_dev[tidx].ip, sizeof(s_dev[tidx].ip), hd->host);
            }
        } else if (hd->n_targets == 0) {
            hd->use_host_target = 1;
            int tidx = dev_find_by_ip(hd->host);
            if (tidx < 0) {
                char synth[68];
                snprintf(synth, sizeof(synth), "ip-%s", hd->host);
                for (char *p = synth; *p; p++) if (*p == '.') *p = '_';
                tidx = dev_ensure(synth);
                if (tidx >= 0) copy_str(s_dev[tidx].ip, sizeof(s_dev[tidx].ip), hd->host);
            }
        }
    }
}

static void inv_finish(void) {
    s_listed = 1;
    for (int i = 0; i < MAX_HUB_DEVS; i++) {
        if (s_hdev[i].used && !s_inv_seen_bits[i]) {
            mr_zero(s_hdev[i].key, sizeof(s_hdev[i].key));
            s_hdev[i].used = 0;
            mark_dirty();
        }
        s_inv_seen_bits[i] = 0;
    }
}

/* ---- State reporting ---- */

static int report_states(void) {
    static char all[3600];
    size_t n = 1;
    if (!s_session) {
        s_session = (uint64_t)epoch_ms();
    }
    strcpy(all, "[");
    for (int i = 0; i < MAX_HUB_DEVS; i++) {
        hub_dev_t *hd = &s_hdev[i];
        if (!hd->used || !hd->report) continue;
        int n_known = 0, n_avail = 0, n_on = 0, n_light = 0;
        int lum_sum = 0, lum_cnt = 0;
        int temp_sum = 0, temp_cnt = 0;
        int hue_val = -1;
        color_mode_t cm = CMODE_WHITE;
        int cm_set = 0;

        if (hd->n_targets > 0) {
            for (int t = 0; t < hd->n_targets; t++) {
                int tidx = dev_find(hd->targets[t]);
                if (tidx < 0) continue;
                mr_dev_t *d = &s_dev[tidx];
                if (!d->known) continue;
                n_known++;
                if (d->available) n_avail++;
                if (d->available && d->on) n_on++;
                if (d->is_light) {
                    n_light++;
                    if (d->available && d->on) {
                        lum_sum += d->luminance;
                        lum_cnt++;
                    }
                    if (!cm_set && d->available) {
                        cm = d->cmode;
                        cm_set = 1;
                        if (d->cmode == CMODE_COLOR) hue_val = d->hue_deg;
                    }
                    if (d->cmode == CMODE_WHITE && d->available) {
                        temp_sum += d->temperature;
                        temp_cnt++;
                    }
                }
            }
        } else if (hd->host[0]) {
            int tidx = dev_find_by_ip(hd->host);
            if (tidx >= 0 && s_dev[tidx].known) {
                mr_dev_t *d = &s_dev[tidx];
                n_known = 1;
                n_avail = d->available;
                n_on = (d->available && d->on);
                n_light = d->is_light;
                if (n_light && n_on) { lum_sum = d->luminance; lum_cnt = 1; }
                cm = d->cmode;
                if (cm == CMODE_COLOR) hue_val = d->hue_deg;
                else { temp_sum = d->temperature; temp_cnt = 1; }
            }
        }

        if (!n_known) continue;
        char eid[140], one[320];
        plg_json_escape(hd->id, eid, sizeof(eid));
        int avail = (n_avail > 0);
        int on = (avail && n_on > 0);
        int k = 0;
        if (n_light > 0) {
            int pct = on ? (lum_cnt > 0 ? (lum_sum + lum_cnt / 2) / lum_cnt : 100) : 0;
            char ct_s[16] = "null", hue_s[16] = "null";
            if (avail && on) {
                if (cm == CMODE_COLOR && hue_val >= 0) {
                    int h1000 = (int)((hue_val * 1000.0) / 360.0 + 0.5);
                    if (h1000 > 1000) h1000 = 1000;
                    snprintf(hue_s, sizeof(hue_s), "%d.%03d", h1000 / 1000, h1000 % 1000);
                } else if (temp_cnt > 0) {
                    int avg_t = (temp_sum + temp_cnt / 2) / temp_cnt;
                    int t1000 = mr_temp_to_norm1000(avg_t);
                    snprintf(ct_s, sizeof(ct_s), "%d.%03d", t1000 / 1000, t1000 % 1000);
                }
            }
            k = snprintf(one, sizeof(one),
                         "%s{\"device\":\"%s\",\"available\":%s,\"power\":\"%s\","
                         "\"level\":%d.%02d,\"color_temp\":%s,\"hue\":%s}",
                         n > 1 ? "," : "", eid, avail ? "true" : "false",
                         !avail ? "unknown" : on ? "on" : "off",
                         pct / 100, pct % 100, ct_s, hue_s);
        } else {
            k = snprintf(one, sizeof(one),
                         "%s{\"device\":\"%s\",\"available\":%s,\"power\":\"%s\"}",
                         n > 1 ? "," : "", eid, avail ? "true" : "false",
                         !avail ? "unknown" : on ? "on" : "off");
        }
        if (k <= 0 || n + (size_t)k + 2 > sizeof(all)) break;
        memcpy(all + n, one, (size_t)k + 1);
        n += (size_t)k;
    }
    if (n == 1) return 0;
    strcpy(all + n, "]");
    return plg_state_send(s_sock, ID, s_session, ++s_seq, all);
}

/* ---- Polling scheduler ---- */

static void poll_tick(uint64_t now) {
    for (int i = 0; i < MAX_HUB_DEVS; i++) {
        hub_dev_t *hd = &s_hdev[i];
        if (!hd->used || !hd->report) continue;
        if (hd->n_targets > 0) {
            for (int t = 0; t < hd->n_targets; t++) {
                int tidx = dev_ensure(hd->targets[t]);
                if (tidx < 0) continue;
                mr_dev_t *d = &s_dev[tidx];
                if (!d->ip[0]) {
                    mdns_start(0);
                    continue;
                }
                if (d->burst_until_ms && now >= d->burst_until_ms) d->burst_until_ms = 0;
                uint64_t interval = d->burst_until_ms ? POLL_BURST_MS : POLL_ACTIVE_MS;
                if (d->next_poll_ms && now < d->next_poll_ms) {
                    due(d->next_poll_ms);
                    continue;
                }
                if (job_inflight_for_dev(tidx, JOB_POLL)) continue;
                int slot = job_alloc();
                if (slot < 0) return;
                const char *k = "";
                get_key_for_dev(hd, d, &k);
                d->next_poll_ms = now + interval;
                job_start(slot, JOB_POLL, tidx, -1, d->ip, k, "GET", "Appliance.System.All", "{}");
                due(d->next_poll_ms);
            }
        } else if (hd->host[0]) {
            int tidx = dev_find_by_ip(hd->host);
            if (tidx < 0) continue;
            mr_dev_t *d = &s_dev[tidx];
            if (d->burst_until_ms && now >= d->burst_until_ms) d->burst_until_ms = 0;
            uint64_t interval = d->burst_until_ms ? POLL_BURST_MS : POLL_ACTIVE_MS;
            if (d->next_poll_ms && now < d->next_poll_ms) {
                due(d->next_poll_ms);
                continue;
            }
            if (job_inflight_for_dev(tidx, JOB_POLL)) continue;
            int slot = job_alloc();
            if (slot < 0) return;
            const char *k = "";
            get_key_for_dev(hd, d, &k);
            d->next_poll_ms = now + interval;
            job_start(slot, JOB_POLL, tidx, -1, d->ip, k, "GET", "Appliance.System.All", "{}");
            due(d->next_poll_ms);
        }
    }
}

/* ---- Command execution ---- */

static int req_alloc(const char *req_id, const char *hub_id, const char *cmd_name, int count) {
    for (int i = 0; i < MAX_REQS; i++) {
        if (!s_reqs[i].used) {
            memset(&s_reqs[i], 0, sizeof(s_reqs[i]));
            s_reqs[i].used = 1;
            copy_str(s_reqs[i].req_id, sizeof(s_reqs[i].req_id), req_id);
            copy_str(s_reqs[i].hub_id, sizeof(s_reqs[i].hub_id), hub_id);
            copy_str(s_reqs[i].cmd_name, sizeof(s_reqs[i].cmd_name), cmd_name);
            s_reqs[i].remaining = count;
            s_reqs[i].ok = 1;
            s_reqs[i].deadline_ms = plg_mono_ms() + REPLY_MS;
            return i;
        }
    }
    return -1;
}

static int current_group_on(const hub_dev_t *hd) {
    for (int t = 0; t < hd->n_targets; t++) {
        int tidx = dev_find(hd->targets[t]);
        if (tidx >= 0 && s_dev[tidx].known && s_dev[tidx].on) return 1;
    }
    if (hd->n_targets == 0 && hd->host[0]) {
        int tidx = dev_find_by_ip(hd->host);
        if (tidx >= 0 && s_dev[tidx].known) return s_dev[tidx].on;
    }
    return hd->last_on;
}

static int current_group_lum(const hub_dev_t *hd) {
    int sum = 0, cnt = 0;
    for (int t = 0; t < hd->n_targets; t++) {
        int tidx = dev_find(hd->targets[t]);
        if (tidx >= 0 && s_dev[tidx].known && s_dev[tidx].is_light) {
            sum += s_dev[tidx].on ? s_dev[tidx].luminance : 0;
            cnt++;
        }
    }
    if (cnt > 0) return (sum + cnt / 2) / cnt;
    if (hd->n_targets == 0 && hd->host[0]) {
        int tidx = dev_find_by_ip(hd->host);
        if (tidx >= 0 && s_dev[tidx].known) return s_dev[tidx].on ? s_dev[tidx].luminance : 0;
    }
    return hd->last_known ? (hd->last_on ? hd->last_lum : 0) : 0;
}

static int current_group_last_lum(const hub_dev_t *hd) {
    for (int t = 0; t < hd->n_targets; t++) {
        int tidx = dev_find(hd->targets[t]);
        if (tidx >= 0 && s_dev[tidx].known && s_dev[tidx].is_light && s_dev[tidx].luminance >= 1) {
            return s_dev[tidx].luminance;
        }
    }
    return hd->last_lum >= 1 ? hd->last_lum : 100;
}

static void handle_command(const char *buf, const plg_msg_t *m) {
    const char *cfg = mr_val(buf, "config");
    char email[160] = "", password[160] = "", key[128] = "", raw_ids[480] = "", host[64] = "";
    mr_str(cfg, "email", email, sizeof(email));
    mr_str(cfg, "password", password, sizeof(password));
    const char *kv = mr_val(cfg, "key");
    int has_cfg_key = (kv != NULL);
    if (has_cfg_key) mr_str(cfg, "key", key, sizeof(key));
    mr_str(cfg, "device_id", raw_ids, sizeof(raw_ids));
    mr_str(cfg, "host", host, sizeof(host));
    if (!host[0]) mr_str(cfg, "ip_address", host, sizeof(host));
    trim_ws(email);
    trim_ws(key);
    trim_ws(host);

    if (strcmp(m->action, "start_pair") == 0) {
        if (s_flow != FLOW_NONE) {
            mr_zero(email, sizeof(email));
            mr_zero(password, sizeof(password));
            mr_zero(key, sizeof(key));
            pair_write_status(0, "Another Meross setup or discovery is still running.", "", "");
            return;
        }
        flow_clear();
        s_flow = FLOW_PAIR;
        s_flow_until = plg_mono_ms() + PAIR_MS;
        snprintf(s_flow_host, sizeof(s_flow_host), "%s", host);
        if (email[0] && password[0]) {
            snprintf(s_flow_email, sizeof(s_flow_email), "%s", email);
            snprintf(s_flow_password, sizeof(s_flow_password), "%s", password);
            snprintf(s_flow_domain, sizeof(s_flow_domain), "%s", CLOUD_API);
            mr_zero(email, sizeof(email));
            mr_zero(password, sizeof(password));
            mr_zero(key, sizeof(key));
            if (cloud_start_signin(s_flow_domain) != 0) {
                flow_finish(0, "Could not start hub_fetch for Meross sign-in.");
            }
            return;
        }
        mr_zero(email, sizeof(email));
        mr_zero(password, sizeof(password));
        if (has_cfg_key) {
            snprintf(s_flow_key, sizeof(s_flow_key), "%s", key);
            s_flow_has_key = 1;
            snprintf(s_key, sizeof(s_key), "%s", key);
            s_has_key = 1;
            auth_save();
        }
        mr_zero(key, sizeof(key));
        if (!s_flow_has_key && !s_has_key && !host[0]) {
            flow_finish(0, "Enter your Meross email and password once above (or paste your Local Key) and tap Choose Meross devices.");
            return;
        }
        if (host[0]) {
            int slot = job_alloc();
            if (slot >= 0) {
                const char *k = s_flow_has_key ? s_flow_key : s_key;
                job_start(slot, JOB_PROBE, -1, -1, host, k, "GET", "Appliance.System.All", "{}");
            }
        }
        mdns_start(1);
        if (!s_mdns_active) flow_finish(1, NULL);
        return;
    }
    if (strcmp(m->action, "finish_pair") == 0) {
        mr_zero(email, sizeof(email));
        mr_zero(password, sizeof(password));
        mr_zero(key, sizeof(key));
        return;
    }
    mr_zero(email, sizeof(email));
    mr_zero(password, sizeof(password));

    const char *cmd = m->command;
    if (m->is_release) {
        mr_zero(key, sizeof(key));
        send_reply(m->id, 1, NULL);
        return;
    }
    if (m->stale) {
        mr_zero(key, sizeof(key));
        send_reply(m->id, 0, "repeat waited too long");
        return;
    }
    int is_step = plg_streq(cmd, "BrightnessUp") || plg_streq(cmd, "BrightnessDown");
    if (m->is_repeat && !is_step) {
        mr_zero(key, sizeof(key));
        send_reply(m->id, 1, NULL);
        return;
    }

    int hidx = hub_find(m->device_id);
    hub_dev_t tmp, *hd = NULL;
    if (hidx >= 0) {
        hd = &s_hdev[hidx];
    } else {
        memset(&tmp, 0, sizeof(tmp));
        snprintf(tmp.id, sizeof(tmp.id), "%s", m->device_id);
        tmp.step = 5;
        tmp.last_lum = 100;
        tmp.last_temp = 50;
        hd = &tmp;
    }
    if (has_cfg_key) {
        snprintf(hd->key, sizeof(hd->key), "%s", key);
        hd->has_cfg_key = 1;
    }
    mr_zero(key, sizeof(key));
    if (raw_ids[0] && strcmp(raw_ids, hd->raw_ids) != 0) {
        snprintf(hd->raw_ids, sizeof(hd->raw_ids), "%s", raw_ids);
        parse_targets(hd, raw_ids);
    }
    if (host[0] && strcmp(host, hd->host) != 0) {
        snprintf(hd->host, sizeof(hd->host), "%s", host);
    }
    if (hidx < 0) {
        long st = mr_num(cfg, "brightness_step", 5);
        hd->step = (st >= 1 && st <= 50) ? (int)st : 5;
    }

    /* Build target list */
    int target_idxs[MAX_TARGETS];
    int n_t = 0;
    if (hd->n_targets > 0) {
        for (int i = 0; i < hd->n_targets; i++) {
            int tidx = dev_ensure(hd->targets[i]);
            if (tidx >= 0) {
                if (hd->n_targets == 1 && hd->host[0] && !s_dev[tidx].ip[0]) {
                    copy_str(s_dev[tidx].ip, sizeof(s_dev[tidx].ip), hd->host);
                }
                target_idxs[n_t++] = tidx;
            }
        }
    } else if (hd->host[0]) {
        int tidx = dev_find_by_ip(hd->host);
        if (tidx < 0) {
            char synth[68];
            snprintf(synth, sizeof(synth), "ip-%s", hd->host);
            for (char *p = synth; *p; p++) if (*p == '.') *p = '_';
            tidx = dev_ensure(synth);
            if (tidx >= 0) copy_str(s_dev[tidx].ip, sizeof(s_dev[tidx].ip), hd->host);
        }
        if (tidx >= 0) target_idxs[n_t++] = tidx;
    }

    if (n_t == 0) {
        send_reply(m->id, 0, "Choose Meross device(s) or enter a manual IP address");
        return;
    }

    if (plg_streq(cmd, "Refresh")) {
        uint64_t now = plg_mono_ms();
        for (int i = 0; i < n_t; i++) {
            s_dev[target_idxs[i]].next_poll_ms = now;
        }
        send_reply(m->id, 1, NULL);
        return;
    }

    const char *ns = NULL;
    char payload[256];
    int is_power = 0, is_bright = 0, is_white = 0, is_color = 0;
    int val_on = 0, val_lum = 100, val_temp = 50, val_rgb = 0xFFFFFF, val_hue = 0;
    int ensure_toggle_on = 0;

    if (plg_streq(cmd, "PowerOn")) {
        ns = "Appliance.Control.ToggleX";
        is_power = 1; val_on = 1;
        snprintf(payload, sizeof(payload), "{\"togglex\":{\"channel\":0,\"onoff\":1}}");
    } else if (plg_streq(cmd, "PowerOff")) {
        ns = "Appliance.Control.ToggleX";
        is_power = 1; val_on = 0;
        snprintf(payload, sizeof(payload), "{\"togglex\":{\"channel\":0,\"onoff\":0}}");
    } else if (plg_streq(cmd, "PowerToggle")) {
        ns = "Appliance.Control.ToggleX";
        is_power = 1; val_on = current_group_on(hd) ? 0 : 1;
        snprintf(payload, sizeof(payload), "{\"togglex\":{\"channel\":0,\"onoff\":%d}}", val_on);
    } else if (plg_streq(cmd, "Brightness")) {
        double v = -1;
        if (!mr_num_ok(buf, "value", &v) || v < 0 || v > 100) {
            send_reply(m->id, 0, "Brightness needs a value from 0 to 100");
            return;
        }
        int pct = (int)(v + 0.5);
        if (pct <= 0) {
            ns = "Appliance.Control.ToggleX";
            is_power = 1; val_on = 0;
            snprintf(payload, sizeof(payload), "{\"togglex\":{\"channel\":0,\"onoff\":0}}");
        } else {
            ns = "Appliance.Control.Light";
            is_bright = 1; val_lum = pct; val_on = 1;
            ensure_toggle_on = !current_group_on(hd);
            snprintf(payload, sizeof(payload),
                     "{\"light\":{\"channel\":0,\"luminance\":%d,\"capacity\":4,\"onoff\":1}}", pct);
        }
    } else if (is_step) {
        int cur = current_group_lum(hd);
        int next = plg_streq(cmd, "BrightnessUp") ? (cur + hd->step) : (cur - hd->step);
        if (next > 100) next = 100;
        if (next < 0) next = 0;
        if (next == 0) {
            ns = "Appliance.Control.ToggleX";
            is_power = 1; val_on = 0;
            snprintf(payload, sizeof(payload), "{\"togglex\":{\"channel\":0,\"onoff\":0}}");
        } else {
            ns = "Appliance.Control.Light";
            is_bright = 1; val_lum = next; val_on = 1;
            ensure_toggle_on = !current_group_on(hd);
            snprintf(payload, sizeof(payload),
                     "{\"light\":{\"channel\":0,\"luminance\":%d,\"capacity\":4,\"onoff\":1}}", next);
        }
    } else if (plg_streq(cmd, "White")) {
        double v = -1;
        if (!mr_num_ok(buf, "value", &v) || v < 0) {
            send_reply(m->id, 0, "White needs a value from 2700 to 6500 kelvin");
            return;
        }
        int temp;
        if (v <= 100.0) {
            temp = (int)(v + 0.5);
            if (temp < 1) temp = 1;
            if (temp > 100) temp = 100;
        } else {
            temp = kelvin_to_mr_temp((int)(v + 0.5));
        }
        val_lum = current_group_last_lum(hd);
        ns = "Appliance.Control.Light";
        is_white = 1; val_temp = temp; val_on = 1;
        ensure_toggle_on = !current_group_on(hd);
        snprintf(payload, sizeof(payload),
                 "{\"light\":{\"channel\":0,\"temperature\":%d,\"luminance\":%d,\"capacity\":6,\"onoff\":1}}",
                 temp, val_lum);
    } else if (plg_streq(cmd, "Color")) {
        double v = -1;
        if (!mr_num_ok(buf, "value", &v) || v < 0 || v > 360) {
            send_reply(m->id, 0, "Color needs a value from 0 to 360 degrees");
            return;
        }
        int hue = ((int)(v + 0.5)) % 360;
        int rgb = hue_to_rgb24(hue);
        val_lum = current_group_last_lum(hd);
        ns = "Appliance.Control.Light";
        is_color = 1; val_hue = hue; val_rgb = rgb; val_on = 1;
        ensure_toggle_on = !current_group_on(hd);
        snprintf(payload, sizeof(payload),
                 "{\"light\":{\"channel\":0,\"rgb\":%d,\"luminance\":%d,\"capacity\":5,\"onoff\":1}}",
                 rgb, val_lum);
    } else {
        send_reply(m->id, 0, "the plugin has no such command");
        return;
    }

    int extra_jobs = ensure_toggle_on ? n_t : 0;
    int ridx = req_alloc(m->id, hd->id, cmd, n_t + extra_jobs);
    if (ridx < 0) {
        send_reply(m->id, 0, "too many commands in flight");
        return;
    }
    hd->cmd_inflight++;
    if (is_power) { hd->last_on = val_on; hd->last_known = 1; }
    if (is_bright) { hd->last_on = 1; hd->last_lum = val_lum; hd->last_known = 1; }
    if (is_white) { hd->last_on = 1; hd->last_temp = val_temp; hd->last_cmode = CMODE_WHITE; hd->last_known = 1; }
    if (is_color) { hd->last_on = 1; hd->last_hue = val_hue; hd->last_cmode = CMODE_COLOR; hd->last_known = 1; }

    for (int i = 0; i < n_t; i++) {
        mr_dev_t *d = &s_dev[target_idxs[i]];
        if (!d->ip[0]) {
            mdns_start(0);
            req_record(ridx, 0, "Meross device IP not discovered yet");
            if (ensure_toggle_on) req_record(ridx, 0, "Meross device IP not discovered yet");
            continue;
        }
        const char *ukey = "";
        get_key_for_dev(hd, d, &ukey);
        int is_plug = (d->known && !d->is_light) || (!d->known && strncasecmp(d->dev_type, "mss", 3) == 0);
        const char *use_ns = ns;
        const char *use_payload = payload;
        char plug_payload[64];
        if (is_plug && is_bright) {
            use_ns = "Appliance.Control.ToggleX";
            snprintf(plug_payload, sizeof(plug_payload), "{\"togglex\":{\"channel\":0,\"onoff\":1}}");
            use_payload = plug_payload;
        }
        int slot = job_alloc();
        if (slot < 0 || job_start(slot, JOB_CMD, target_idxs[i], ridx, d->ip, ukey, "SET", use_ns, use_payload) != 0) {
            req_record(ridx, 0, "could not send command to Meross device");
        } else {
            http_job_t *j = &s_jobs[slot];
            j->is_power = is_power || (is_plug && is_bright);
            j->is_bright = is_bright && !is_plug;
            j->is_white = is_white;
            j->is_color = is_color;
            j->val_on = val_on;
            j->val_lum = val_lum;
            j->val_temp = val_temp;
            j->val_rgb = val_rgb;
            j->val_hue = val_hue;
        }
        if (ensure_toggle_on) {
            int tslot = job_alloc();
            if (tslot < 0 || job_start(tslot, JOB_CMD, target_idxs[i], ridx, d->ip, ukey,
                                       "SET", "Appliance.Control.ToggleX",
                                       "{\"togglex\":{\"channel\":0,\"onoff\":1}}") != 0) {
                req_record(ridx, 0, "could not send power-on to Meross device");
            } else {
                s_jobs[tslot].is_power = 1;
                s_jobs[tslot].val_on = 1;
            }
        }
    }
}

/* ---- Setup RPC ---- */

static void handle_setup(const char *buf, const plg_msg_t *m) {
    char req_id[64];
    mr_str(buf, "request_id", req_id, sizeof(req_id));
    if (!req_id[0]) return;
    if (strcmp(m->action, "status") == 0) {
        int cnt = 0;
        for (int i = 0; i < MAX_DEVICES; i++) {
            if (s_dev[i].used && is_controllable_type(s_dev[i].dev_type)) cnt++;
        }
        char data[320];
        if (s_has_key) {
            snprintf(data, sizeof(data),
                     "{\"message\":\"Local key saved (%d controllable device%s cached). Runtime control is 100%% local LAN. Click Refresh Local Devices to rescan, or sign in again to refresh your account.\"}",
                     cnt, cnt == 1 ? "" : "s");
        } else {
            snprintf(data, sizeof(data),
                     "{\"message\":\"Not configured yet. Enter your Meross email and password once to fetch your local signing key (your password is never saved), or paste a Local Key directly for offline use.\"}");
        }
        send_setup_reply(req_id, 1, NULL, data);
        return;
    }
    if (strcmp(m->action, "connect") != 0 && strcmp(m->action, "discover") != 0) {
        send_setup_reply(req_id, 0, "Unsupported setup action", NULL);
        return;
    }
    if (s_flow != FLOW_NONE) {
        send_setup_reply(req_id, 0, "Another Meross setup or discovery is still running", NULL);
        return;
    }
    const char *params = mr_val(buf, "params");
    char email[160] = "", password[160] = "", key[128] = "";
    mr_str(params, "email", email, sizeof(email));
    mr_str(params, "password", password, sizeof(password));
    const char *kv = mr_val(params, "key");
    int has_key_param = (kv != NULL);
    if (has_key_param) mr_str(params, "key", key, sizeof(key));
    trim_ws(email);
    trim_ws(key);

    flow_clear();
    s_flow = FLOW_SETUP;
    s_flow_until = plg_mono_ms() + SETUP_MS;
    snprintf(s_flow_req_id, sizeof(s_flow_req_id), "%s", req_id);

    if (strcmp(m->action, "connect") == 0 && email[0] && password[0]) {
        snprintf(s_flow_email, sizeof(s_flow_email), "%s", email);
        snprintf(s_flow_password, sizeof(s_flow_password), "%s", password);
        snprintf(s_flow_domain, sizeof(s_flow_domain), "%s", CLOUD_API);
        s_flow_clear_fields = 1;
        mr_zero(email, sizeof(email));
        mr_zero(password, sizeof(password));
        mr_zero(key, sizeof(key));
        if (cloud_start_signin(s_flow_domain) != 0) {
            flow_finish(0, "Could not start hub_fetch for Meross sign-in.");
        }
        return;
    }
    mr_zero(email, sizeof(email));
    mr_zero(password, sizeof(password));
    if (strcmp(m->action, "connect") == 0 && has_key_param && key[0]) {
        snprintf(s_key, sizeof(s_key), "%s", key);
        s_has_key = 1;
        snprintf(s_flow_key, sizeof(s_flow_key), "%s", key);
        s_flow_has_key = 1;
        auth_save();
        mr_zero(key, sizeof(key));
        mdns_start(1);
        if (!s_mdns_active) flow_finish(1, NULL);
        return;
    }
    mr_zero(key, sizeof(key));
    if (!s_has_key) {
        flow_finish(0, "Enter your Meross email and password (or paste your Local Key) and click Sign In & Discover.");
        return;
    }
    mdns_start(1);
    if (!s_mdns_active) flow_finish(1, NULL);
}

/* ---- Main loop ---- */

static void handle_datagram(const char *buf) {
    char event[32];
    if (plg_event(buf, event, sizeof(event))) {
        if (strcmp(event, "config_changed") == 0 && plg_json_has(buf, "files", "devices")) {
            s_list_at = 0;
        }
        return;
    }
    static plg_msg_t msg;
    plg_parse(buf, &msg);
    if (mr_val(buf, "request_id") && (strcmp(msg.action, "status") == 0 ||
                                      strcmp(msg.action, "connect") == 0 ||
                                      strcmp(msg.action, "discover") == 0)) {
        handle_setup(buf, &msg);
        return;
    }
    handle_command(buf, &msg);
}

int main(int argc, char **argv) {
    char sock_path[128];
    snprintf(s_tmp, sizeof(s_tmp), "/tmp/plugins/%s.tmp", ID);
    mkdir("/tmp/plugins", 0755);
    s_sock = plg_open(argc, argv, ID, sock_path, sizeof(sock_path));
    if (s_sock < 0) return 1;
    for (int i = 0; i < MAX_HTTP_JOBS; i++) s_jobs[i].fd = -1;
    auth_load();

    printf("[+] " ID ": loaded key=%s, cached devices\n", s_has_key ? "yes" : "no");
    s_list_at = 0;
    uint64_t last_inv_start = 0;

    while (plg_running) {
        uint64_t now = plg_mono_ms();
        s_due = now + 5000;

        /* Inventory polling */
        if (s_inv.fd < 0 && (!last_inv_start || s_list_at == 0 || now >= s_inv.next)) {
            memset(s_inv_seen_bits, 0, sizeof(s_inv_seen_bits));
            inv_start(&s_inv);
            last_inv_start = now;
            s_list_at = now;
            if (s_inv.next > now) due(s_inv.next);
        } else if (s_inv.fd < 0 && s_inv.next > now) {
            due(s_inv.next);
        }

        /* Polling scheduler */
        poll_tick(now);

        /* Active flow / mDNS / fetch deadlines */
        if (s_flow != FLOW_NONE) {
            if (now >= s_flow_until) {
                fetch_close();
                mdns_close();
                flow_finish(0, "Meross discovery timed out.");
            } else {
                due(s_flow_until);
            }
        }
        if (s_mdns_active) {
            if (now >= s_mdns_until) {
                mdns_read();
                mdns_close();
                mdns_match_catalog();
                if (s_mdns_waiting_flow) {
                    /* Probe any discovered Meross IPs whose UUID isn't yet in catalog */
                    int started = 0;
                    const char *pk = s_flow_has_key ? s_flow_key : s_key;
                    for (int i = 0; i < s_nmdns; i++) {
                        if (!s_mdns[i].is_meross || !s_mdns[i].ip[0] || s_mdns[i].probed) continue;
                        int matched = 0;
                        for (int d = 0; d < MAX_DEVICES; d++) {
                            if (s_dev[d].used && strcmp(s_dev[d].ip, s_mdns[i].ip) == 0) {
                                matched = 1;
                                break;
                            }
                        }
                        if (matched) continue;
                        int slot = job_alloc();
                        if (slot >= 0) {
                            s_mdns[i].probed = 1;
                            if (job_start(slot, JOB_PROBE, -1, -1, s_mdns[i].ip, pk, "GET", "Appliance.System.All", "{}") == 0) {
                                started++;
                            }
                        }
                    }
                    if (started || probes_inflight()) {
                        s_mdns_probing = 1;
                    } else {
                        flow_finish(1, NULL);
                    }
                }
            } else {
                due(s_mdns_until);
            }
        }
        if (s_mdns_probing && !probes_inflight()) {
            s_mdns_probing = 0;
            flow_finish(1, NULL);
        }

        /* Command request deadlines */
        for (int i = 0; i < MAX_REQS; i++) {
            if (!s_reqs[i].used) continue;
            if (now >= s_reqs[i].deadline_ms) {
                s_reqs[i].ok = 0;
                if (!s_reqs[i].reason[0]) snprintf(s_reqs[i].reason, sizeof(s_reqs[i].reason), "Meross request timed out");
                s_reqs[i].remaining = 0;
                req_finish_if_done(i);
            } else {
                due(s_reqs[i].deadline_ms);
            }
        }

        /* State reporting & heartbeat */
        if (s_listed) {
            if (s_dirty) {
                uint64_t wait_until = s_dirty_at + GATHER_MS;
                if (s_report_sent && s_report_sent + REPORT_GAP_MS > wait_until)
                    wait_until = s_report_sent + REPORT_GAP_MS;
                if (now >= wait_until) {
                    if (report_states() == 0) {
                        s_dirty = 0;
                        s_report_sent = now;
                    }
                } else {
                    due(wait_until);
                }
            } else if (s_report_sent && now >= s_report_sent + HEARTBEAT_MS) {
                if (report_states() == 0) s_report_sent = now;
            } else if (s_report_sent) {
                due(s_report_sent + HEARTBEAT_MS);
            }
        }

        /* Build pollfd array */
        struct pollfd fds[4 + MAX_HTTP_JOBS];
        int fdi_job[4 + MAX_HTTP_JOBS];
        int nf = 0;
        int idx_sock = nf; fds[nf++] = (struct pollfd){ .fd = s_sock, .events = POLLIN };
        int idx_inv = -1, idx_mdns = -1, idx_fetch = -1;
        if (s_inv.fd >= 0) {
            idx_inv = nf;
            fds[nf++] = (struct pollfd){ .fd = s_inv.fd, .events = s_inv.sent ? POLLIN : POLLOUT };
            due(s_inv.deadline);
        }
        if (s_mdns_fd >= 0) {
            idx_mdns = nf;
            fds[nf++] = (struct pollfd){ .fd = s_mdns_fd, .events = POLLIN };
        }
        if (s_fetch.fd >= 0) {
            idx_fetch = nf;
            fds[nf++] = (struct pollfd){ .fd = s_fetch.fd, .events = POLLIN };
        }
        for (int i = 0; i < MAX_HTTP_JOBS; i++) {
            if (s_jobs[i].fd < 0) continue;
            short ev = (s_jobs[i].state == HS_RECV) ? POLLIN : POLLOUT;
            fdi_job[nf] = i;
            fds[nf++] = (struct pollfd){ .fd = s_jobs[i].fd, .events = ev };
            due(s_jobs[i].deadline_ms);
        }

        int timeout_ms = (s_due > now) ? (int)(s_due - now) : 0;
        if (timeout_ms > 5000) timeout_ms = 5000;
        int pr = poll(fds, (nfds_t)nf, timeout_ms);
        now = plg_mono_ms();
        if (pr < 0 && errno != EINTR) break;

        if (idx_sock >= 0 && (fds[idx_sock].revents & POLLIN)) {
            char buf[4096];
            for (;;) {
                ssize_t n = recv(s_sock, buf, sizeof(buf) - 1, MSG_DONTWAIT);
                if (n <= 0) break;
                buf[n] = '\0';
                handle_datagram(buf);
            }
        }
        if (idx_inv >= 0 && s_inv.fd >= 0) {
            if (inv_step(&s_inv, fds[idx_inv].revents, on_inv_device)) inv_finish();
        }
        if (idx_mdns >= 0 && s_mdns_fd >= 0 && (fds[idx_mdns].revents & POLLIN)) {
            mdns_read();
        }
        if (idx_fetch >= 0 && s_fetch.fd >= 0 && (fds[idx_fetch].revents & (POLLIN | POLLHUP | POLLERR))) {
            fetch_read();
        }
        for (int fi = 0; fi < nf; fi++) {
            if (fi == idx_sock || fi == idx_inv || fi == idx_mdns || fi == idx_fetch) continue;
            int ji = fdi_job[fi];
            http_job_t *j = &s_jobs[ji];
            if (j->fd < 0) continue;
            short rev = fds[fi].revents;
            if (now >= j->deadline_ms) {
                job_complete(j, 0);
                continue;
            }
            if (!rev) continue;
            if (j->state == HS_CONNECT) {
                int err = 0;
                socklen_t el = sizeof(err);
                if ((rev & (POLLERR | POLLHUP)) || getsockopt(j->fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0 || err != 0) {
                    job_complete(j, 0);
                    continue;
                }
                j->state = HS_SEND;
            }
            if (j->state == HS_SEND) {
                ssize_t s = send(j->fd, j->req_buf + j->req_sent, j->req_len - j->req_sent, MSG_NOSIGNAL);
                if (s > 0) {
                    j->req_sent += (size_t)s;
                    if (j->req_sent >= j->req_len) j->state = HS_RECV;
                } else if (s < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                    /* wait */
                } else {
                    job_complete(j, 0);
                }
                continue;
            }
            if (j->state == HS_RECV) {
                ssize_t r = recv(j->fd, j->resp + j->resp_len, sizeof(j->resp) - 1 - j->resp_len, 0);
                if (r > 0) {
                    j->resp_len += (size_t)r;
                    j->resp[j->resp_len] = '\0';
                    if (j->resp_len >= sizeof(j->resp) - 1) job_complete(j, 1);
                } else if (r == 0) {
                    job_complete(j, j->resp_len > 0);
                } else if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                    /* wait */
                } else {
                    job_complete(j, 0);
                }
            }
        }
    }

    fetch_close();
    mdns_close();
    for (int i = 0; i < MAX_HTTP_JOBS; i++) job_close(&s_jobs[i]);
    if (s_inv.fd >= 0) close(s_inv.fd);
    if (s_sock >= 0) close(s_sock);
    unlink(sock_path);
    mr_zero(s_key, sizeof(s_key));
    flow_clear();
    return 0;
}
