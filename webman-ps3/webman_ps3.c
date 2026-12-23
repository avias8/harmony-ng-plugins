/* PlayStation 3 consoles running webMAN MOD (custom firmware), controlled over the network.
 *
 * One Hub device stands for one or more consoles: its "hosts" field lists them, optionally in
 * named groups ("left=192.168.1.31, 192.168.1.32; right=192.168.1.33"). A command goes to every
 * console of the device at once (parallel HTTP requests: a console that is off does not hold
 * up the others), or to some of them with a target after '@':
 *   PowerOff          every console of the device       (/shutdown.ps3)
 *   PowerOff@left     the consoles of group "left"
 *   PowerOff@2        the second console of the list
 *   PowerOff@<host>   that console
 * Commands: PowerOff, PowerOffForce, Restart, ExitToXMB, Beep, Info, Eject, Insert, the pad keys (PS, Cross,
 * Circle, Square, Triangle, Start, SelectButton, OK/Select, Back, L1-L3, R1-R3, Up/Down/Left/Right),
 * Popup:<text>, and any webMAN web command written as its path ("/pad.ps3?cross|1|cross").
 *
 * "Find PS3s" (pairing, listen): scans the Hub's /24 network for webMAN (its HTTP answers carry
 * an X-PS3-Info header) and fills "hosts".
 *
 * State (device "stateSource": "plugin"): every 15 s each known device's consoles are probed
 * (a TCP connection to the webMAN port): power "on" while any console answers, "app" says how
 * many ("2 of 3 on").
 *
 * webMAN's commands: https://github.com/aldostools/webMAN-MOD/wiki/Web-Commands. With webMAN's
 * restricted (admin) mode on, shutdown and restart need its password: a request refused with
 * 400 is sent again with "pwd=<password>" when the device has one. */
#include "plugin.h"
#include <net/if.h>
#include <sys/ioctl.h>

#define ID "webman-ps3"
#ifndef WEBMAN_HTTP_MS
#define WEBMAN_HTTP_MS 2000
#endif
#ifndef WEBMAN_STATE_MS
#define WEBMAN_STATE_MS 15000
#endif
#define MAX_PS3 16
#define MAX_DEVS 8
#define MAX_JOBS 256
#define MAX_PICK 32   /* what a Hub passes on in a pick list */

/* ---- Consoles and groups ---------------------------------------------------------------- */

typedef struct {
    char host[64];
    char group[24];
} ps3_t;

/* "a, b; left=c d; right=e" -> consoles; separators , ; space newline; "name=" opens a group
 * that ends at ';' (or the next "name="). Returns the count. */
static int parse_hosts(const char *spec, ps3_t *out, int max) {
    int n = 0;
    char group[24] = "";
    const char *p = spec;
    while (*p && n < max) {
        while (*p == ',' || *p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
        if (*p == ';') {
            group[0] = '\0';
            p++;
            continue;
        }
        if (!*p) break;
        char tok[64];
        size_t i = 0;
        while (*p && *p != ',' && *p != ';' && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r' && *p != '=') {
            if (i + 1 < sizeof(tok)) tok[i++] = *p;
            p++;
        }
        tok[i] = '\0';
        if (*p == '=') {
            snprintf(group, sizeof(group), "%.23s", tok);
            p++;
            continue;
        }
        if (!tok[0]) continue;
        snprintf(out[n].host, sizeof(out[n].host), "%s", tok);
        snprintf(out[n].group, sizeof(out[n].group), "%s", group);
        n++;
    }
    return n;
}

/* Which consoles a target names: "" every one, a number (1-based), a group, or a host.
 * Sets sel[i]; returns how many were chosen, -1 when the target names nothing. */
static int select_target(const ps3_t *c, int n, const char *target, int *sel) {
    int count = 0;
    if (!target[0]) {
        for (int i = 0; i < n; i++) sel[i] = 1;
        return n;
    }
    char *end;
    long k = strtol(target, &end, 10);
    if (*end == '\0' && end != target) {
        if (k < 1 || k > n) return -1;
        for (int i = 0; i < n; i++) sel[i] = i == k - 1;
        return 1;
    }
    for (int i = 0; i < n; i++) {
        sel[i] = c[i].group[0] && plg_streq(c[i].group, target);
        count += sel[i];
    }
    if (count) return count;
    for (int i = 0; i < n; i++) {
        sel[i] = plg_streq(c[i].host, target);
        count += sel[i];
    }
    return count ? count : -1;
}

/* ---- Parallel HTTP ---------------------------------------------------------------------- */

typedef struct {
    struct in_addr addr;
    int port;
    const char *label;  /* host as written, for the log */
    int fd;
    int connected;      /* the TCP connection opened */
    int done;
    int code;           /* HTTP status, -1 no answer */
    int webman;         /* the answer had webMAN's X-PS3-Info header */
    char req[640];
    size_t req_len, sent;
    char resp[512];
    size_t got;
} job_t;

static job_t s_jobs[MAX_JOBS];

static void job_close(job_t *j) {
    if (j->fd >= 0) close(j->fd);
    j->fd = -1;
    j->done = 1;
}

static void job_parse(job_t *j) {
    j->resp[j->got] = '\0';
    if (strncmp(j->resp, "HTTP/", 5) == 0) {
        const char *sp = strchr(j->resp, ' ');
        j->code = sp ? atoi(sp + 1) : -1;
    }
    j->webman = strcasestr(j->resp, "\nX-PS3-Info:") != NULL;
}

/* Runs jobs 0..n-1 at once. path NULL: connection only (a probe). All are done within
 * timeout_ms. */
static void run_jobs(int n, const char *const *paths, int timeout_ms) {
    for (int i = 0; i < n; i++) {
        job_t *j = &s_jobs[i];
        j->fd = -1;
        j->connected = j->done = j->webman = 0;
        j->code = -1;
        j->sent = j->got = 0;
        j->req_len = 0;
        if (paths[i]) {
            char ip[16];
            inet_ntop(AF_INET, &j->addr, ip, sizeof(ip));
            int r = snprintf(j->req, sizeof(j->req),
                             "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Harmony-NG\r\nConnection: close\r\n\r\n",
                             paths[i], ip);
            if (r <= 0 || (size_t)r >= sizeof(j->req)) {
                j->done = 1;
                continue;
            }
            j->req_len = (size_t)r;
        }
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) {
            j->done = 1;
            continue;
        }
        fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_port = htons((uint16_t)j->port);
        sin.sin_addr = j->addr;
        if (connect(fd, (struct sockaddr *)&sin, sizeof(sin)) != 0 && errno != EINPROGRESS) {
            close(fd);
            j->done = 1;
            continue;
        }
        j->fd = fd;
    }
    static struct pollfd pfd[MAX_JOBS];
    static int idx[MAX_JOBS];
    uint64_t end = plg_mono_ms() + (uint64_t)timeout_ms;
    for (;;) {
        int np = 0;
        for (int i = 0; i < n; i++) {
            job_t *j = &s_jobs[i];
            if (j->done) continue;
            pfd[np].fd = j->fd;
            pfd[np].events = !j->connected || j->sent < j->req_len ? POLLOUT : POLLIN;
            pfd[np].revents = 0;
            idx[np++] = i;
        }
        uint64_t now = plg_mono_ms();
        if (!np || now >= end) break;
        int pr = poll(pfd, (nfds_t)np, (int)(end - now));
        if (pr < 0 && errno == EINTR) continue;
        if (pr <= 0) break;
        for (int k = 0; k < np; k++) {
            if (!pfd[k].revents) continue;
            job_t *j = &s_jobs[idx[k]];
            if (!j->connected) {
                int err = 0;
                socklen_t len = sizeof(err);
                if (getsockopt(j->fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err) {
                    job_close(j);
                    continue;
                }
                j->connected = 1;
                if (!j->req_len) {
                    job_close(j); /* a probe: the console answered */
                    continue;
                }
            }
            if (j->sent < j->req_len) {
                ssize_t w = send(j->fd, j->req + j->sent, j->req_len - j->sent, MSG_NOSIGNAL);
                if (w < 0 && (errno == EAGAIN || errno == EINTR)) continue;
                if (w <= 0) {
                    job_close(j);
                    continue;
                }
                j->sent += (size_t)w;
                continue;
            }
            ssize_t r = recv(j->fd, j->resp + j->got, sizeof(j->resp) - 1 - j->got, 0);
            if (r < 0 && (errno == EAGAIN || errno == EINTR)) continue;
            if (r > 0) j->got += (size_t)r;
            job_parse(j);
            /* the headers are all a command needs: webMAN answers before it acts (shutdown) */
            if (r <= 0 || j->got == sizeof(j->resp) - 1 || strstr(j->resp, "\r\n\r\n")) job_close(j);
        }
    }
    for (int i = 0; i < n; i++) {
        if (!s_jobs[i].done) {
            job_parse(&s_jobs[i]);
            job_close(&s_jobs[i]);
        }
    }
}

/* ---- Commands --------------------------------------------------------------------------- */

typedef struct { const char *name, *path; int repeats; } cmd_t;
static const cmd_t s_cmds[] = {
    /* PowerOff asks the system software (as Turn Off System in the PS menu: a game is closed
     * first); PowerOffForce is the lv2 power-off call, for a console whose game ignores it */
    {"PowerOff", "/shutdown.ps3", 0}, {"Shutdown", "/shutdown.ps3", 0},
    {"PowerOffForce", "/shutdown.ps3?off", 0},
    {"Restart", "/restart.ps3", 0}, {"Reboot", "/restart.ps3", 0},
    {"ExitToXMB", "/xmb.ps3$exit", 0}, {"Exit", "/xmb.ps3$exit", 0},
    {"Beep", "/beep.ps3?1", 0}, {"Info", "/popup.ps3", 0},
    {"Eject", "/eject.ps3", 0}, {"Insert", "/insert.ps3", 0},
    /* webMAN's virtual pad (/pad.ps3): OK/Select and Back follow the console's X/O setting
     * (Harmony's Select is the OK key; the PS3's own SELECT button is SelectButton) */
    {"PS", "/pad.ps3?psbtn", 0}, {"Home", "/pad.ps3?psbtn", 0},
    {"Cross", "/pad.ps3?cross", 0}, {"Circle", "/pad.ps3?circle", 0},
    {"Square", "/pad.ps3?square", 0}, {"Triangle", "/pad.ps3?triangle", 0},
    {"OK", "/pad.ps3?accept", 0}, {"Back", "/pad.ps3?cancel", 0},
    {"Select", "/pad.ps3?accept", 0}, {"Start", "/pad.ps3?start", 0}, {"SelectButton", "/pad.ps3?select", 0},
    {"L1", "/pad.ps3?l1", 0}, {"L2", "/pad.ps3?l2", 0}, {"L3", "/pad.ps3?l3", 0},
    {"R1", "/pad.ps3?r1", 0}, {"R2", "/pad.ps3?r2", 0}, {"R3", "/pad.ps3?r3", 0},
    {"Up", "/pad.ps3?up", 1}, {"Down", "/pad.ps3?down", 1},
    {"Left", "/pad.ps3?left", 1}, {"Right", "/pad.ps3?right", 1},
    {"DirectionUp", "/pad.ps3?up", 1}, {"DirectionDown", "/pad.ps3?down", 1},
    {"DirectionLeft", "/pad.ps3?left", 1}, {"DirectionRight", "/pad.ps3?right", 1},
    {NULL, NULL, 0},
};

static void url_encode(const char *s, char *out, size_t out_sz) {
    static const char hex[] = "0123456789ABCDEF";
    size_t o = 0;
    for (; *s && o + 4 < out_sz; s++) {
        unsigned char c = (unsigned char)*s;
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
            c == '.' || c == '~') {
            out[o++] = (char)c;
        } else {
            out[o++] = '%';
            out[o++] = hex[c >> 4];
            out[o++] = hex[c & 15];
        }
    }
    out[o] = '\0';
}

/* The webMAN path of a command (without its target), NULL when unknown */
static const char *command_path(const char *cmd, char *buf, size_t sz, int *repeats) {
    *repeats = 0;
    if (cmd[0] == '/') {
        snprintf(buf, sz, "%s", cmd);
        return buf;
    }
    if (plg_prefix(cmd, "Popup:")) {
        char enc[400];
        url_encode(cmd + 6, enc, sizeof(enc));
        snprintf(buf, sz, "/popup.ps3?%s", enc);
        return buf;
    }
    for (int i = 0; s_cmds[i].name; i++) {
        if (plg_streq(cmd, s_cmds[i].name)) {
            *repeats = s_cmds[i].repeats;
            return s_cmds[i].path;
        }
    }
    return NULL;
}

/* ---- Devices known to the plugin (for state reports), kept across restarts --------------- */

static struct {
    char id[64];
    char hosts[400];
    int port;
} s_devs[MAX_DEVS];
static int s_ndevs;
static const char *s_data;
static uint64_t s_session, s_seq, s_last_state_ms;

static void devs_save(void) {
    char path[256], text[MAX_DEVS * 480 + 1];
    size_t o = 0;
    text[0] = '\0';
    for (int i = 0; i < s_ndevs; i++)
        o += (size_t)snprintf(text + o, sizeof(text) - o, "%s\t%d\t%s\n", s_devs[i].id, s_devs[i].port, s_devs[i].hosts);
    snprintf(path, sizeof(path), "%s/devices", s_data);
    plg_write_file(path, text, 0600);
}

static void devs_load(void) {
    char path[256];
    snprintf(path, sizeof(path), "%s/devices", s_data);
    FILE *f = fopen(path, "r");
    if (!f) return;
    char line[512];
    while (s_ndevs < MAX_DEVS && fgets(line, sizeof(line), f)) {
        char *t1 = strchr(line, '\t');
        char *t2 = t1 ? strchr(t1 + 1, '\t') : NULL;
        if (!t2) continue;
        *t1 = *t2 = '\0';
        line[strcspn(line, "\n")] = '\0';
        char *h = t2 + 1;
        h[strcspn(h, "\r\n")] = '\0';
        snprintf(s_devs[s_ndevs].id, sizeof(s_devs[0].id), "%.63s", line);
        s_devs[s_ndevs].port = atoi(t1 + 1);
        snprintf(s_devs[s_ndevs].hosts, sizeof(s_devs[0].hosts), "%s", h);
        s_ndevs++;
    }
    fclose(f);
}

static void devs_remember(const char *id, const char *hosts, int port) {
    if (!id[0] || !hosts[0] || strchr(hosts, '\t')) return;
    int i = 0;
    for (; i < s_ndevs; i++)
        if (strcmp(s_devs[i].id, id) == 0) break;
    if (i == s_ndevs) {
        if (s_ndevs == MAX_DEVS) return;
        s_ndevs++;
    } else if (strcmp(s_devs[i].hosts, hosts) == 0 && s_devs[i].port == port) {
        return;
    }
    snprintf(s_devs[i].id, sizeof(s_devs[0].id), "%s", id);
    snprintf(s_devs[i].hosts, sizeof(s_devs[0].hosts), "%s", hosts);
    s_devs[i].port = port;
    devs_save();
}

/* Resolves consoles into jobs from *nj on; the jobs' labels point into c */
static int add_jobs(const ps3_t *c, int n, int port, const int *sel, int *nj, int *job_of) {
    int added = 0;
    for (int i = 0; i < n && *nj < MAX_JOBS; i++) {
        job_of[i] = -1;
        if (sel && !sel[i]) continue;
        if (plg_resolve_ipv4(c[i].host, &s_jobs[*nj].addr) != 0) {
            printf("[-] " ID ": cannot resolve %s\n", c[i].host);
            continue;
        }
        s_jobs[*nj].label = c[i].host;
        s_jobs[*nj].port = port;
        job_of[i] = (*nj)++;
        added++;
    }
    return added;
}

/* One state report of every known device: a probe of all their consoles at once */
static void report_states(int fd) {
    if (!s_ndevs) return;
    static ps3_t c[MAX_DEVS][MAX_PS3];
    static int nc[MAX_DEVS], job_of[MAX_DEVS][MAX_PS3];
    static const char *paths[MAX_JOBS]; /* all NULL: connection only */
    int nj = 0;
    for (int d = 0; d < s_ndevs; d++) {
        nc[d] = parse_hosts(s_devs[d].hosts, c[d], MAX_PS3);
        add_jobs(c[d], nc[d], s_devs[d].port, NULL, &nj, job_of[d]);
    }
    run_jobs(nj, paths, WEBMAN_HTTP_MS);
    char states[MAX_DEVS * 200 + 4];
    size_t o = 0;
    states[o++] = '[';
    for (int d = 0; d < s_ndevs; d++) {
        int on = 0;
        for (int i = 0; i < nc[d]; i++) on += job_of[d][i] >= 0 && s_jobs[job_of[d][i]].connected;
        char id[96], app[40];
        plg_json_escape(s_devs[d].id, id, sizeof(id));
        snprintf(app, sizeof(app), "%d of %d on", on, nc[d]);
        o += (size_t)snprintf(states + o, sizeof(states) - o,
                              "%s{\"device\":\"%s\",\"available\":true,\"power\":\"%s\",\"app\":\"%s\"}",
                              d ? "," : "", id, on ? "on" : "off", app);
    }
    snprintf(states + o, sizeof(states) - o, "]");
    s_last_state_ms = plg_mono_ms();
    plg_state_send(fd, ID, s_session, ++s_seq, states);
}

/* ---- Find PS3s ------------------------------------------------------------------------- */

/* The interface of the default route ("" when there is none): the LAN, on a Hub that also has a
 * USB network to a computer */
static void route_iface(const char *routes, char *out, size_t out_sz) {
    out[0] = '\0';
    FILE *f = fopen(routes, "r");
    if (!f) return;
    char line[256], name[IFNAMSIZ];
    unsigned long dest;
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "%15s %lx", name, &dest) == 2 && dest == 0) {
            snprintf(out, out_sz, "%s", name);
            break;
        }
    }
    fclose(f);
}

/* The Hub's own IPv4 network as a /24 base: the default route's interface, else the first one
 * that is not loopback */
static int own_net(struct in_addr *base) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;
    char lan[IFNAMSIZ];
    route_iface("/proc/net/route", lan, sizeof(lan));
    char buf[1024];
    struct ifconf ifc = { .ifc_len = sizeof(buf), .ifc_buf = buf };
    int rc = -1;
    if (ioctl(s, SIOCGIFCONF, &ifc) == 0) {
        for (struct ifreq *r = ifc.ifc_req; (char *)r < buf + ifc.ifc_len; r++) {
            struct in_addr a = ((struct sockaddr_in *)&r->ifr_addr)->sin_addr;
            if ((ntohl(a.s_addr) >> 24) == 127) continue;
            int is_lan = strncmp(r->ifr_name, lan, IFNAMSIZ) == 0;
            if (rc == 0 && !is_lan) continue;
            base->s_addr = htonl(ntohl(a.s_addr) & 0xFFFFFF00u);
            rc = 0;
            if (is_lan) break;
        }
    }
    close(s);
    return rc;
}

/* The result of a search. "items" is the list a pick-list client offers, to add to or remove
 * from the saved consoles; "config" fills the field whole for a client without one. The Hub reads
 * at most 4096 bytes of a status. */
static void found_status(const char *msg, const char *hosts, const char *items) {
    char esc[512];
    static char text[4096];
    mkdir("/tmp/plugins", 0755);
    plg_json_escape(msg, esc, sizeof(esc));
    snprintf(text, sizeof(text),
             "{\"ok\": true, \"action\": \"start_pair\", \"stage\": \"done\", \"message\": \"%s\", "
             "\"config\": {\"hosts\": \"%s\"}, \"items\": [%s]}\n",
             esc, hosts, items);
    plg_write_file("/tmp/plugins/" ID ".status", text, 0644);
}

static void find_ps3s(const char *hint, int port) {
    struct in_addr base;
    if (hint[0]) {
        if (plg_resolve_ipv4(hint, &base) != 0) {
            plg_status(ID, 0, "start_pair", "error", "Enter an address on the PS3s' network (e.g. 192.168.1.0)", "");
            return;
        }
        base.s_addr = htonl(ntohl(base.s_addr) & 0xFFFFFF00u);
    } else if (own_net(&base) != 0) {
        plg_status(ID, 0, "start_pair", "error", "The Hub has no network address", "");
        return;
    }
    const char *paths[MAX_JOBS];
    int n = 0;
    for (uint32_t h = 1; h < 255 && n < MAX_JOBS; h++, n++) {
        s_jobs[n].addr.s_addr = htonl(ntohl(base.s_addr) | h);
        s_jobs[n].label = "";
        s_jobs[n].port = port;
        paths[n] = "/cpursx_ps3";
    }
    char net[16];
    inet_ntop(AF_INET, &base, net, sizeof(net));
    printf("[*] " ID ": looking for webMAN on %s/24 port %d\n", net, port);
    run_jobs(n, paths, 2500);
    char hosts[400] = "", msg[480];
    static char items[3000];
    size_t il = 0;
    int found = 0;
    items[0] = '\0';
    for (int i = 0; i < n; i++) {
        if (!s_jobs[i].webman) continue;
        char ip[16];
        inet_ntop(AF_INET, &s_jobs[i].addr, ip, sizeof(ip));
        size_t l = strlen(hosts);
        snprintf(hosts + l, sizeof(hosts) - l, "%s%s", found ? ", " : "", ip);
        if (found < MAX_PICK)
            il += (size_t)snprintf(items + il, sizeof(items) - il,
                                   "%s{\"id\": \"%s\", \"label\": \"PlayStation 3\", \"detail\": \"%s\"}",
                                   found ? ", " : "", ip, ip);
        found++;
    }
    if (!found) {
        snprintf(msg, sizeof(msg), "No webMAN PS3 answered on %s/24: turn the consoles on and check webMAN is running", net);
        plg_status(ID, 0, "start_pair", "error", msg, "");
        printf("[-] " ID ": %s\n", msg);
        return;
    }
    snprintf(msg, sizeof(msg), "Found %d PS3%s: %s", found, found == 1 ? "" : "s", hosts);
    found_status(msg, hosts, items);
    printf("[+] " ID ": %s\n", msg);
}

/* ---- Datagrams -------------------------------------------------------------------------- */

static void handle(int fd, const char *buf) {
    plg_msg_t m;
    plg_parse(buf, &m);
    int port = (int)plg_json_int(buf, "port", 80);
    if (port <= 0 || port > 65535) port = 80;
    if (plg_streq(m.action, "start_pair")) {
        find_ps3s(m.host, port);
        return;
    }
    if (m.stale || !m.command[0]) return;

    char hosts[400];
    plg_json_str(buf, "hosts", hosts, sizeof(hosts));
    if (!hosts[0]) snprintf(hosts, sizeof(hosts), "%s", m.host);
    static ps3_t c[MAX_PS3];
    int n = parse_hosts(hosts, c, MAX_PS3);
    if (!n) {
        plg_reply(fd, &m, 0, "no PS3 addresses configured");
        return;
    }
    devs_remember(m.device_id, hosts, port);

    /* "<command>@<target>": the target is the text after the last '@' when it names consoles */
    char cmd[512], target[64] = "";
    snprintf(cmd, sizeof(cmd), "%s", m.command);
    int sel[MAX_PS3];
    char *at = strrchr(cmd, '@');
    if (at && at != cmd && at[1]) {
        if (select_target(c, n, at + 1, sel) > 0) {
            snprintf(target, sizeof(target), "%s", at + 1);
            *at = '\0';
        } else if (cmd[0] != '/') {
            printf("[-] " ID ": '%s' names no console of this device\n", at + 1);
            plg_reply(fd, &m, 0, "target names no console");
            return;
        }
    }
    if (!target[0]) select_target(c, n, "", sel);

    char pbuf[512];
    int repeats;
    const char *path = command_path(cmd, pbuf, sizeof(pbuf), &repeats);
    if (!path) {
        printf("[-] " ID ": unknown command '%s'\n", cmd);
        plg_reply(fd, &m, 0, "unknown command");
        return;
    }
    if (m.is_release || (m.is_repeat && !repeats)) return;

    int job_of[MAX_PS3], nj = 0, nsel = 0;
    for (int i = 0; i < n; i++) nsel += sel[i];
    add_jobs(c, n, port, sel, &nj, job_of);
    const char *paths[MAX_PS3];
    for (int i = 0; i < nj; i++) paths[i] = path;
    run_jobs(nj, paths, WEBMAN_HTTP_MS);

    /* refused (400): webMAN's admin mode is on; again with the password, when there is one */
    char pwd[64];
    plg_json_str(buf, "password", pwd, sizeof(pwd));
    if (pwd[0]) {
        static char again[MAX_PS3][700];
        char enc[160];
        url_encode(pwd, enc, sizeof(enc));
        int retry[MAX_PS3], nr = 0;
        for (int i = 0; i < nj; i++) {
            if (s_jobs[i].code != 400) continue;
            snprintf(again[nr], sizeof(again[nr]), "%s%cpwd=%s", path, strchr(path, '?') ? '&' : '?', enc);
            retry[nr++] = i;
        }
        if (nr) {
            job_t first[MAX_PS3];
            memcpy(first, s_jobs, sizeof(job_t) * (size_t)nj);
            const char *rp[MAX_PS3];
            for (int k = 0; k < nr; k++) {
                s_jobs[k].addr = first[retry[k]].addr;
                s_jobs[k].label = first[retry[k]].label;
                s_jobs[k].port = port;
                rp[k] = again[k];
            }
            run_jobs(nr, rp, WEBMAN_HTTP_MS);
            for (int k = 0; k < nr; k++) first[retry[k]].code = s_jobs[k].code;
            memcpy(s_jobs, first, sizeof(job_t) * (size_t)nj);
        }
    }

    int ok = 0, off = 0, refused = 0;
    char failed[200] = "";
    for (int i = 0; i < nj; i++) {
        job_t *j = &s_jobs[i];
        if (j->code >= 200 && j->code < 300) {
            ok++;
            continue;
        }
        if (!j->connected) off++;
        else refused++;
        size_t l = strlen(failed);
        snprintf(failed + l, sizeof(failed) - l, "%s%s", l ? ", " : "", j->label);
        if (j->connected) printf("[-] " ID ": %s answered %d to %s\n", j->label, j->code, path);
        else printf("[-] " ID ": %s did not answer %s\n", j->label, path);
    }
    printf("[*] " ID ": %s%s%s -> %d of %d PS3s\n", path, target[0] ? " @" : "", target, ok, nj);
    /* PowerOff to a console that is already off has done its job */
    int power_off = strncmp(path, "/shutdown.ps3", 13) == 0;
    if (!nj || nj < nsel || refused || (off && !power_off)) {
        char reason[320];
        snprintf(reason, sizeof(reason), "%s: %s", refused ? "refused (webMAN admin mode? set the password)" : nj < nsel ? "unknown host" : "no answer", failed[0] ? failed : "no console");
        plg_reply(fd, &m, 0, reason);
    } else {
        plg_reply(fd, &m, 1, NULL);
    }
    if (power_off || strcmp(path, "/restart.ps3") == 0) s_last_state_ms = plg_mono_ms() - WEBMAN_STATE_MS + 5000;
}

int main(int argc, char **argv) {
    char path[128];
    int fd = plg_open(argc, argv, ID, path, sizeof(path));
    if (fd < 0) return 1;
    s_data = plg_data_dir(ID);
    s_session = (uint64_t)time(NULL) * 1000ULL + (plg_mono_ms() % 1000ULL);
    devs_load();
    char buf[4096];
    while (plg_running) {
        int r = plg_recv(fd, buf, sizeof(buf), 1000);
        if (r < 0) break;
        if (r > 0) handle(fd, buf);
        if (s_ndevs && plg_mono_ms() - s_last_state_ms >= WEBMAN_STATE_MS) report_states(fd);
    }
    close(fd);
    unlink(path);
    printf("[*] " ID ": stopped\n");
    return 0;
}
