/* Minimal Apple MediaRemoteProtocol (MRP) protobuf codec for Now Playing state.
 * Header-only, zero libm dependency. */
#ifndef ATV_MRP_H
#define ATV_MRP_H

#include "atv_bplist.h"
#include <stdio.h>
#include <string.h>

#define ATV_MRP_FN static __attribute__((unused))

enum {
    MRP_SET_STATE = 4,
    MRP_DEVICE_INFO = 15,
    MRP_CLIENT_UPDATES_CONFIG = 16,
    MRP_SET_CONNECTION_STATE = 38,
    MRP_SET_NOW_PLAYING_CLIENT = 46,
    MRP_SET_NOW_PLAYING_PLAYER = 47,
    MRP_REMOVE_CLIENT = 53,
    MRP_REMOVE_PLAYER = 54,
    MRP_UPDATE_CLIENT = 55,
    MRP_UPDATE_CONTENT_ITEM = 56
};

enum {
    NP_STATE_STOPPED = 0,
    NP_STATE_PLAYING = 1,
    NP_STATE_PAUSED  = 2,
    NP_STATE_LOADING = 3
};

typedef struct {
    int state;
    char title[128];
    char artist[128];
    char album[128];
    char app[64];
    char bundle_id[96];
    double duration_s;
    double elapsed_s;
    int changed;
} mrp_now_playing_t;

ATV_MRP_FN const char *mrp_state_str(int st) {
    switch (st) {
    case NP_STATE_PLAYING: return "playing";
    case NP_STATE_PAUSED:  return "paused";
    case NP_STATE_LOADING: return "loading";
    default:               return "stopped";
    }
}

ATV_MRP_FN void mrp_pb_varint(atv_buf_t *b, uint64_t v) {
    do {
        uint8_t byte = (uint8_t)(v & 0x7F);
        v >>= 7;
        if (v) byte |= 0x80;
        atv_buf_byte(b, byte);
    } while (v);
}

ATV_MRP_FN void mrp_pb_tag(atv_buf_t *b, uint32_t field, uint32_t wire) {
    mrp_pb_varint(b, ((uint64_t)field << 3) | wire);
}

ATV_MRP_FN void mrp_pb_uint(atv_buf_t *b, uint32_t field, uint64_t v) {
    mrp_pb_tag(b, field, 0);
    mrp_pb_varint(b, v);
}

ATV_MRP_FN void mrp_pb_str(atv_buf_t *b, uint32_t field, const char *s) {
    size_t n = strlen(s);
    mrp_pb_tag(b, field, 2);
    mrp_pb_varint(b, n);
    atv_buf_put(b, s, n);
}

ATV_MRP_FN void mrp_pb_msg(atv_buf_t *b, uint32_t field, const atv_buf_t *sub) {
    mrp_pb_tag(b, field, 2);
    mrp_pb_varint(b, sub->len);
    if (sub->len) atv_buf_put(b, sub->p, sub->len);
}

typedef struct {
    const uint8_t *p;
    size_t len, pos;
} mrp_pbr_t;

ATV_MRP_FN int mrp_pbr_varint(mrp_pbr_t *r, uint64_t *out) {
    uint64_t v = 0;
    int shift = 0;
    while (r->pos < r->len) {
        uint8_t b = r->p[r->pos++];
        v |= (uint64_t)(b & 0x7F) << shift;
        if (!(b & 0x80)) { *out = v; return 0; }
        shift += 7;
        if (shift >= 70) return -1;
    }
    return -1;
}

ATV_MRP_FN int mrp_pbr_next(mrp_pbr_t *r, uint32_t *field, uint32_t *wire, uint64_t *u,
                            const uint8_t **bytes, size_t *blen) {
    if (r->pos >= r->len) return 0;
    uint64_t tag = 0;
    if (mrp_pbr_varint(r, &tag) < 0) return -1;
    *field = (uint32_t)(tag >> 3);
    *wire = (uint32_t)(tag & 7);
    *u = 0;
    *bytes = NULL;
    *blen = 0;
    switch (*wire) {
    case 0:
        return mrp_pbr_varint(r, u) < 0 ? -1 : 1;
    case 1:
        if (r->pos + 8 > r->len) return -1;
        *u = (uint64_t)r->p[r->pos]
           | ((uint64_t)r->p[r->pos + 1] << 8)
           | ((uint64_t)r->p[r->pos + 2] << 16)
           | ((uint64_t)r->p[r->pos + 3] << 24)
           | ((uint64_t)r->p[r->pos + 4] << 32)
           | ((uint64_t)r->p[r->pos + 5] << 40)
           | ((uint64_t)r->p[r->pos + 6] << 48)
           | ((uint64_t)r->p[r->pos + 7] << 56);
        r->pos += 8;
        return 1;
    case 2: {
        uint64_t n = 0;
        if (mrp_pbr_varint(r, &n) < 0 || n > r->len - r->pos) return -1;
        *bytes = r->p + r->pos;
        *blen = (size_t)n;
        r->pos += (size_t)n;
        return 1;
    }
    case 5:
        if (r->pos + 4 > r->len) return -1;
        *u = (uint64_t)r->p[r->pos]
           | ((uint64_t)r->p[r->pos + 1] << 8)
           | ((uint64_t)r->p[r->pos + 2] << 16)
           | ((uint64_t)r->p[r->pos + 3] << 24);
        r->pos += 4;
        return 1;
    default:
        return -1;
    }
}

ATV_MRP_FN double mrp_u64_to_double(uint64_t u) {
    double d;
    memcpy(&d, &u, 8);
    return d;
}

ATV_MRP_FN void mrp_copy_str(char *dst, size_t dst_sz, const uint8_t *src, size_t len, int *changed) {
    char tmp[128];
    size_t n = len < dst_sz - 1 ? len : dst_sz - 1;
    if (n >= sizeof(tmp)) n = sizeof(tmp) - 1;
    if (n) memcpy(tmp, src, n);
    tmp[n] = '\0';
    for (size_t i = 0; i < n; i++) {
        if ((unsigned char)tmp[i] < 0x20 || tmp[i] == 0x7f) tmp[i] = ' ';
    }
    if (strcmp(dst, tmp) != 0) {
        strncpy(dst, tmp, dst_sz - 1);
        dst[dst_sz - 1] = '\0';
        *changed = 1;
    }
}

ATV_MRP_FN void mrp_set_str(char *dst, size_t dst_sz, const char *s, int *changed) {
    if (!s) s = "";
    if (strncmp(dst, s, dst_sz - 1) != 0) {
        strncpy(dst, s, dst_sz - 1);
        dst[dst_sz - 1] = '\0';
        *changed = 1;
    }
}

ATV_MRP_FN void mrp_np_clear(mrp_now_playing_t *np) {
    memset(np, 0, sizeof *np);
}

ATV_MRP_FN const char *mrp_friendly_app(const char *bid) {
    if (!bid || !bid[0]) return "";
    if (!strcmp(bid, "com.apple.TVWatchList") || !strcmp(bid, "com.apple.TVShows") || !strcmp(bid, "com.apple.TVMovies")) return "Apple TV";
    if (!strcmp(bid, "com.apple.TVMusic")) return "Music";
    if (!strcmp(bid, "com.apple.podcasts")) return "Podcasts";
    if (!strcmp(bid, "com.netflix.Netflix")) return "Netflix";
    if (!strcmp(bid, "com.google.ios.youtube")) return "YouTube";
    if (!strcmp(bid, "com.google.ios.youtubemusic")) return "YouTube Music";
    if (!strcmp(bid, "com.disney.disneyplus")) return "Disney+";
    if (!strcmp(bid, "com.amazon.aiv.AIVApp")) return "Prime Video";
    if (!strcmp(bid, "com.hbo.hbonow") || !strcmp(bid, "com.wbd.stream")) return "Max";
    if (!strcmp(bid, "com.plexapp.plex")) return "Plex";
    if (!strcmp(bid, "com.spotify.client")) return "Spotify";
    if (!strcmp(bid, "com.hulu.plus")) return "Hulu";
    if (!strcmp(bid, "com.peacocktv.peacock")) return "Peacock";
    if (!strcmp(bid, "com.cbs.ott")) return "Paramount+";
    if (!strcmp(bid, "tv.twitch")) return "Twitch";
    if (!strcmp(bid, "org.xbmc.kodi-tvos")) return "Kodi";
    if (!strcmp(bid, "com.firecore.infuse")) return "Infuse";
    return bid;
}

ATV_MRP_FN void mrp_build_device_info(atv_buf_t *out, const char *uuid, const char *name) {
    atv_buf_t info = {0};
    mrp_pb_str(&info, 1, uuid);
    mrp_pb_str(&info, 2, name && name[0] ? name : "Harmony-NG Hub");
    mrp_pb_str(&info, 3, "Harmony-NG");
    mrp_pb_str(&info, 4, "20H19");
    mrp_pb_str(&info, 5, "com.harmonyng.appletv");
    mrp_pb_str(&info, 6, "1.0");
    mrp_pb_uint(&info, 7, 1);
    mrp_pb_uint(&info, 8, 120);
    mrp_pb_uint(&info, 9, 1);
    mrp_pb_uint(&info, 10, 1);
    mrp_pb_uint(&info, 11, 1);
    mrp_pb_str(&info, 12, "com.apple.TVMusic");
    mrp_pb_uint(&info, 13, 1);
    mrp_pb_uint(&info, 14, 1);
    mrp_pb_uint(&info, 17, 2);
    mrp_pb_uint(&info, 21, 1);
    mrp_pb_uint(&info, 22, 1);

    mrp_pb_uint(out, 1, MRP_DEVICE_INFO);
    mrp_pb_str(out, 2, uuid);
    mrp_pb_msg(out, 20, &info);
    atv_buf_free(&info);
}

ATV_MRP_FN void mrp_build_set_connection_state(atv_buf_t *out) {
    atv_buf_t sub = {0};
    mrp_pb_uint(&sub, 1, 2);
    mrp_pb_uint(out, 1, MRP_SET_CONNECTION_STATE);
    mrp_pb_msg(out, 42, &sub);
    atv_buf_free(&sub);
}

ATV_MRP_FN void mrp_build_client_updates_config(atv_buf_t *out) {
    atv_buf_t sub = {0};
    mrp_pb_uint(&sub, 1, 0);
    mrp_pb_uint(&sub, 2, 1);
    mrp_pb_uint(&sub, 3, 0);
    mrp_pb_uint(&sub, 4, 0);
    mrp_pb_uint(&sub, 5, 0);
    mrp_pb_uint(out, 1, MRP_CLIENT_UPDATES_CONFIG);
    mrp_pb_msg(out, 21, &sub);
    atv_buf_free(&sub);
}

ATV_MRP_FN void mrp_wrap_varint(atv_buf_t *out, const uint8_t *pb, size_t len) {
    mrp_pb_varint(out, len);
    if (len) atv_buf_put(out, pb, len);
}

ATV_MRP_FN void mrp_parse_client(mrp_now_playing_t *np, const uint8_t *d, size_t len) {
    mrp_pbr_t r = { d, len, 0 };
    uint32_t f, w;
    uint64_t u;
    const uint8_t *b;
    size_t bl;
    char bid[96] = {0}, disp[64] = {0};
    int have_bid = 0, have_disp = 0, dummy = 0;

    while (mrp_pbr_next(&r, &f, &w, &u, &b, &bl) > 0) {
        if (w == 2 && f == 2) { mrp_copy_str(bid, sizeof bid, b, bl, &dummy); have_bid = 1; }
        else if (w == 2 && f == 7) { mrp_copy_str(disp, sizeof disp, b, bl, &dummy); have_disp = 1; }
    }
    if (have_bid && bid[0]) {
        mrp_set_str(np->bundle_id, sizeof np->bundle_id, bid, &np->changed);
        if (!have_disp || !disp[0]) {
            mrp_set_str(np->app, sizeof np->app, mrp_friendly_app(bid), &np->changed);
        }
    }
    if (have_disp && disp[0]) {
        mrp_set_str(np->app, sizeof np->app, disp, &np->changed);
    }
}

ATV_MRP_FN void mrp_parse_player_path(mrp_now_playing_t *np, const uint8_t *d, size_t len) {
    mrp_pbr_t r = { d, len, 0 };
    uint32_t f, w;
    uint64_t u;
    const uint8_t *b;
    size_t bl;
    while (mrp_pbr_next(&r, &f, &w, &u, &b, &bl) > 0) {
        if (w == 2 && f == 2) mrp_parse_client(np, b, bl);
    }
}

ATV_MRP_FN void mrp_parse_content_metadata(mrp_now_playing_t *np, const uint8_t *d, size_t len) {
    mrp_pbr_t r = { d, len, 0 };
    uint32_t f, w;
    uint64_t u;
    const uint8_t *b;
    size_t bl;
    int got_artist = 0;
    char subtitle[128] = {0}, series[128] = {0};
    int season = 0, episode = 0, dummy = 0;

    while (mrp_pbr_next(&r, &f, &w, &u, &b, &bl) > 0) {
        if (w == 2 && f == 1) mrp_copy_str(np->title, sizeof np->title, b, bl, &np->changed);
        else if (w == 2 && f == 2) mrp_copy_str(subtitle, sizeof subtitle, b, bl, &dummy);
        else if (w == 2 && f == 6) mrp_copy_str(np->album, sizeof np->album, b, bl, &np->changed);
        else if (w == 2 && f == 7) { mrp_copy_str(np->artist, sizeof np->artist, b, bl, &np->changed); got_artist = 1; }
        else if (w == 2 && f == 8 && !got_artist) { mrp_copy_str(np->artist, sizeof np->artist, b, bl, &np->changed); got_artist = 1; }
        else if (w == 0 && f == 10) season = (int)u;
        else if (w == 0 && f == 11) episode = (int)u;
        else if (w == 1 && f == 14) {
            double dur = mrp_u64_to_double(u);
            if (dur >= 0 && (int)dur != (int)np->duration_s) { np->duration_s = dur; np->changed = 1; }
        } else if (w == 1 && f == 35) {
            double el = mrp_u64_to_double(u);
            if (el >= 0) np->elapsed_s = el;
        } else if (w == 2 && f == 63) mrp_copy_str(series, sizeof series, b, bl, &dummy);
    }
    if (!got_artist) {
        if (series[0]) {
            char buf_s[128];
            if (season > 0 && episode > 0) snprintf(buf_s, sizeof buf_s, "%s S%dE%d", series, season, episode);
            else snprintf(buf_s, sizeof buf_s, "%s", series);
            mrp_set_str(np->artist, sizeof np->artist, buf_s, &np->changed);
        } else if (subtitle[0]) {
            mrp_set_str(np->artist, sizeof np->artist, subtitle, &np->changed);
        }
    }
}

ATV_MRP_FN void mrp_parse_content_item(mrp_now_playing_t *np, const uint8_t *d, size_t len) {
    mrp_pbr_t r = { d, len, 0 };
    uint32_t f, w;
    uint64_t u;
    const uint8_t *b;
    size_t bl;
    while (mrp_pbr_next(&r, &f, &w, &u, &b, &bl) > 0) {
        if (w == 2 && f == 2) mrp_parse_content_metadata(np, b, bl);
    }
}

ATV_MRP_FN void mrp_parse_playback_queue(mrp_now_playing_t *np, const uint8_t *d, size_t len) {
    mrp_pbr_t r = { d, len, 0 };
    uint32_t f, w;
    uint64_t u;
    const uint8_t *b;
    size_t bl;
    int first = 1;
    while (mrp_pbr_next(&r, &f, &w, &u, &b, &bl) > 0) {
        if (w == 2 && f == 2 && first) {
            mrp_parse_content_item(np, b, bl);
            first = 0;
        } else if (w == 2 && f == 5) {
            mrp_parse_player_path(np, b, bl);
        }
    }
}

ATV_MRP_FN void mrp_parse_now_playing_info(mrp_now_playing_t *np, const uint8_t *d, size_t len) {
    mrp_pbr_t r = { d, len, 0 };
    uint32_t f, w;
    uint64_t u;
    const uint8_t *b;
    size_t bl;
    while (mrp_pbr_next(&r, &f, &w, &u, &b, &bl) > 0) {
        if (w == 2 && f == 1) mrp_copy_str(np->album, sizeof np->album, b, bl, &np->changed);
        else if (w == 2 && f == 2) mrp_copy_str(np->artist, sizeof np->artist, b, bl, &np->changed);
        else if (w == 1 && f == 3) {
            double dur = mrp_u64_to_double(u);
            if (dur >= 0 && (int)dur != (int)np->duration_s) { np->duration_s = dur; np->changed = 1; }
        } else if (w == 1 && f == 4) {
            double el = mrp_u64_to_double(u);
            if (el >= 0) np->elapsed_s = el;
        } else if (w == 2 && f == 9) mrp_copy_str(np->title, sizeof np->title, b, bl, &np->changed);
    }
}

ATV_MRP_FN int mrp_map_playback_state(uint64_t mrp_state) {
    switch (mrp_state) {
    case 1: return NP_STATE_PLAYING;
    case 2: return NP_STATE_PAUSED;
    case 5: return NP_STATE_LOADING;
    case 3:
    case 4:
    default:
        return NP_STATE_STOPPED;
    }
}

ATV_MRP_FN void mrp_parse_set_state(mrp_now_playing_t *np, const uint8_t *d, size_t len) {
    mrp_pbr_t r = { d, len, 0 };
    uint32_t f, w;
    uint64_t u;
    const uint8_t *b;
    size_t bl;
    while (mrp_pbr_next(&r, &f, &w, &u, &b, &bl) > 0) {
        if (w == 2 && f == 1) mrp_parse_now_playing_info(np, b, bl);
        else if (w == 2 && f == 3) mrp_parse_playback_queue(np, b, bl);
        else if (w == 2 && f == 5 && bl > 0) mrp_copy_str(np->app, sizeof np->app, b, bl, &np->changed);
        else if (w == 0 && f == 6) {
            int st = mrp_map_playback_state(u);
            if (st != np->state) { np->state = st; np->changed = 1; }
        } else if (w == 2 && f == 9) mrp_parse_player_path(np, b, bl);
    }
}

ATV_MRP_FN int mrp_parse_message(mrp_now_playing_t *np, const uint8_t *msg, size_t len) {
    if (!np || !msg || !len) return -1;
    mrp_pbr_t r = { msg, len, 0 };
    uint32_t f, w;
    uint64_t u, type = 0;
    const uint8_t *b;
    size_t bl;
    const uint8_t *ext_p = NULL;
    size_t ext_len = 0;
    uint32_t ext_field = 0;

    while (mrp_pbr_next(&r, &f, &w, &u, &b, &bl) > 0) {
        if (f == 1 && w == 0) type = u;
        else if (w == 2 && (f == 9 || f == 50 || f == 51 || f == 59 || f == 60)) {
            ext_field = f; ext_p = b; ext_len = bl;
        }
    }

    switch (type) {
    case MRP_SET_STATE:
        if (ext_field == 9 && ext_p) mrp_parse_set_state(np, ext_p, ext_len);
        return 1;
    case MRP_UPDATE_CONTENT_ITEM:
        if (ext_field == 60 && ext_p) {
            mrp_pbr_t sr = { ext_p, ext_len, 0 };
            int first = 1;
            while (mrp_pbr_next(&sr, &f, &w, &u, &b, &bl) > 0) {
                if (w == 2 && f == 1 && first) { mrp_parse_content_item(np, b, bl); first = 0; }
                else if (w == 2 && f == 2) mrp_parse_player_path(np, b, bl);
            }
        }
        return 1;
    case MRP_SET_NOW_PLAYING_CLIENT:
    case MRP_UPDATE_CLIENT:
        if ((ext_field == 50 || ext_field == 59) && ext_p) {
            mrp_pbr_t sr = { ext_p, ext_len, 0 };
            while (mrp_pbr_next(&sr, &f, &w, &u, &b, &bl) > 0) {
                if (w == 2 && f == 1) mrp_parse_client(np, b, bl);
            }
        }
        return 1;
    case MRP_SET_NOW_PLAYING_PLAYER:
        if (ext_field == 51 && ext_p) mrp_parse_player_path(np, ext_p, ext_len);
        return 1;
    case MRP_REMOVE_CLIENT:
    case MRP_REMOVE_PLAYER:
        if (np->state != NP_STATE_STOPPED || np->title[0]) {
            mrp_np_clear(np);
            np->changed = 1;
        }
        return 1;
    default:
        return 0;
    }
}

ATV_MRP_FN int mrp_parse_stream(mrp_now_playing_t *np, const uint8_t *data, size_t len) {
    size_t pos = 0;
    int count = 0;
    while (pos < len) {
        if (data[pos] == 0x08) {
            if (mrp_parse_message(np, data + pos, len - pos) < 0) return -1;
            count++;
            break;
        }
        mrp_pbr_t r = { data + pos, len - pos, 0 };
        uint64_t mlen = 0;
        if (mrp_pbr_varint(&r, &mlen) < 0 || mlen == 0 || mlen > r.len - r.pos) return -1;
        if (mrp_parse_message(np, data + pos + r.pos, (size_t)mlen) < 0) return -1;
        pos += r.pos + (size_t)mlen;
        count++;
    }
    return count;
}

#endif
