/* Shared by the DNS Guard app and plugin. */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define GUARD_DIR      "sdmc:/config/dns-guard"
#define GUARD_CONFIG   GUARD_DIR "/config.ini"
#define GUARD_MARKER   GUARD_DIR "/wifi_off"   /* set while the plugin holds Wi-Fi off */
#define PLUGIN_NAME    "dnsguard"
#define PLUGIN_DIR     "sdmc:/kaihen/plugins/" PLUGIN_NAME
#define PLUGIN_NSO     PLUGIN_DIR "/" PLUGIN_NAME ".nso"
#define PLUGIN_MANUAL  PLUGIN_DIR "/flags/manual.flag"

typedef enum { MODE_USA, MODE_NOT_USA, MODE_CUSTOM, MODE_COUNT } GuardMode;

typedef struct {
    bool enabled;
    bool disable_ipv6;
    GuardMode mode;
    char custom1[16], custom2[16];
} GuardConfig;

typedef enum {
    STATE_STARTING, STATE_OFF, STATE_PROTECTED, STATE_BLOCKED,
    STATE_WIRED_UNSAFE, STATE_ERROR, STATE_RESTART
} GuardState;

#define GUARD_STATUS_VERSION 0x44473033u

/* Sent over IPC: must stay within 64 bytes. */
typedef struct {
    uint32_t state;
    uint32_t last_error;
    uint32_t profiles;
    uint32_t profiles_ok;
    int32_t ipv6_on;       /* saved networks with IPv6 on, -1 if unknown */
    uint32_t version;      /* GUARD_STATUS_VERSION */
} GuardStatus;

/* Raw set:sys network entries on Switch 2: 0x1D0 bytes each (libnx's Switch 1
 * struct is 0x1B0). Found by comparing dumps with IPv6 on and off: bit 2 of
 * the connection flags at 0x50 is set while IPv6 is on. */
#define NETWORK_ENTRY_SIZE 0x1D0
#define NETWORK_MAX 16
#define NETWORK_IPV6_FLAG 0x04

/* Returns how many of the entries have IPv6 on, or -1 if the data does not
 * look like `total` entries of the expected layout. With `clear`, turns those
 * flags off. `data` must hold NETWORK_MAX + 1 entries, unused ones zeroed. */
static inline int ipv6_scan(uint8_t *data, int total, bool clear) {
    static const uint8_t no_id[16];
    if (total < 0 || total > NETWORK_MAX) return -1;
    for (int i = 0; i <= total; i++) {
        const uint8_t *e = data + (size_t)i * NETWORK_ENTRY_SIZE;
        bool used = memcmp(e + 0x40, no_id, 16) != 0;
        unsigned mtu = e[0x1CC] | e[0x1CD] << 8;
        if (used != (i < total)) return -1;
        if (used && (e[0x7C] > 32 || (mtu && (mtu < 576 || mtu > 1500)))) return -1;
    }
    int on = 0;
    for (int i = 0; i < total; i++) {
        uint8_t *flags = data + (size_t)i * NETWORK_ENTRY_SIZE + 0x50;
        if (!(*flags & NETWORK_IPV6_FLAG)) continue;
        on++;
        if (clear) *flags &= (uint8_t)~NETWORK_IPV6_FLAG;
    }
    return on;
}

/* Strict dotted IPv4. Rejects 0.0.0.0, loopback and multicast. */
static inline bool parse_ipv4(const char *s, uint8_t out[4]) {
    for (int i = 0; i < 4; i++) {
        int value = 0, digits = 0;
        while (*s >= '0' && *s <= '9' && digits < 3) {
            value = value * 10 + (*s++ - '0');
            digits++;
        }
        if (!digits || value > 255) return false;
        out[i] = (uint8_t)value;
        if (i < 3 && *s++ != '.') return false;
    }
    return *s == '\0' && out[0] != 0 && out[0] != 127 && out[0] < 224;
}

static inline bool config_servers(const GuardConfig *c, uint8_t a[4], uint8_t b[4]) {
    const char *first = "207.246.121.77", *second = "163.172.141.219";
    if (c->mode == MODE_NOT_USA) {
        first = "163.172.141.219";
        second = "207.246.121.77";
    } else if (c->mode == MODE_CUSTOM) {
        first = c->custom1;
        second = c->custom2;
    }
    return parse_ipv4(first, a) && parse_ipv4(second, b);
}

/* A missing file gives the defaults (disabled). */
static inline void config_load(const char *path, GuardConfig *c) {
    memset(c, 0, sizeof(*c));
    c->mode = MODE_USA;
    FILE *f = fopen(path, "r");
    if (!f) return;
    char line[64];
    while (fgets(line, sizeof(line), f)) {
        line[strcspn(line, "\r\n")] = '\0';
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq++ = '\0';
        if (!strcmp(line, "enabled")) c->enabled = !strcmp(eq, "1");
        else if (!strcmp(line, "disable_ipv6")) c->disable_ipv6 = !strcmp(eq, "1");
        else if (!strcmp(line, "mode"))
            c->mode = !strcmp(eq, "custom") ? MODE_CUSTOM :
                      !strcmp(eq, "notusa") ? MODE_NOT_USA : MODE_USA;
        else if (!strcmp(line, "custom1")) snprintf(c->custom1, sizeof(c->custom1), "%s", eq);
        else if (!strcmp(line, "custom2")) snprintf(c->custom2, sizeof(c->custom2), "%s", eq);
    }
    fclose(f);
}

static inline bool config_save(const char *path, const GuardConfig *c) {
    static const char *names[] = { "usa", "notusa", "custom" };
    FILE *f = fopen(path, "w");
    if (!f) return false;
    bool ok = fprintf(f, "enabled=%d\ndisable_ipv6=%d\nmode=%s\ncustom1=%s\ncustom2=%s\n",
                      c->enabled, c->disable_ipv6, names[c->mode], c->custom1, c->custom2) > 0;
    return fclose(f) == 0 && ok;
}
