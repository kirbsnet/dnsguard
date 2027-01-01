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
    GuardMode mode;
    char custom1[16], custom2[16];
} GuardConfig;

typedef enum {
    STATE_STARTING, STATE_OFF, STATE_PROTECTED, STATE_BLOCKED,
    STATE_WIRED_UNSAFE, STATE_ERROR
} GuardState;

/* Sent over IPC: must stay within 64 bytes. */
typedef struct {
    uint32_t state;
    uint32_t last_error;
    uint32_t profiles;
    uint32_t profiles_ok;
    uint32_t dumps;        /* dumps saved since the plugin started */
    uint32_t dump_error;
} GuardStatus;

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
    bool ok = fprintf(f, "enabled=%d\nmode=%s\ncustom1=%s\ncustom2=%s\n",
                      c->enabled, names[c->mode], c->custom1, c->custom2) > 0;
    return fclose(f) == 0 && ok;
}
