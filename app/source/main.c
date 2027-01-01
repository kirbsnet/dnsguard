/* DNS Guard: the settings app. */
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <switch.h>
#include <kaihen.h>
#include "../../common/shared.h"

#define SCREEN_W 1280
#define SCREEN_H 720
#define RGB(r, g, b) RGBA8_MAXALPHA(r, g, b)

#define C_BG       RGB(8, 24, 58)
#define C_HEADER   RGB(20, 80, 170)
#define C_PANEL    RGB(16, 44, 96)
#define C_BUTTON   RGB(30, 72, 140)
#define C_FOCUS    RGB(110, 200, 255)
#define C_ACCENT   RGB(40, 140, 255)
#define C_TEXT     RGB(240, 248, 255)
#define C_DIM      RGB(150, 180, 220)
#define C_GOOD     RGB(90, 230, 170)
#define C_BAD      RGB(255, 120, 130)

enum { ITEM_SWITCH, ITEM_MODE, ITEM_DNS1, ITEM_DNS2, ITEM_IPV6, ITEM_TEST, ITEM_COUNT };

typedef struct { int x, y, w, h; } Rect;

static const Rect RECTS[ITEM_COUNT] = {
    { 80, 130, 520, 70 }, { 80, 230, 520, 70 }, { 80, 330, 520, 70 },
    { 80, 420, 520, 70 }, { 80, 515, 520, 60 }, { 80, 590, 520, 50 },
};
static const char *MODE_NAMES[MODE_COUNT] = { "USA", "NOT USA", "CUSTOM" };

static Framebuffer g_fb;
static u32 *g_pixels;
static u32 g_stride;
static GuardConfig g_config;
static GuardStatus g_status;
static bool g_running;           /* the plugin answered */
static int g_focus, g_drop_focus;
static bool g_dropdown;
static char g_message[96];
static char g_results[10][64];
static u32 g_colors[10];
static int g_result_count;

/* ---- drawing ---- */

static void fill(int x, int y, int w, int h, u32 color) {
    for (int py = y < 0 ? 0 : y; py < y + h && py < SCREEN_H; py++)
        for (int px = x < 0 ? 0 : x; px < x + w && px < SCREEN_W; px++)
            g_pixels[py * g_stride + px] = color;
}

/* Uses the console's built-in 16x16 font, spaced by each glyph's width. */
static void text(int x, int y, int scale, u32 color, const char *s) {
    const u16 *font = consoleGetDefault()->font.gfx;
    for (; *s; s++) {
        const u16 *glyph = font + 16 * (u8)*s;
        u16 used = 0;
        for (int row = 0; row < 16; row++) used |= glyph[row];
        if (!used) {          /* space */
            x += 7 * scale;
            continue;
        }
        int left = 0, right = 15;
        while (!(used & (0x8000 >> left))) left++;
        while (!(used & (0x8000 >> right))) right--;
        for (int row = 0; row < 16; row++)
            for (int col = left; col <= right; col++)
                if (glyph[row] & (0x8000 >> col))
                    fill(x + (col - left) * scale, y + row * scale, scale, scale, color);
        x += (right - left + 3) * scale;
    }
}

static void box(Rect r, u32 color, bool focused) {
    if (focused) fill(r.x - 4, r.y - 4, r.w + 8, r.h + 8, C_FOCUS);
    fill(r.x, r.y, r.w, r.h, color);
}

static const char *state_name(u32 state, u32 *color) {
    *color = C_BAD;
    switch (state) {
    case STATE_OFF: *color = C_DIM; return "Off";
    case STATE_PROTECTED: *color = C_GOOD; return "Protected";
    case STATE_BLOCKED: return "Wi-Fi blocked";
    case STATE_WIRED_UNSAFE: return "UNSAFE: unplug LAN cable";
    case STATE_ERROR: return "Plugin error";
    case STATE_RESTART: return "Restart console";
    default: *color = C_DIM; return "Starting";
    }
}

static void draw(void) {
    u32 stride_bytes;
    g_pixels = framebufferBegin(&g_fb, &stride_bytes);
    g_stride = stride_bytes / sizeof(u32);
    char line[96];

    fill(0, 0, SCREEN_W, SCREEN_H, C_BG);
    fill(0, 0, SCREEN_W, 90, C_HEADER);
    text(80, 29, 2, C_TEXT, "DNS Guard");

    box(RECTS[ITEM_SWITCH], C_BUTTON, g_focus == ITEM_SWITCH);
    text(100, 148, 2, C_TEXT, "Protection");
    fill(440, 147, 130, 36, g_config.enabled ? C_ACCENT : C_PANEL);
    fill(g_config.enabled ? 524 : 444, 151, 42, 28, C_TEXT);
    text(g_config.enabled ? 456 : 510, 157, 1, C_TEXT, g_config.enabled ? "ON" : "OFF");

    box(RECTS[ITEM_MODE], C_BUTTON, g_focus == ITEM_MODE);
    snprintf(line, sizeof(line), "Region: %s", MODE_NAMES[g_config.mode]);
    text(100, 248, 2, C_TEXT, line);
    text(560, 248, 2, C_TEXT, "v");

    if (g_config.mode == MODE_CUSTOM) {
        const char *values[2] = { g_config.custom1, g_config.custom2 };
        for (int i = 0; i < 2; i++) {
            Rect r = RECTS[ITEM_DNS1 + i];
            box(r, C_PANEL, g_focus == ITEM_DNS1 + i);
            snprintf(line, sizeof(line), "DNS %d: %s", i + 1,
                     values[i][0] ? values[i] : "(tap to type)");
            text(r.x + 20, r.y + 18, 2, C_TEXT, line);
        }
    } else {
        u8 a[4], b[4];
        config_servers(&g_config, a, b);
        snprintf(line, sizeof(line), "DNS 1: %u.%u.%u.%u", a[0], a[1], a[2], a[3]);
        text(80, 340, 2, C_DIM, line);
        snprintf(line, sizeof(line), "DNS 2: %u.%u.%u.%u", b[0], b[1], b[2], b[3]);
        text(80, 390, 2, C_DIM, line);
    }

    box(RECTS[ITEM_TEST], C_ACCENT, g_focus == ITEM_TEST);
    text(260, 599, 2, C_TEXT, "Run test");
    box(RECTS[ITEM_IPV6], C_BUTTON, g_focus == ITEM_IPV6);
    text(100, 529, 2, C_TEXT, "Disable IPv6");
    fill(440, 527, 130, 36, g_config.disable_ipv6 ? C_ACCENT : C_PANEL);
    fill(g_config.disable_ipv6 ? 524 : 444, 531, 42, 28, C_TEXT);
    text(g_config.disable_ipv6 ? 456 : 510, 537, 1, C_TEXT, g_config.disable_ipv6 ? "ON" : "OFF");

    fill(660, 130, 560, 480, C_PANEL);
    u32 color = C_BAD;
    const char *status = g_running ? state_name(g_status.state, &color) : "Plugin not running";
    text(680, 148, 2, color, status);
    if (g_running) {
        snprintf(line, sizeof(line), "Saved networks OK: %u/%u", g_status.profiles_ok, g_status.profiles);
        text(680, 186, 1, C_DIM, line);
        snprintf(line, sizeof(line), "Last error: 0x%08X", g_status.last_error);
        text(680, 208, 1, C_DIM, line);
    }
    for (int i = 0; i < g_result_count; i++)
        text(680, 240 + i * 34, 1, g_colors[i], g_results[i]);

    if (g_dropdown) {
        for (int i = 0; i < MODE_COUNT; i++) {
            Rect r = { 80, 300 + i * 66, 520, 66 };
            fill(r.x, r.y, r.w, r.h, i == g_drop_focus ? C_ACCENT : C_HEADER);
            text(r.x + 20, r.y + 16, 2, C_TEXT, MODE_NAMES[i]);
        }
    }

    text(80, 654, 1, C_TEXT, g_message);
    text(80, 686, 1, C_DIM, "D-Pad: move   A / tap: select   B: back   +: exit");
    framebufferEnd(&g_fb);
}

/* ---- plugin ---- */

static Result open_hen(Service *hen) {
    Service ro = {0};
    Result rc = kaihenGetRoSession(&ro);
    return R_SUCCEEDED(rc) ? kaihenOpenHomebrewSession(&ro, hen) : rc;
}

static void refresh_status(void) {
    Service hen = {0}, plugin = {0};
    HenPluginName name = {0};
    snprintf(name.name, sizeof(name.name), "%s", PLUGIN_NAME);
    g_running = false;
    if (R_FAILED(open_hen(&hen))) return;
    if (R_SUCCEEDED(henOpenPlugin(&hen, &name, &plugin))) {
        GuardStatus status;
        if (R_SUCCEEDED(serviceDispatchOut(&plugin, 0, status))) {
            if (status.version != GUARD_STATUS_VERSION) {
                status.ipv6_on = -1;
                snprintf(g_message, sizeof(g_message), "Turn Protection off and on to update the plugin.");
            }
            g_status = status;
            g_running = true;
        }
        serviceClose(&plugin);
    }
    serviceClose(&hen);
}

/* Writes through a temporary file, so a failed copy keeps the old plugin. */
static bool copy_file(const char *from, const char *to) {
    char temp[128];
    snprintf(temp, sizeof(temp), "%s.tmp", to);
    FILE *in = fopen(from, "rb");
    if (!in) return false;
    FILE *out = fopen(temp, "wb");
    if (!out) {
        fclose(in);
        return false;
    }
    char buffer[4096];
    size_t n;
    bool ok = true;
    while ((n = fread(buffer, 1, sizeof(buffer), in)) > 0)
        ok = ok && fwrite(buffer, 1, n, out) == n;
    ok = ok && !ferror(in);
    fclose(in);
    ok = fclose(out) == 0 && ok;
    if (!ok) {
        remove(temp);
        return false;
    }
    remove(to);
    return rename(temp, to) == 0;
}

static bool same_file(const char *first, const char *second) {
    FILE *a = fopen(first, "rb"), *b = fopen(second, "rb");
    bool same = a && b;
    while (same) {
        char x[1024], y[1024];
        size_t n = fread(x, 1, sizeof(x), a), m = fread(y, 1, sizeof(y), b);
        same = n == m && !memcmp(x, y, n) && !ferror(a) && !ferror(b);
        if (!n) break;
    }
    if (a) fclose(a);
    if (b) fclose(b);
    return same;
}

static Result start_plugin(void) {
    Service hen = {0};
    HenPluginName name = {0};
    snprintf(name.name, sizeof(name.name), "%s", PLUGIN_NAME);
    Result rc = open_hen(&hen);
    if (R_FAILED(rc)) return rc;
    rc = henRunPluginAction(&hen, &name,
                            g_running ? HenPluginAction_Restart : HenPluginAction_Start);
    serviceClose(&hen);
    return rc;
}

static void toggle(void) {
    u8 a[4], b[4];
    if (!g_config.enabled && !config_servers(&g_config, a, b)) {
        snprintf(g_message, sizeof(g_message), "Type two valid DNS addresses first.");
        return;
    }
    g_config.enabled = !g_config.enabled;
    if (!config_save(GUARD_CONFIG, &g_config)) {
        g_config.enabled = !g_config.enabled;
        snprintf(g_message, sizeof(g_message), "Could not save to the SD card.");
        return;
    }
    if (g_config.enabled) {
        mkdir("sdmc:/kaihen/plugins", 0777);
        mkdir(PLUGIN_DIR, 0777);
        remove(PLUGIN_MANUAL);   /* start at boot */
        refresh_status();
        if (g_running && same_file("romfs:/dnsguard.nso", PLUGIN_NSO)) {
            snprintf(g_message, sizeof(g_message), "Protection on.");
            return;
        }
        if (!copy_file("romfs:/dnsguard.nso", PLUGIN_NSO)) {
            snprintf(g_message, sizeof(g_message), "Could not install the plugin.");
            return;
        }
        Result rc = start_plugin();
        if (R_FAILED(rc))
            snprintf(g_message, sizeof(g_message), "Installed, start failed 0x%08X. Reboot, reload kaiHEN.", rc);
        else
            snprintf(g_message, sizeof(g_message), "Plugin installed and starting.");
    } else {
        mkdir(PLUGIN_DIR "/flags", 0777);
        FILE *f = fopen(PLUGIN_MANUAL, "w");   /* do not start at boot */
        if (f) fclose(f);
        snprintf(g_message, sizeof(g_message), g_running ?
                 "Off. Saved DNS settings stay as they are." :
                 "Off. If Wi-Fi is still off, turn it on in System Settings.");
    }
}

static void toggle_ipv6(void) {
    g_config.disable_ipv6 = !g_config.disable_ipv6;
    if (!config_save(GUARD_CONFIG, &g_config)) {
        g_config.disable_ipv6 = !g_config.disable_ipv6;
        snprintf(g_message, sizeof(g_message), "Could not save to the SD card.");
        return;
    }
    snprintf(g_message, sizeof(g_message), !g_config.disable_ipv6 ? "IPv6 settings will be left as they are." :
             g_config.enabled ? "If IPv6 was on, Wi-Fi goes off until you restart." : "Applies when Protection is on.");
}

static void type_dns(char *value, size_t size) {
    SwkbdConfig keyboard;
    char typed[16] = {0};
    if (R_FAILED(swkbdCreate(&keyboard, 0))) {
        snprintf(g_message, sizeof(g_message), "The keyboard could not open.");
        return;
    }
    swkbdConfigMakePresetDefault(&keyboard);
    swkbdConfigSetGuideText(&keyboard, "IPv4 address, for example 192.168.1.10");
    swkbdConfigSetInitialText(&keyboard, value);
    swkbdConfigSetStringLenMax(&keyboard, 15);
    Result rc = swkbdShow(&keyboard, typed, sizeof(typed));
    swkbdClose(&keyboard);
    if (R_FAILED(rc)) return;   /* cancelled */
    u8 ip[4];
    if (!parse_ipv4(typed, ip)) {
        snprintf(g_message, sizeof(g_message), "'%s' is not a usable IPv4 address.", typed);
        return;
    }
    snprintf(value, size, "%s", typed);
    g_message[0] = '\0';
    config_save(GUARD_CONFIG, &g_config);
}

/* ---- tester ---- */

static void result(u32 color, const char *format, ...) {
    if (g_result_count >= 10) return;
    va_list args;
    va_start(args, format);
    vsnprintf(g_results[g_result_count], sizeof(g_results[0]), format, args);
    va_end(args);
    g_colors[g_result_count++] = color;
}

/* Looks a name up the way any program on the console would. */
static void test_name(const char *host, bool must_be_local) {
    struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM };
    struct addrinfo *list = NULL;
    if (getaddrinfo(host, NULL, &hints, &list) != 0) {
        result(C_BAD, "FAIL %s: no answer", host);
        return;
    }
    bool leaked = false, ipv6_leak = false;
    for (struct addrinfo *e = list; e; e = e->ai_next) {
        if (e->ai_family == AF_INET) {
            u32 ip = ntohl(((struct sockaddr_in *)e->ai_addr)->sin_addr.s_addr);
            if ((ip >> 24) != 127 && ip != 0) leaked = true;
        } else if (e->ai_family == AF_INET6) {
            const u8 *ip = ((struct sockaddr_in6 *)e->ai_addr)->sin6_addr.s6_addr;
            static const u8 zero[15] = {0};
            if (memcmp(ip, zero, 15) || ip[15] > 1) ipv6_leak = true;
        }
    }
    freeaddrinfo(list);
    if (!must_be_local) result(C_GOOD, "PASS %s answered", host);
    else if (ipv6_leak) result(C_BAD, "FAIL IPv6 leak: turn IPv6 off");
    else if (leaked) result(C_BAD, "FAIL %s is NOT blocked", host);
    else result(C_GOOD, "PASS %s is blocked", host);
}

static void run_test(void) {
    g_result_count = 0;
    refresh_status();
    result(g_running ? C_GOOD : C_BAD, g_running ? "PASS plugin is running" : "FAIL plugin is not running");

    if (g_running && g_status.state == STATE_RESTART) result(C_BAD, "FAIL restart to finish disabling IPv6");
    else if (g_running && g_status.ipv6_on == 0) result(C_GOOD, "PASS IPv6 is off on saved networks");
    else if (g_running && g_status.ipv6_on > 0) result(C_BAD, "FAIL IPv6 is on: %d network(s)", g_status.ipv6_on);
    else result(C_DIM, "SKIP could not read the IPv6 setting");

    u8 a[4], b[4];
    u32 ip = 0, mask, gateway, dns1 = 0, dns2 = 0;
    if (!config_servers(&g_config, a, b)) {
        result(C_BAD, "FAIL custom DNS is not valid");
        return;
    }
    if (R_FAILED(nifmGetCurrentIpConfigInfo(&ip, &mask, &gateway, &dns1, &dns2)) || !ip) {
        result(C_DIM, "SKIP not connected, nothing to look up");
        return;
    }
    if (memcmp(&dns1, a, 4) || memcmp(&dns2, b, 4)) {
        const u8 *now = (const u8 *)&dns1;
        result(C_BAD, "FAIL in use: %u.%u.%u.%u", now[0], now[1], now[2], now[3]);
        return;   /* do not look up Nintendo names through the wrong server */
    }
    result(C_GOOD, "PASS connection uses the chosen DNS");

    result(C_DIM, "Looking up names...");
    draw();
    g_result_count--;
    if (R_FAILED(socketInitializeDefault())) {
        result(C_BAD, "FAIL sockets unavailable");
        return;
    }
    /* 90dns.test exists only on 90DNS servers. */
    test_name("90dns.test", false);
    test_name("example.nintendo.com", true);
    test_name("example.nintendo.net", true);
    socketExit();
}

/* ---- input ---- */

static bool visible(int item) {
    return (item != ITEM_DNS1 && item != ITEM_DNS2) || g_config.mode == MODE_CUSTOM;
}

static void activate(int item) {
    switch (item) {
    case ITEM_SWITCH: toggle(); break;
    case ITEM_MODE: g_dropdown = true; g_drop_focus = g_config.mode; break;
    case ITEM_DNS1: type_dns(g_config.custom1, sizeof(g_config.custom1)); break;
    case ITEM_DNS2: type_dns(g_config.custom2, sizeof(g_config.custom2)); break;
    case ITEM_TEST: run_test(); break;
    case ITEM_IPV6: toggle_ipv6(); break;
    }
}

static void choose_mode(int mode) {
    g_config.mode = (GuardMode)mode;
    g_dropdown = false;
    g_result_count = 0;
    u8 a[4], b[4];
    g_message[0] = '\0';
    if (g_config.enabled && !config_servers(&g_config, a, b))
        snprintf(g_message, sizeof(g_message), "Wi-Fi stays blocked until both DNS addresses are typed.");
    config_save(GUARD_CONFIG, &g_config);
}

static bool inside(Rect r, int x, int y) {
    return x >= r.x && x < r.x + r.w && y >= r.y && y < r.y + r.h;
}

int main(void) {
    padConfigureInput(1, HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);
    hidInitializeTouchScreen();

    if (R_FAILED(framebufferCreate(&g_fb, nwindowGetDefault(), SCREEN_W, SCREEN_H,
                                   PIXEL_FORMAT_RGBA_8888, 2)))
        return 1;
    framebufferMakeLinear(&g_fb);

    Result romfs = romfsInit();
    Result nifm = nifmInitialize(NifmServiceType_User);
    mkdir("sdmc:/config", 0777);
    mkdir(GUARD_DIR, 0777);
    config_load(GUARD_CONFIG, &g_config);
    if (R_FAILED(romfs) || R_FAILED(nifm))
        snprintf(g_message, sizeof(g_message), "Startup error: romfs 0x%08X nifm 0x%08X", romfs, nifm);

    bool touching = false;
    u32 frame = 0;
    while (appletMainLoop()) {
        padUpdate(&pad);
        u64 down = padGetButtonsDown(&pad);
        if (down & HidNpadButton_Plus) break;
        if (frame++ % 60 == 0) refresh_status();

        HidTouchScreenState touch = {0};
        hidGetTouchScreenStates(&touch, 1);
        bool tapped = touch.count > 0 && !touching;
        touching = touch.count > 0;
        int tx = tapped ? (int)touch.touches[0].x : 0;
        int ty = tapped ? (int)touch.touches[0].y : 0;

        if (g_dropdown) {
            if (down & HidNpadButton_AnyUp) g_drop_focus = (g_drop_focus + MODE_COUNT - 1) % MODE_COUNT;
            if (down & HidNpadButton_AnyDown) g_drop_focus = (g_drop_focus + 1) % MODE_COUNT;
            if (down & HidNpadButton_A) choose_mode(g_drop_focus);
            if (down & HidNpadButton_B) g_dropdown = false;
            if (tapped) {
                Rect list = { 80, 300, 520, 66 * MODE_COUNT };
                if (inside(list, tx, ty)) choose_mode((ty - 300) / 66);
                else g_dropdown = false;
            }
        } else {
            int step = (down & HidNpadButton_AnyDown) ? 1 :
                       (down & HidNpadButton_AnyUp) ? ITEM_COUNT - 1 : 0;
            if (step)
                do g_focus = (g_focus + step) % ITEM_COUNT; while (!visible(g_focus));
            if (down & HidNpadButton_A) activate(g_focus);
            if (tapped)
                for (int i = 0; i < ITEM_COUNT; i++)
                    if (visible(i) && inside(RECTS[i], tx, ty)) {
                        g_focus = i;
                        activate(i);
                        break;
                    }
        }
        draw();
    }

    nifmExit();
    romfsExit();
    framebufferClose(&g_fb);
    return 0;
}
