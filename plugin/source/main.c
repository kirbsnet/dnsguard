/* DNS Guard: kaiHEN plugin. Once a second it makes every saved network use the
 * chosen DNS servers, and turns Wi-Fi off while that cannot be confirmed. */
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <switch.h>
#include <kaihen/plugin.h>
#include "../../common/shared.h"

u32 __nx_applet_type = AppletType_None;
size_t __nx_heap_size = 0x200000;
void __appInit(void) {}
void __appExit(void) {}

#define MAX_PROFILES 16

static Mutex g_lock;
static GuardStatus g_status = { .ipv6_on = -1 };
static Result on_command(u32 id, const void *in, size_t in_size, void *out,
                         size_t *out_size, void *context) {
    (void)in; (void)in_size; (void)context;
    if (id != 0) return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    mutexLock(&g_lock);
    memcpy(out, &g_status, sizeof(g_status));
    mutexUnlock(&g_lock);
    *out_size = sizeof(g_status);
    return 0;
}

/* Refuse to write back data that does not look like a profile, in case the
 * layout differs on a newer firmware. */
static bool profile_sane(const NifmNetworkProfileData *p) {
    const NifmIpSettingData *ip = &p->ip_setting_data;
    return ip->ip_address_setting.is_automatic <= 1 &&
           ip->dns_setting.is_automatic <= 1 &&
           ip->proxy_setting.enabled <= 1 &&
           p->wireless_setting_data.ssid_len <= 32 &&
           (ip->mtu == 0 || (ip->mtu >= 576 && ip->mtu <= 1500));
}

static bool profile_matches(const NifmNetworkProfileData *p, const u8 a[4], const u8 b[4]) {
    const NifmDnsSetting *d = &p->ip_setting_data.dns_setting;
    return !d->is_automatic && !memcmp(d->primary_dns_server.addr, a, 4) &&
           !memcmp(d->secondary_dns_server.addr, b, 4);
}

/* Returns true when the saved profile verifiably has the servers. */
static bool fix_profile(Uuid uuid, const u8 a[4], const u8 b[4], bool *changed, Result *error) {
    NifmNetworkProfileData p;
    Result rc = nifmGetNetworkProfile(uuid, &p);
    if (R_FAILED(rc) || !profile_sane(&p) || memcmp(&p.uuid, &uuid, sizeof(uuid))) {
        *error = rc ? rc : MAKERESULT(Module_Libnx, LibnxError_BadInput);
        return false;
    }
    if (profile_matches(&p, a, b)) return true;

    NifmDnsSetting *d = &p.ip_setting_data.dns_setting;
    d->is_automatic = 0;
    memcpy(d->primary_dns_server.addr, a, 4);
    memcpy(d->secondary_dns_server.addr, b, 4);
    Uuid written = uuid;
    rc = nifmSetNetworkProfile(&p, &written);
    if (R_SUCCEEDED(rc)) rc = nifmGetNetworkProfile(uuid, &p);
    if (R_FAILED(rc)) {
        *error = rc;
        return false;
    }
    *changed = true;
    return profile_matches(&p, a, b);
}

/* Turns Wi-Fi back on only if this plugin turned it off. */
static void release_wifi(Result *error) {
    if (access(GUARD_MARKER, F_OK) != 0) return;
    Result rc = nifmSetWirelessCommunicationEnabled(true);
    if (R_SUCCEEDED(rc)) remove(GUARD_MARKER);
    else *error = rc;
}

/* One spare entry, which must stay empty: it confirms the entry size. */
static u8 g_networks[(NETWORK_MAX + 1) * NETWORK_ENTRY_SIZE];

static Result read_networks(s32 *total) {
    memset(g_networks, 0, sizeof(g_networks));
    return serviceDispatchOut(setsysGetServiceSession(), 2, *total,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
        .buffers = { { g_networks, sizeof(g_networks) } });
}

/* Returns how many saved networks have IPv6 on, or -1 if that is unknown.
 * With `disable`, turns it off first, which rewrites the saved network list. */
static int check_ipv6(bool disable, bool *changed, Result *error) {
    Result rc = setsysInitialize();
    if (R_FAILED(rc)) {
        *error = rc;
        return -1;
    }
    s32 total = 0;
    int on = -1;
    rc = read_networks(&total);
    if (R_SUCCEEDED(rc)) on = ipv6_scan(g_networks, total, disable);
    if (disable && on > 0) {
        s32 written = total;
        rc = serviceDispatch(setsysGetServiceSession(), 1,
            .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_In },
            .buffers = { { g_networks, (size_t)written * NETWORK_ENTRY_SIZE } });
        on = -1;
        if (R_SUCCEEDED(rc)) rc = read_networks(&total);
        if (R_SUCCEEDED(rc) && total == written) on = ipv6_scan(g_networks, total, false);
        *changed = true;
    }
    memset(g_networks, 0, sizeof(g_networks));   /* holds passwords */
    setsysExit();
    if (on < 0) *error = rc ? rc : MAKERESULT(Module_Libnx, LibnxError_BadInput);
    return on;
}

/* Returns false when Wi-Fi could not be turned off. */
static bool block_wifi(Result *error) {
    bool on = false;
    if (R_SUCCEEDED(nifmIsWirelessCommunicationEnabled(&on)) && !on) return true;
    FILE *f = fopen(GUARD_MARKER, "w");
    if (f) fclose(f);
    Result rc = nifmSetWirelessCommunicationEnabled(false);
    if (R_FAILED(rc)) *error = rc;
    return R_SUCCEEDED(rc);
}

static void enforce(GuardStatus *s) {
    static u32 retry_wait;   /* seconds before Wi-Fi is tried again */
    /* Set once IPv6 settings are rewritten: the console keeps using the old
     * value until it restarts, which also restarts this plugin. */
    static bool restart_needed;
    static u32 bad_seconds;  /* how long the live DNS has been wrong */
    GuardConfig config;
    config_load(GUARD_CONFIG, &config);
    Result error = 0;
    memset(s, 0, sizeof(*s));

    if (!config.enabled) {
        retry_wait = bad_seconds = 0;
        release_wifi(&error);
        s->state = STATE_OFF;
        bool unused = false;
        Result ignored = 0;
        s->ipv6_on = check_ipv6(false, &unused, &ignored);
        s->last_error = error;
        return;
    }

    u8 a[4], b[4];
    bool valid = config_servers(&config, a, b);
    bool changed = false, profiles_good = false;

    if (valid) {
        NifmNetworkProfileBasicInfo list[MAX_PROFILES];
        s32 total = 0;
        Result rc = nifmEnumerateNetworkProfiles(NifmNetworkProfileType_User,
                                                 list, MAX_PROFILES, &total);
        if (R_SUCCEEDED(rc) && total >= 0 && total <= MAX_PROFILES) {
            for (s32 i = 0; i < total; i++)
                if (fix_profile(list[i].uuid, a, b, &changed, &error)) s->profiles_ok++;
            s->profiles = total;
            profiles_good = s->profiles_ok == s->profiles;
        } else {
            error = rc ? rc : MAKERESULT(Module_Libnx, LibnxError_BadInput);
        }
    }

    Result ipv6_error = 0;
    bool ipv6_written = false;
    s->ipv6_on = check_ipv6(config.disable_ipv6, &ipv6_written, &ipv6_error);
    if (ipv6_written) restart_needed = true;
    bool wait_restart = config.disable_ipv6 && restart_needed;
    if (config.disable_ipv6) {
        if (s->ipv6_on != 0) profiles_good = false;
        if (ipv6_error) error = ipv6_error;
    }

    /* The connection in use, which can lag behind the saved profile. */
    u32 ip, mask, gateway, dns1, dns2;
    bool connected = R_SUCCEEDED(nifmGetCurrentIpConfigInfo(&ip, &mask, &gateway, &dns1, &dns2)) && ip;
    bool live_good = !connected || (valid && !memcmp(&dns1, a, 4) && !memcmp(&dns2, b, 4));
    if (connected) bad_seconds = live_good ? 0 : bad_seconds + 1;

    NifmInternetConnectionType type = 0;
    bool wired = connected &&
                 R_SUCCEEDED(nifmGetInternetConnectionStatus(&type, NULL, NULL)) &&
                 type == NifmInternetConnectionType_Ethernet;

    if (!profiles_good || !live_good || wait_restart) {
        bool blocked = block_wifi(&error);
        /* A live mismatch with good profiles clears on reconnect. Wait, so
         * that a mismatch that stays does not flap Wi-Fi every second. */
        retry_wait = bad_seconds > 3 ? 60 : 3;
        s->state = wired ? STATE_WIRED_UNSAFE : !blocked ? STATE_ERROR :
                   wait_restart && profiles_good ? STATE_RESTART : STATE_BLOCKED;
    } else {
        if (changed) {  /* reconnect so that the new servers apply */
            block_wifi(&error);
            retry_wait = 2;
        }
        if (retry_wait) retry_wait--;
        else release_wifi(&error);
        s->state = access(GUARD_MARKER, F_OK) == 0 ? STATE_BLOCKED : STATE_PROTECTED;
    }
    s->last_error = error;
}

static int run(void *unused) {
    (void)unused;
    Handle ready = INVALID_HANDLE, control = INVALID_HANDLE, exit_event = INVALID_HANDLE;
    PluginService service = {0};

    Result rc = pluginRuntimeInitializeWithService(&ready, &control);
    if (R_FAILED(rc)) return rc;
    rc = pluginServiceStart(&service, control, on_command, NULL);
    if (R_SUCCEEDED(rc)) rc = pluginServiceAcceptExit(&service, &exit_event);
    if (R_SUCCEEDED(rc)) rc = svcSignalEvent(ready);

    if (R_SUCCEEDED(rc)) rc = fsInitialize();
    if (R_SUCCEEDED(rc)) rc = fsdevMountSdmc();

    /* nifm picks its commands by firmware version, which a plugin must set. */
    if (R_SUCCEEDED(rc)) rc = setsysInitialize();
    if (R_SUCCEEDED(rc)) {
        SetSysFirmwareVersion fw;
        rc = setsysGetFirmwareVersion(&fw);
        if (R_SUCCEEDED(rc)) hosversionSet(MAKEHOSVERSION(fw.major, fw.minor, fw.micro));
        setsysExit();
    }
    if (R_SUCCEEDED(rc)) rc = nifmInitialize(NifmServiceType_Admin);
    bool have_nifm = R_SUCCEEDED(rc);
    if (have_nifm) mkdir(GUARD_DIR, 0777);

    /* On failure, stay alive so that the app can show the error code. */
    while (service.started) {
        GuardStatus next = {0};
        if (have_nifm) enforce(&next);
        else {
            next.state = STATE_ERROR;
            next.last_error = rc;
            next.ipv6_on = -1;
        }
        next.version = GUARD_STATUS_VERSION;
        mutexLock(&g_lock);
        g_status = next;
        mutexUnlock(&g_lock);
        if (R_SUCCEEDED(svcWaitSynchronizationSingle(exit_event, 1000000000ULL))) break;
    }

    if (have_nifm) nifmExit();
    fsdevUnmountAll();
    fsExit();
    pluginServiceStop(&service);
    pluginRuntimeExit();
    return 0;
}

int main(void) {
    return pluginRunWithStack(run, NULL, 0);
}
