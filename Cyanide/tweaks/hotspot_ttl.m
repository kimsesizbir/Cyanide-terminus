//
//  hotspot_ttl.m
//  Cyanide
//

#import "hotspot_ttl.h"
#import "../kexploit/kexploit_opa334.h"
#import "../kexploit/krw.h"
#import "../LogTextView.h"
#import <Foundation/Foundation.h>
#include <stdio.h>

// ip_defttl in com.apple.kernel (bsd/netinet/ip_input.c, the "ttl" sysctl,
// "Maximum TTL on IP packets"), from the iPhone15,2 / iOS 27.2 (24B119)
// kernelcache. Unslid address: add g_kernel_slide at runtime. Confirmed
// against udp_attach (inp->inp_vflag |= INP_IPV4;
// inp->inp_ip_ttl = (uint8_t)ip_defttl).
static const uint64_t kHotspotTTLUnslidAddress = 0xfffffff00acf5de8ULL;

static bool hotspot_ttl_plausible(uint32_t value)
{
    return value > 0 && value <= 255;
}

static bool hotspot_ttl_address(uint64_t *out)
{
    if (!out) return false;
    if (!kexploit_krw_ready()) {
        printf("[HOTSPOTTTL] kernel access isn't active\n");
        return false;
    }
    if (g_kernel_slide == 0) {
        printf("[HOTSPOTTTL] kernel slide is 0\n");
        return false;
    }
    *out = kHotspotTTLUnslidAddress + g_kernel_slide;
    return true;
}

int hotspot_ttl_current(void)
{
    uint64_t addr = 0;
    if (!hotspot_ttl_address(&addr)) return -1;
    uint32_t value = kread32(addr);
    if (!hotspot_ttl_plausible(value)) {
        printf("[HOTSPOTTTL] implausible ip_defttl %u at %#llx - refusing\n", value, addr);
        log_user("[HOTSPOTTTL] Implausible value %u read at %#llx - refusing.\n", value, addr);
        return -1;
    }
    printf("[HOTSPOTTTL] ip_defttl=%u at %#llx\n", value, addr);
    return (int)value;
}

bool hotspot_ttl_set(int ttl)
{
    if (!hotspot_ttl_plausible((uint32_t)ttl)) return false;
    uint64_t addr = 0;
    if (!hotspot_ttl_address(&addr)) return false;

    uint32_t before = kread32(addr);
    if (!hotspot_ttl_plausible(before)) {
        printf("[HOTSPOTTTL] refusing write: implausible current value %u at %#llx\n", before, addr);
        log_user("[HOTSPOTTTL] Refusing write: current value %u is implausible.\n", before);
        return false;
    }
    kwrite32(addr, (uint32_t)ttl);
    uint32_t after = kread32(addr);
    printf("[HOTSPOTTTL] ip_defttl %u -> %u (read back %u) at %#llx\n",
           before, (unsigned)ttl, after, addr);
    log_user("[HOTSPOTTTL] Default IPv4 TTL %u -> %u (read back %u).\n",
             before, (unsigned)ttl, after);
    return after == (uint32_t)ttl;
}
