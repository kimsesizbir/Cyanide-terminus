//
//  hotspot_ttl.h
//  Cyanide
//
//  Default IPv4 TTL (net.inet.ip.ttl, ip_defttl in bsd/netinet/ip_input.c).
//  The kernel default is 64; 63 makes the phone's own traffic match traffic
//  forwarded from a tethered device. Needs live kernel R/W (Terminus); the
//  value resets to 64 on reboot.
//

#ifndef hotspot_ttl_h
#define hotspot_ttl_h

#include <stdbool.h>

// Current ip_defttl, or -1 when kernel access isn't active or the read is
// implausible (wrong address/profile -> refuse to report a value).
int hotspot_ttl_current(void);

// Writes ip_defttl after verifying the current value is a plausible TTL,
// then reads it back. False when the write could not be verified.
bool hotspot_ttl_set(int ttl);

#endif /* hotspot_ttl_h */
