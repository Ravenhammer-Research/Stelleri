/* Build-time compat for vendored hostap on FreeBSD (not vendored source). */
#pragma once
#ifdef __FreeBSD__
#include <net/ethernet.h>
#ifndef ETH_P_802_3
#define ETH_P_802_3 0x0004
#endif
#endif
