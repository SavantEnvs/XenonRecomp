#include "ppc_recomp_shared.h"

PPCFuncMapping PPCFuncMappings[] = {
	{ 0x82001000, _xstart },
	{ 0x82001010, sub_82001010 },
	{ 0, nullptr }
};
