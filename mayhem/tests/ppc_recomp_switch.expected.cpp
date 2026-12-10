#include "ppc_recomp_shared.h"

__attribute__((alias("__imp___xstart"))) PPC_WEAK_FUNC(_xstart);
PPC_FUNC_IMPL(__imp___xstart) {
	PPC_FUNC_PROLOGUE();
	// mflr r12
	ctx.r12.u64 = ctx.lr;
	// bl 0x82001010
	ctx.lr = 0x82001008;
	sub_82001010(ctx, base);
	// mtlr r12
	ctx.lr = ctx.r12.u64;
	// blr 
	return;
}

__attribute__((alias("__imp__sub_82001010"))) PPC_WEAK_FUNC(sub_82001010);
PPC_FUNC_IMPL(__imp__sub_82001010) {
	PPC_FUNC_PROLOGUE();
	// cmplwi cr6,r3,3
	ctx.cr6.compare<uint32_t>(ctx.r3.u32, 3, ctx.xer);
	// bgt cr6,0x82001038
	if (ctx.cr6.gt) goto loc_82001038;
	// lis r11,-32256
	ctx.r11.s64 = -2113929216;
	// addi r11,r11,12288
	ctx.r11.s64 = ctx.r11.s64 + 12288;
	// rlwinm r0,r3,2,0,29
	ctx.r0.u64 = __builtin_rotateleft64(ctx.r3.u32 | (ctx.r3.u64 << 32), 2) & 0xFFFFFFFC;
	// lwzx r0,r11,r0
	ctx.r0.u64 = PPC_LOAD_U32(ctx.r11.u32 + ctx.r0.u32);
	// mtctr r0
	ctx.ctr.u64 = ctx.r0.u64;
	// bctr 
	switch (ctx.r3.u64) {
	case 0:
		goto loc_82001030;
	case 1:
		goto loc_82001030;
	case 2:
		goto loc_82001038;
	case 3:
		goto loc_82001038;
	default:
		__builtin_unreachable();
	}
loc_82001030:
	// li r3,10
	ctx.r3.s64 = 10;
	// blr 
	return;
loc_82001038:
	// li r3,0
	ctx.r3.s64 = 0;
	// blr 
	return;
}

