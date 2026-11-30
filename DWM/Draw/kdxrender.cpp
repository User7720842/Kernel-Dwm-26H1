#include "..\..\Crypt\Crypter.hpp"

#include "..\..\PDB Analyze\GloableInitialize.h"
#include "..\..\Utils\Utils.h"
#include "..\..\AsmCode\KernelAsm.h"
#include "..\..\R3Mem\R3Mem.h"
#include "..\..\RW\RW.h"
#include "kdxrender.h"
#include "InjectDwm.h"
#include "fontdata.h"
#include "dx11.h"
#include "..\..\VAD\VAD.h"
#include "LegacyRender.h"

Font g_Font{};

bool m_bSpecRes = false;
LONG m_uSpecResX = 0;
LONG m_uSpecResY = 0;
ByteRender rend;
ByteRender* g_rend = &rend;
bool g_pass = false;
ULONG64 g_starttime = 0;

bool kdxrender::initializeKdxRender()
{
	TaskRecv::get().InitNewTaskBuffer(this->g_tsk.Task);

	g_pRenderCache = (ReleasedTaskSenderCache*)((pExAllocatePool2)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePool2, Gloable::get().Gloablepub))(POOL_FLAG_NON_PAGED, sizeof(ReleasedTaskSenderCache), 'Nxdk');
	if (!g_pRenderCache){
		auto str_ = Encrypt("faild to Allocate g_pRenderCache Pool");
		MYLOG(str_, true);
		return false;
	}
	RtlZeroMemory(g_pRenderCache, sizeof(ReleasedTaskSenderCache));

	g_ProcessInfo = ((pExAllocatePool2)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePool2, Gloable::get().Gloablepub))(POOL_FLAG_PAGED, sizeof(PROCESS_INFO), 'NxDc');
	if (!g_ProcessInfo) {
		auto str_ = Encrypt("faild to Allocate g_ProcessInfo Pool");
		MYLOG(str_, true);
		return false;
	}
	RtlZeroMemory(g_ProcessInfo, sizeof(PROCESS_INFO));

	g_DrawInfo = (UCHAR*)KCall::get().KAllocatePool(sizeof(DRAW_INFO) * 0x200);
	if (!g_DrawInfo) {
		auto str_ = Encrypt("faild to Allocate g_DrawInfo Pool");
		MYLOG(str_, true);
		return false;
	}
	RtlZeroMemory(g_DrawInfo, sizeof(DRAW_INFO) * 0x200);
	MYLOG("g_DrawInfo = %llX", false, (ULONG64)g_DrawInfo);

	g_Font.InitFont((const char*)fontdata::data, sizeof(fontdata::data));
	this->dwmctx.pKCallU = (UCHAR*)KCall::get().KAllocatePool(0x400);
	if (!this->dwmctx.pKCallU){
		auto str_ = Encrypt("faild to KAllocatePool");
		MYLOG(str_, true);
		return false;
	}
	return true;
}

void kdxrender::TestRender(ULONG_PTR Rsp)
{
	if (PsGetCurrentProcess() == ((pPsGetCurrentThreadProcess)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsGetCurrentThreadProcess, Gloable::get().Gloablepub))() && PsGetCurrentProcess() == (InjectDwm::get().DWMProcess)) {
		ctx = &dwmctx;
		if (KCall::get().TryInitProcess(ctx)) {
			_CR4 cr4 = { 0 };
			cr4.all = AsmReadCr4();
			bool smap = cr4.SMAP == 1;
			this->WrapRender(RenderScene);
		}
	}
}

void kdxrender::WrapRender(PVOID fnRenderSeene)
{
	ubuffer = (ULONG_PTR)ctx->shell32 + InjectDwm::get().m_offset_ContextRecord;
	if (!R3Mem::get().MmiGetPhysicalAddress((PVOID)(DWMSwapChain))) {
		return;
	}
	if (!R3Mem::get().MmiGetPhysicalAddress((PVOID)(*(PVOID*)(DWMSwapChain)))) {
		return;
	}
	if (!R3Mem::get().MmiGetPhysicalAddress((PVOID)(ubuffer))) {
		return;
	}

	cachedva = 0;
	if ((Device) == 0) {
		UCHAR ID3D11DeviceUUID[16] = { 0 };
		GetUUID(0, ID3D11DeviceUUID);
		mem::w_t(ubuffer, ID3D11DeviceUUID, 16);
		UCall(vfunc((DWMSwapChain), 7),  (DWMSwapChain), ubuffer, ubuffer + 16, 0);
		Device = mem::r<ULONG64>(ubuffer + 16);
		Device = (Device);

	}
	if ( (DeviceContext) == 0) {
		if ((Device) != 0 && R3Mem::get().MmiGetPhysicalAddress((PVOID)(Device)) && R3Mem::get().MmiGetPhysicalAddress(*(PVOID*)(Device))) {
			UCall(vfunc((Device), 40), (Device), ubuffer, 0, 0);
			DeviceContext = mem::r<ULONG64>(ubuffer);
			DeviceContext = (DeviceContext);
			Release((DeviceContext));
		}
	}
	if ((Surface) == 0) {
		UCHAR ID3D11Texture2DVar[16] = { 0 };
		GetUUID(1, ID3D11Texture2DVar);
		memcpy((PVOID)ubuffer, (PVOID)&ID3D11Texture2DVar, sizeof(ID3D11Texture2DVar));
		UCall(vfunc((DWMSwapChain), 9), (DWMSwapChain), 0, ubuffer, ubuffer + 16);
		Surface = mem::r<ULONG64>(ubuffer + 16);
		Surface = (Surface);
	}
	if ((Device) == 0 || (DeviceContext) == 0 || (Surface) == 0)
		return;
	if (!R3Mem::get().MmiGetPhysicalAddress((PVOID)(Device)) || !R3Mem::get().MmiGetPhysicalAddress((PVOID)(DeviceContext)) || !R3Mem::get().MmiGetPhysicalAddress((PVOID)(Surface)))
		return;
	if (!R3Mem::get().MmiGetPhysicalAddress((PVOID)(*(PVOID*)(Device))) || !R3Mem::get().MmiGetPhysicalAddress((PVOID)(*(PVOID*)(DeviceContext))) || !R3Mem::get().MmiGetPhysicalAddress((PVOID)(*(PVOID*)(Surface))))
		return;
	static ULONG_PTR slient_start_time = 0;

	if (slient_start_time) {
		if (Utils::get().GetRealTime() - slient_start_time > 3000) {
			slient_start_time = 0;
		}
		m_PreviousRenderTime = Utils::get().GetRealTime();
		return;
	}
	if (Utils::get().GetRealTime() - m_PreviousRenderTime > 150) {
		m_PreviousRenderTime = Utils::get().GetRealTime();
		slient_start_time = Utils::get().GetRealTime();
		return;
	}

	m_PreviousRenderTime = Utils::get().GetRealTime();

	D3D11_TEXTURE2D_DESC SDesc;
	UCall(vfunc((Surface), 10), (Surface), (ULONG_PTR)ubuffer, 0, 0);
	SDesc = mem::r<D3D11_TEXTURE2D_DESC>(ubuffer);
	SDesc.BindFlags = 0;
	SDesc.MiscFlags = 0;
	SDesc.Usage = D3D11_USAGE_STAGING;
	SDesc.CPUAccessFlags = D3D11_CPU_ACCESS_READ | D3D11_CPU_ACCESS_WRITE;

	mem::w_t(ubuffer, &SDesc, sizeof(SDesc));

	mem::w<ULONG_PTR>(ubuffer + 0x100, 0);
	UCall(vfunc((Device), 5), (Device), ubuffer, 0, ubuffer + 0x100);
	ULONG_PTR tex = mem::r<ULONG_PTR>(ubuffer + 0x100);
	if (tex) {
		UCall(vfunc((DeviceContext), 47), (DeviceContext), tex, (Surface), 0);
		D3D11_MAPPED_SUBRESOURCE MapRes;
		memset(&MapRes, 0, sizeof(D3D11_MAPPED_SUBRESOURCE));
		mem::w<D3D11_MAPPED_SUBRESOURCE>(ubuffer, MapRes);
		UCall6(vfunc((DeviceContext), 14), (DeviceContext), tex, 0, D3D11_MAP_READ_WRITE, 0, ubuffer);
		MapRes = mem::r<D3D11_MAPPED_SUBRESOURCE>(ubuffer);
		PVOID pData = MapRes.Data;
		unsigned int _w = SDesc.Width;
		unsigned int _h = SDesc.Height;
		if (_w && _h && pData) {
			typedef VOID(*typeFnRenderScene)(...);
			typeFnRenderScene RenderScene = (typeFnRenderScene)fnRenderSeene;
			RenderScene(_w, _h, pData);
		}
		UCall(vfunc((DeviceContext), 15), (DeviceContext), tex, 0, 0);
		UCall(vfunc((DeviceContext), 47), (DeviceContext), (Surface), tex, 0);

		if (R3Mem::get().MmiGetPhysicalAddress((PVOID)tex) && R3Mem::get().MmiGetPhysicalAddress(*(PVOID*)tex)) {
			Release(tex);
			if (m_fnBackup_release == 0 || m_fnBackup_release != vfunc(tex, 2)) {
				m_fnBackup_release = vfunc(tex, 2);
			}
		}
		else {
			if (m_fnBackup_release) {
				UCall(m_fnBackup_release, tex, 0, 0, 0);
			}
			else {
				auto error_str = Encrypt("faild to WrapRender");
				MYLOG(error_str, true);
			}
		}
	}
	g_pass = false;
}

ULONG_PTR kdxrender::vfunc(ULONG_PTR Class, ULONG Index)
{
	ULONG_PTR vTable = mem::r<ULONG_PTR>(Class);
	return mem::r<ULONG_PTR>(vTable + Index * 8);
}

ULONG64 kdxrender::Call(ProcessContext* ctx, ULONG64 ptr, ULONG64 a1, ULONG64 a2, ULONG64 a3, ULONG64 a4)
{
	auto NewUserRsp = (char*)((kdxrender::get().GetUserStackPtr() - 0x98) & 0xFFFFFFFFFFFFFFF0);
	ULONG OldIrql = AsmReadCr8();
	if (OldIrql > 0) {
		AsmWriteCr8(0);
	}
	bool i_enable = AsmReadRFlags() & 0x200;

	*(ULONG64*)(NewUserRsp + 0x20 + (0 * 8)) = a1;
	*(ULONG64*)(NewUserRsp + 0x20 + (1 * 8)) = a2;
	*(ULONG64*)(NewUserRsp + 0x20 + (2 * 8)) = a3;
	*(ULONG64*)(NewUserRsp + 0x20 + (3 * 8)) = a4;

	void* cData[9];
	memset(&cData, 0, sizeof(cData));

	ULONG64 ret = kdxrender::get().Call2(ctx, ptr, NewUserRsp, cData);

	if (OldIrql > 0) {
		AsmWriteCr8(OldIrql);
	}
	if (!i_enable)
		AsmCli();

	return ret;
}

ULONG64 kdxrender::Call(ProcessContext* ctx, ULONG64 ptr, ULONG64 a1, ULONG64 a2, ULONG64 a3, ULONG64 a4, ULONG64 a5, ULONG64 a6)
{
	auto NewUserRsp = (char*)((kdxrender::get().GetUserStackPtr() - 0x98) & 0xFFFFFFFFFFFFFFF0);
	bool i_enable = AsmReadRFlags() & 0x200;
	ULONG OldIrql = AsmReadCr8();
	if (OldIrql > 0) {
		AsmWriteCr8(0);
	}

	*(u64*)(NewUserRsp + 0x20 + (0 * 8)) = a1;
	*(u64*)(NewUserRsp + 0x20 + (1 * 8)) = a2;
	*(u64*)(NewUserRsp + 0x20 + (2 * 8)) = a3;
	*(u64*)(NewUserRsp + 0x20 + (3 * 8)) = a4;
	*(u64*)(NewUserRsp + 0x70 + (0 * 8)) = a5;
	*(u64*)(NewUserRsp + 0x70 + (1 * 8)) = a6;

	void* cData[9];
	memset(&cData, 0, sizeof(cData));

	ULONG64 ret = kdxrender::get().Call2(ctx, ptr, NewUserRsp, cData);

	if (OldIrql > 0) {
		AsmWriteCr8(OldIrql);
	}
	if (!i_enable)
		AsmCli();
	return ret;
}

void kdxrender::UCall6(ULONG64 p, ULONG64 a1, ULONG64 a2, ULONG64 a3, ULONG64 a4, ULONG64 a5, ULONG64 a6)
{
	kdxrender::get().Call(kdxrender::get().ctx, p, a1, a2, a3, a4, a5, a6);
}

u64 kdxrender::Call2(ProcessContext* ctx, ULONG64 ptr, char* userRsp, void** callData)
{
	auto CurrentThread = (u64)KeGetCurrentThread();
	auto KernelStack = this->AcquireStack(ctx);
	if (!KernelStack) return 0;

	auto KernelStackControl = KernelStack - 0x50;
	*(u64*)(KernelStack - 0x50) = KernelStack;
	*(u64*)(KernelStack - 0x48) = KernelStack - 0x6000;
	*(u64*)(KernelStack - 0x40) = *(u64*)(CurrentThread + 0x38);
	*(u64*)(KernelStack - 0x38) = *(u64*)(CurrentThread + 0x30);
	*(u64*)(KernelStack - 0x28) = *(u64*)(CurrentThread + 0x28);

	*(u64*)(KernelStack - 0x20) = 0;
	*(u64*)(KernelStack - 0x18) = 0;
	*(u64*)(KernelStack - 0x10) = 0;
	*(u64*)(KernelStack - 0x08) = 0;

	*(ULONG64*)(userRsp + 0x48) = (ULONG64)ctx->PostCall;

	callData[2] = (PVOID)ptr;
	callData[1] = userRsp;
	callData[0] = ctx->PreCall;

	auto apcIndex = *(u8*)(CurrentThread + 0x24A);
	auto v1 = *(u16*)(CurrentThread + 0x1E4);
	auto v2 = *(u16*)(CurrentThread + 0x1E6);

	*(u16*)(CurrentThread + 0x1E4) = 0;
	*(u16*)(CurrentThread + 0x1E6) = 0;
	*(u8*)(CurrentThread + 0x24A) = 0;

	typedef VOID(*FnKiCallUserMode2)(ULONG64 OutVarPtr, ULONG64 CallCtx, ULONG64 KStackControl);
	auto pFnKiCallUserMode2 = (FnKiCallUserMode2)ctx->pKCallU;
	u64 retValPtr = 0;
	rc4::rc4(ctx->pKCallU, 400);
	pFnKiCallUserMode2((ULONG64)&retValPtr, (ULONG64)callData, (ULONG64)KernelStackControl);
	rc4::rc4(ctx->pKCallU, 400);

	*(u16*)(CurrentThread + 0x1E4) = v1;
	*(u16*)(CurrentThread + 0x1E6) = v2;
	*(u8*)(CurrentThread + 0x24A) = apcIndex;

	this->ReleaseStack(ctx, KernelStack);
	return *(u64*)retValPtr;
}

void DrawDispatch(TaskElement* ele)
{
	if (g_pass)
		return;
	switch (ele->Type)
	{
	case ELEMENT_LINE: {
		auto e = (ElementLine*)&ele->Data;
		if (e->y1 == e->y2) {
			g_rend->LineX(e->x1, e->y1, e->x2 - e->x1, e->col);
		}
		else {
			g_rend->LineY(e->x1, e->y1, e->y2 - e->y1, e->col);
		}
		break;
	}
	case ELEMENT_CIRCLE: {
		auto e = (ElementCircle*)&ele->Data;
		g_rend->Circle({ e->centerx, e->centery }, FColor(e->col), e->rad*2.2f, 1);
		break;
	}
	case ELEMENT_SOILDRECT: {
		auto e = (ElementSoildRect*)&ele->Data;
		g_rend->FillRectangle({ (int)e->x,(int)e->y }, { (int)e->w,(int)e->h }, FColor(e->col));
		break;
	}
	case ELEMENT_STRING: {
		auto e = (ElementString*)&ele->Data;
		WCHAR data[100];
		memset(data, 0, sizeof(data));
		kdxrender::get().DxUTF8ToUnicode(&e->str, data, 99);
		g_rend->String(&g_Font, { e->x, e->y }, data, e->col);
		break;
	}
	case ELEMENT_STROKESTRING: {
		auto e = (ElementStrokeString*)&ele->Data;
		break;
	}
	case ELEMENT_WSRTING: {
		auto e = (ElementWString*)&ele->Data;
		g_rend->String(&g_Font, { e->x, e->y }, &e->wstr, e->col);
		break;
	}
	default:
		break;
	}
	if (Utils::get().GetRealTime() - g_starttime > 5) {
		g_pass = true;
	}
}

void kdxrender::RenderScene(unsigned int _w, unsigned int _h, PVOID pData)
{
	memset(kdxrender::get().pagehit, 0, sizeof(kdxrender::get().pagehit));
	memset(kdxrender::get().pagevaild, 0, sizeof(kdxrender::get().pagevaild));
	g_starttime = Utils::get().GetRealTime();

	bool i_enable = AsmReadRFlags() & 0x200;
	if (i_enable)
		AsmCli();
	_CR4 cr4 = { 0 };
	cr4.all = AsmReadCr4();
	bool smap = cr4.SMAP == 1;
	if (smap == true) {
		cr4.SMAP = 0;
		AsmWriteCr4(cr4.all);
	}

	g_rend = &rend;
	rend.Setup(_w, _h, pData);

	rend.Line({ 0, 0 }, { 1920, 1080 }, FColor(AsmRdtsc()), 1);
	rend.Rectangle({ 500,250 }, { 100,200 }, FColor(AsmRdtsc()), 1);
	rend.String(&g_Font, { 100, 200 }, L"Waiting for game initialization", PM_XRGB(255, 0, 0));

	TaskRecv::get().ProcessTask(kdxrender::get().g_tsk.Task, DrawDispatch);

	if (smap == true) {
		cr4.SMAP = 1;
		AsmWriteCr4(cr4.all);
	}
	if (i_enable)
		AsmSti();
}

void kdxrender::DxUTF8ToUnicode(LPCSTR utf8, LPWSTR uni, SIZE_T MaxCount)
{
	unsigned char v;
	int unidx = 0;
	for (int i = 0; v = utf8[i]; i++) {
		if ((v & 0b10000000) == 0) {
			uni[unidx] = v;
		}
		else if ((v & 0b11100000) == 0b11000000) {
			unsigned short c = (unsigned short)((v & 0b00011111)) << 6;
			v = utf8[++i];
			if ((v & 0b11000000) == 0b10000000) {
				c |= (v & 0b00111111);
				uni[unidx] = c;
			}
			else
				continue;
		}
		else if ((v & 0b11110000) == 0b11100000) {
			unsigned short c = (unsigned short)((v & 0b00001111)) << 12;
			v = utf8[++i];
			if ((v & 0b11000000) == 0b10000000) {
				c |= (unsigned short)((v & 0b00111111)) << 6;
				v = utf8[++i];
				if ((v & 0b11000000) == 0b10000000) {
					c |= (unsigned short)((v & 0b00111111));
					uni[unidx] = c;
				}
				else
					continue;
			}
			else
				continue;
		}
		else
			continue;
		unidx++;
		if (unidx >= MaxCount)
			break;
	}
	uni[unidx] = 0;
	return;
}

void kdxrender::SetDWM(PEPROCESS proc, ULONG64 SwapChain, ULONG64 userbuffer)
{
	DWMProcess =  (proc);
	DWMSwapChain =  (SwapChain);
	ubuffer = userbuffer;
}

void kdxrender::SetResolution(LONG x, LONG y)
{
	m_bSpecRes = true;
	m_uSpecResX = x;
	m_uSpecResY = y;
}

void kdxrender::KernelDxHook_SetDwm(ULONG64 dwm)
{
	g_dwm = dwm;
}

void kdxrender::R3DrawLine(float x1, float y1, float x2, float y2, unsigned long color)
{
	if (this->g_OnceDrawEnd == true) { return; }

	for (size_t i = 0; i < 199; i++)
	{
		if (((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->isY)
		{
			continue;
		}
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->Module = 0;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->x = x1;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->y = y1;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->z = x2;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->o = y2;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->col = color;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->isY = true;
		break;
	}
}

void kdxrender::R3DrawBox(float x, float y, float w, float h, unsigned long col)
{
	if (this->g_OnceDrawEnd == true) { return; }

	for (size_t i = 0; i < 199; i++)
	{
		if (((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->isY)
			continue;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->Module = 1;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->x = x;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->y = y;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->z = w;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->o = h;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->col = col;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->isY = true;
		break;
	}
}

void kdxrender::R3DrawString(float x, float y, LPCSTR Str, ULONG Size, unsigned long col)
{
	if (this->g_OnceDrawEnd == true) { return; }

	for (size_t i = 0; i < 199; i++)
	{
		if (((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->isY)
			continue;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->Module = 2;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->x = x;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->y = y;
		strcpy(((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->Str, Str);
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->size = Size;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->col = col;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->isY = true;
		break;
	}
}

void kdxrender::R3DrawCircle(float centerx, float centery, float rad, long pointCount, unsigned long col)
{
	if (this->g_OnceDrawEnd == true) { return; }

	for (size_t i = 0; i < 199; i++)
	{
		if (((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->isY)
		{
			continue;
		}
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->Module = 3;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->x = centerx;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->y = centery;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->z = rad;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->o = pointCount;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->col = col;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->isY = true;
		break;
	}
}

void kdxrender::R3DrawFillRect(float x, float y, float w, float h, unsigned long col)
{
	if (this->g_OnceDrawEnd == true) { return; }

	for (size_t i = 0; i < 199; i++)
	{
		if (((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->isY)
			continue;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->Module = 4;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->x = x;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->y = y;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->z = w;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->o = h;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->col = col;
		((PDRAW_INFO)((PUCHAR)g_DrawInfo + i * sizeof(DRAW_INFO)))->isY = true;
		break;
	}
}

ULONG64 kdxrender::GetUserStackPtr()
{
	auto CurrentThread = (ULONG64)KeGetCurrentThread();
	auto trapFrame = *(KTRAP_FRAME**)(CurrentThread + 0x90);
	return *(ULONG64*)&trapFrame->Rsp;
}

ULONG_PTR kdxrender::AcquireStack(ProcessContext* ctx)
{
	ULONG_PTR result = 0;
	if (InterlockedCompareExchange16(&ctx->stackLock, 1, 0) == 0) {
		for (int i = 0; i < 10; i++) {
			if (ctx->stackUseStatus[i] == 0) {
				ctx->stackUseStatus[i] = 1;
				result = ctx->stack[i];
				break;
			}
		}
		ctx->stackLock = 0;
	}
	return result;
}

void kdxrender::ReleaseStack(ProcessContext* ctx, ULONG_PTR stack)
{
	for (int i = 0; i < 10; i++) {
		if (ctx->stack[i] == stack) {
			ctx->stackUseStatus[i] = 0;
			break;
		}
	}
}

void kdxrender::Release(ULONG_PTR Class)
{
	UCall(vfunc(Class, 2), Class, 0ull, 0ull, 0ull);
}

void kdxrender::GetUUID(int v, UCHAR* buf)
{
	if (v == 0) {
		auto UUID_str = Encrypt("\xDB\x6D\x6F\xDB\x77\xAC\x88\x4E\x82\x53\x81\x9D\xF9\xBB\xF1\x40");
		memcpy(buf, UUID_str, 16);
	}
	else if (v == 1) {
		auto UUID_str1 = Encrypt("\xf2\xaa\x15\x6f\x08\xd2\x89\x4e\x9a\xb4\x48\x95\x35\xd3\x4f\x9c");
		memcpy(buf, UUID_str1, 16);
	}
}

void kdxrender::WrapMainCallback(ULONG_PTR Rsp)
{
	if (InjectDwm::get().RenderThread == PsGetCurrentThread()) {
		{
			static SHORT exec_lock = 0;
			static ULONG64 exec_last_time = 0;

			if (InterlockedCompareExchange16(&exec_lock, 1, 0) == 0) {
				kdxrender::get().TestRender(Rsp);
				exec_lock = 0;
			}
		}

	}
}

void kdxrender::ToolsCallback(ULONG_PTR Rsp)
{










}

void kdxrender::R3DemoCallBack(ULONG_PTR Rsp)
{
	static SHORT tools_lock = 0;
	static bool bProcessInfo = false;
	ULONG LootCount = 0;

	if (InterlockedCompareExchange16(&tools_lock, 1, 0) == 0) {
		TaskSender::Begin(kdxrender::get().g_pRenderCache->Cache);
		if (kdxrender::get().g_OnceDrawEnd) {
			for (size_t i = 0; i < 199; i++)
			{
				if (((PDRAW_INFO)((PUCHAR)kdxrender::get().g_DrawInfo + i * sizeof(DRAW_INFO)))->isY)
				{
					switch (((PDRAW_INFO)((PUCHAR)kdxrender::get().g_DrawInfo + i * sizeof(DRAW_INFO)))->Module)
					{
					case 0: {
						TaskSender::AddLine(kdxrender::get().g_pRenderCache->Cache,
							((PDRAW_INFO)((PUCHAR)kdxrender::get().g_DrawInfo + i * sizeof(DRAW_INFO)))->x,
							((PDRAW_INFO)((PUCHAR)kdxrender::get().g_DrawInfo + i * sizeof(DRAW_INFO)))->y,
							((PDRAW_INFO)((PUCHAR)kdxrender::get().g_DrawInfo + i * sizeof(DRAW_INFO)))->z,
							((PDRAW_INFO)((PUCHAR)kdxrender::get().g_DrawInfo + i * sizeof(DRAW_INFO)))->o,
							((PDRAW_INFO)((PUCHAR)kdxrender::get().g_DrawInfo + i * sizeof(DRAW_INFO)))->col);
						break;
					}
					case 1: {
						TaskSender::AddBox(kdxrender::get().g_pRenderCache->Cache,
							((PDRAW_INFO)((PUCHAR)kdxrender::get().g_DrawInfo + i * sizeof(DRAW_INFO)))->x,
							((PDRAW_INFO)((PUCHAR)kdxrender::get().g_DrawInfo + i * sizeof(DRAW_INFO)))->y,
							((PDRAW_INFO)((PUCHAR)kdxrender::get().g_DrawInfo + i * sizeof(DRAW_INFO)))->z,
							((PDRAW_INFO)((PUCHAR)kdxrender::get().g_DrawInfo + i * sizeof(DRAW_INFO)))->o,
							((PDRAW_INFO)((PUCHAR)kdxrender::get().g_DrawInfo + i * sizeof(DRAW_INFO)))->col);
						break;
					}
					case 2: {
						TaskSender::AddString(kdxrender::get().g_pRenderCache->Cache,
							((PDRAW_INFO)((PUCHAR)kdxrender::get().g_DrawInfo + i * sizeof(DRAW_INFO)))->x,
							((PDRAW_INFO)((PUCHAR)kdxrender::get().g_DrawInfo + i * sizeof(DRAW_INFO)))->y,
							((PDRAW_INFO)((PUCHAR)kdxrender::get().g_DrawInfo + i * sizeof(DRAW_INFO)))->Str,
							((PDRAW_INFO)((PUCHAR)kdxrender::get().g_DrawInfo + i * sizeof(DRAW_INFO)))->size,
							((PDRAW_INFO)((PUCHAR)kdxrender::get().g_DrawInfo + i * sizeof(DRAW_INFO)))->col);
						break;
					}
					case 3: {
						TaskSender::AddCircle(kdxrender::get().g_pRenderCache->Cache,
							((PDRAW_INFO)((PUCHAR)kdxrender::get().g_DrawInfo + i * sizeof(DRAW_INFO)))->x,
							((PDRAW_INFO)((PUCHAR)kdxrender::get().g_DrawInfo + i * sizeof(DRAW_INFO)))->y,
							((PDRAW_INFO)((PUCHAR)kdxrender::get().g_DrawInfo + i * sizeof(DRAW_INFO)))->z,
							((PDRAW_INFO)((PUCHAR)kdxrender::get().g_DrawInfo + i * sizeof(DRAW_INFO)))->o,
							((PDRAW_INFO)((PUCHAR)kdxrender::get().g_DrawInfo + i * sizeof(DRAW_INFO)))->col);
						break;
					}
					case 4: {
						TaskSender::FillRect(kdxrender::get().g_pRenderCache->Cache,
							((PDRAW_INFO)((PUCHAR)kdxrender::get().g_DrawInfo + i * sizeof(DRAW_INFO)))->x,
							((PDRAW_INFO)((PUCHAR)kdxrender::get().g_DrawInfo + i * sizeof(DRAW_INFO)))->y,
							((PDRAW_INFO)((PUCHAR)kdxrender::get().g_DrawInfo + i * sizeof(DRAW_INFO)))->z,
							((PDRAW_INFO)((PUCHAR)kdxrender::get().g_DrawInfo + i * sizeof(DRAW_INFO)))->o,
							((PDRAW_INFO)((PUCHAR)kdxrender::get().g_DrawInfo + i * sizeof(DRAW_INFO)))->col);
						break;
					}

					default:
						break;
					}

					continue;
				}
				break;
			}
			RtlZeroMemory(kdxrender::get().g_DrawInfo, sizeof(DRAW_INFO) * 0x200);
		}

		MYLOG("Go", false);
		TaskSender::PresentToTask(&kdxrender::get().g_tsk.Task, kdxrender::get().g_pRenderCache->Cache);
		kdxrender::get().g_OnceDrawEnd = false;
		tools_lock = 0;
	}
}

void kdxrender::UCall(ULONG64 p, ULONG64 a1, ULONG64 a2, ULONG64 a3, ULONG64 a4)
{
	ULONG64 crt = Utils::get().GetRealTime();
	kdxrender::get().Call(kdxrender::get().ctx, p, a1, a2, a3, a4);
	if (Utils::get().GetRealTime() - crt >= 1000) {
		return;
	}
}
