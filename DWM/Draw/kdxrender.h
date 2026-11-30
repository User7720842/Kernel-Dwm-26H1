#pragma once
#include <ntifs.h>
#include "AsyncRenderTask.h"
#include "font.h"
#include "KCall.h"

using u64 = ULONG64;
using u8 = UCHAR;
using u16 = USHORT;

class kdxrender
{
public:
	static kdxrender& get()
	{
		static kdxrender Temp;
		return Temp;
	}

	static void WrapMainCallback(ULONG_PTR Rsp);

	static void ToolsCallback(ULONG_PTR Rsp);

	static void R3DemoCallBack(ULONG_PTR Rsp);

	static void UCall(ULONG64 p, ULONG64 a1, ULONG64 a2, ULONG64 a3, ULONG64 a4);

	virtual bool initializeKdxRender();

	virtual void TestRender(ULONG_PTR Rsp);

	virtual void WrapRender(PVOID fnRenderSeene);

	virtual ULONG_PTR vfunc(ULONG_PTR Class, ULONG Index);

	static ULONG64 Call(ProcessContext* ctx, ULONG64 ptr, ULONG64 a1, ULONG64 a2, ULONG64 a3, ULONG64 a4);

	static ULONG64 Call(ProcessContext* ctx, ULONG64 ptr, ULONG64 a1, ULONG64 a2, ULONG64 a3, ULONG64 a4, ULONG64 a5, ULONG64 a6);

	static void UCall6(ULONG64 p, ULONG64 a1, ULONG64 a2, ULONG64 a3, ULONG64 a4, ULONG64 a5, ULONG64 a6);

	virtual u64 Call2(ProcessContext* ctx, ULONG64 ptr, char* userRsp, void** callData);

	static void RenderScene(unsigned int _w, unsigned int _h, PVOID pData);

	virtual void DxUTF8ToUnicode(LPCSTR utf8, LPWSTR uni, SIZE_T MaxCount);

	virtual void SetDWM(PEPROCESS proc, ULONG64 SwapChain, ULONG64 userbuffer);

	virtual void SetResolution(LONG x, LONG y);

	virtual void KernelDxHook_SetDwm(ULONG64 dwm);

	virtual void R3DrawLine(float x1, float y1, float x2, float y2, unsigned long color);

	virtual void R3DrawBox(float x, float y, float w, float h, unsigned long col);

	virtual void R3DrawString(float x, float y, LPCSTR Str, ULONG Size, unsigned long col);

	virtual void R3DrawCircle(float centerx, float centery, float rad, long pointCount, unsigned long col);

	virtual void R3DrawFillRect(float x, float y, float w, float h, unsigned long col);
public:
	PEPROCESS DWMProcess;
	ULONG64 DWMSwapChain;
	ULONG_PTR ubuffer;
	ULONG64 Device;
	ULONG64 DeviceContext;
	ULONG64 Surface;
	UCHAR cache[0x1000];
	ULONG64 cachedva;
	ULONG_PTR m_fnBackup_release;
	ULONG_PTR m_PreviousRenderTime;
	bool g_pass;
	ProcessContext* ctx;

	bool pagehit[0x10000] = { 0 };
	bool pagevaild[0x10000] = { 0 };

	ULONG64 g_dwm = 0;
	ULONG64 PrevPrevFlashTime = 0;

private:
	virtual ULONG64 GetUserStackPtr();

	virtual ULONG_PTR AcquireStack(ProcessContext* ctx);

	virtual void ReleaseStack(ProcessContext* ctx, ULONG_PTR stack);

	virtual void Release(ULONG_PTR Class);

	virtual void GetUUID(int v, UCHAR* buf);

public:
	ReleasedTaskBuffer g_tsk{};
	ProcessContext dwmctx{};
	ReleasedTaskSenderCache* g_pRenderCache{};
	PVOID g_ProcessInfo{};
	PVOID g_DrawInfo{};
	bool g_OnceDrawBegin{};
	bool g_OnceDrawEnd{};
};


