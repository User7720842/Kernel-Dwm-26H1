#pragma once
#include <ntifs.h>

#define DPC_CLI_BEGIN \
bool i_enable=AsmReadRFlags()&0x200;\
if(i_enable)AsmCli();\
unsigned int old_irql=AsmReadCr8();\
if(old_irql<2)AsmWriteCr8(2);\

#define DPC_CLI_END \
if(i_enable)AsmSti();\
if(old_irql<2)AsmWriteCr8(old_irql);\

class InjectDwm
{
public:
	static InjectDwm& get()
	{
		static InjectDwm Temp;
		return Temp;
	}

	virtual bool initializeInjetDwm();
	virtual bool initializeInjectDwm2();

	static void DwmInjectCallback();

	virtual void DwmHandlerInject(bool FreeExec);

	virtual void DwmHandlerInjectImpl(bool FreeExec);

	virtual void TrySwitchDWM();

	virtual void TrySwitchDWMImpl();

	virtual void TryInjectDWM();

	virtual void TryInjectDWMImpl();

	virtual void TryFreeDWM();

	virtual void TryFreeDWMImpl();

	virtual void ProcessSwapChain(ULONG64 SwapChain);

	virtual void GenericShellcode(PVOID cb, ULONG_PTR jmptarget, PVOID buffer);
public:
	PETHREAD RenderThread = 0;
	PEPROCESS DWMProcess = 0;

	bool m_zeroed = false;

	bool m_bInjected = false;
	bool m_bEnd = false;

	ULONG_PTR m_BaseAddr = 0;
	ULONG_PTR m_userbuffer = 0;
	SIZE_T m_AllocateSize = 0;

	ULONG64 m_uInjectedTime = 0;

	ULONG64 m_SwapChainPointer = 0;
	ULONG64 m_BeepPointer = 0;
	ULONG64 m_UserBufferPointer = 0;

	ULONG64 m_DWMSwapChain = 0;
	ULONG64 m_pBeep = 0;

	PVOID m_History = 0;
	ULONG_PTR m_dwmcore = 0;

public:
	ULONG64 CComposition_Present{};
	ULONG Offset_CComposition_Present{};
	ULONG CComposition_Present_HdeSize{};
	UCHAR CComposition_Present_Oricode[50] = { 0 };
	ULONG64 m_offset_ContextRecord{};

private:

	virtual bool DoInjectDWM();

	virtual bool GetDWMVarsImpl();

	virtual ULONG64 SwitchToProcessCr3(PEPROCESS proc);

	virtual bool FreeDWMImpl();

	virtual bool ReadyDwmCore();

	virtual VOID AllocateMemImpl();

	virtual ULONG_PTR AllocR3Mem(SIZE_T sz);
};

