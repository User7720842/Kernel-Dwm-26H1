#pragma once
#include <ntifs.h>

struct REG_CTX {
	ULONG_PTR rfl;
	ULONG_PTR r15;
	ULONG_PTR r14;
	ULONG_PTR r13;
	ULONG_PTR r12;
	ULONG_PTR r11;
	ULONG_PTR r10;
	ULONG_PTR r9;
	ULONG_PTR r8;
	ULONG_PTR rbp;
	ULONG_PTR rdi;
	ULONG_PTR rsi;
	ULONG_PTR rdx;
	ULONG_PTR rcx;
	ULONG_PTR rbx;
	ULONG_PTR rax;
	ULONG_PTR retaddr;
};

typedef VOID(*HOOK_CB)(REG_CTX*);

struct HOOK_INFO_BLOCK {
	ULONG_PTR addr;
	SIZE_T hde_sz;
	UCHAR ori_ins[50];
	UCHAR* shellcode;
};

class walker
{
public:
	static walker& get()
	{
		static walker Temp;
		return Temp;
	}

	virtual bool Init();

	virtual void TryGetRetaddrOffset(ULONG_PTR pRsp);

	virtual bool IsDWM(PEPROCESS Process);

	static UCHAR* GenericShellcode(HOOK_CB cb, ULONG_PTR jmptarget, ULONG_PTR stiret);
public:

	ULONG64 g_DxgkGetDeviceStateRetaddr{};
	ULONG_PTR m_retaddr_offset = 0;
	ULONG_PTR m_stacksize = 0;

private:


};

class khook3
{
public:
	static khook3& get()
	{
		static khook3 Temp;
		return Temp;
	}

	static void GeneralCB(REG_CTX* regs);

	virtual bool Init();

	virtual bool InstallHook();

	virtual bool UnInstallHook();

	virtual void AddCB(PVOID cb);

	virtual void SetShellcodeThread(PETHREAD Thread);

public:
	PVOID m_hookcb[100]{};
	int m_hookcb_cnt{};
	ULONG_PTR g_pShellcode{};
	PVOID m_orifunc{};
	PVOID m_oriVtableObject{};
	PVOID m_OldDxgProcessVtab{};
	int stiretGadgetType{};
private:


};
