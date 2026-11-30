#include "..\..\Crypt\Crypter.hpp"

#include "..\..\PDB Analyze\GloableInitialize.h"
#include "..\..\RW\RW.h"
#include "..\..\Utils\Utils.h"
#include "..\..\R3Mem\R3Mem.h"
#include "khook3.h"
#include "..\..\AsmCode\KernelAsm.h"
#include "..\Draw\kdxrender.h"
#include "..\Draw\InjectDwm.h"

void khook3::GeneralCB(REG_CTX* regs)
{
	walker::get().TryGetRetaddrOffset((ULONG_PTR)regs);
	if (walker::get().m_stacksize != 0 && *(ULONG_PTR*)((ULONG_PTR)regs + walker::get().m_retaddr_offset) == walker::get().g_DxgkGetDeviceStateRetaddr) {
		if (walker::get().IsDWM(((pPsGetCurrentThreadProcess)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsGetCurrentThreadProcess, Gloable::get().Gloablepub))())) {
			ULONG_PTR rsp = (ULONG_PTR)regs;
			for (int i = 0; i < (khook3::get().m_hookcb_cnt); i++) {
				typedef VOID(*FNCB)(...);
				auto cbcb = (FNCB)((PVOID)(khook3::get().m_hookcb[i]));
				if (cbcb)
					cbcb(regs);
			}
		}
	}

	typedef DWORD(*fnUserScreenAccessCheck)(...);
	fnUserScreenAccessCheck fn = (decltype(fn))((khook3::get().m_orifunc));
	DWORD ret = 1;

	regs->rax = ret;

	if (khook3::get().stiretGadgetType == 1) {
		regs->rbx = ret;
	}
}

bool khook3::Init()
{
	return walker::get().Init();
}

bool khook3::InstallHook()
{
	ULONG VTableFunc_Offset{};
	auto ProcessName = Encrypt("d|m|e|e");
	auto ProcessPathName = Encrypt(L"System32");
	auto patten_str = Encrypt("FB 48 83 C4 28 C3");
	auto section_str = Encrypt(".text");
	auto error_str = Encrypt("faild to find sti ret");
	auto error_str2 = Encrypt("falid to alloc shellcode mem");
	auto print_str = Encrypt("faild to get Off_EPROCESS_DxgProcess");
	auto print_str2 = Encrypt("latestStiRet = %llX");

	if (!this->Init()) {
		return false;
	}
	HANDLE dwm = RW::get().GetPid(ProcessName, ProcessPathName, 7, 0, nullptr);
	PEPROCESS Process = RW::get().LookupProcess(dwm);
	if (!Gloable::get().Off_EPROCESS_DxgProcess) {
		MYLOG(print_str, true);
		return false;
	}
	ULONG_PTR dxgkproc = *(ULONG_PTR*)((ULONG_PTR)Process + Gloable::get().Off_EPROCESS_DxgProcess);

	ULONG dxgkVtableObject_Offset = 0x58;
	if (Gloable::get().Gvar_version.dwBuildNumber <= WIN10_1909) {
		dxgkVtableObject_Offset = 0x60;
	}

	ULONG_PTR new_DxgProcessVtabl = (ULONG_PTR)((pExAllocatePool)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePool, Gloable::get().Gloablepub))(NonPagedPoolNx, 0x700 + (AsmRdtsc() % 3) * 0x100);
	new_DxgProcessVtabl += 0x100;
	memset((PVOID)new_DxgProcessVtabl, 0, 0x600);
	for (int i = 0; i < (0x600 / 8); i++) {
		PVOID src = (PVOID)(*(ULONG_PTR*)(dxgkproc + dxgkVtableObject_Offset) + i * 8);
		if (!R3Mem::get().MmiGetPhysicalAddress(src)) {
			break;
		}

		memcpy((PVOID)(new_DxgProcessVtabl + i * 8), src, 8);
	}



	ULONG_PTR latestStiRet = 0;
	PVOID ntBase = (PVOID)Gloable::get().NtBase;
	ULONG_PTR pKeUpdateTotalCyclesCurrentThread = (ULONG_PTR)RsaImport::get().Decrypt64(Gloable::get().enc_fn_KeUpdateTotalCyclesCurrentThread, Gloable::get().Gloablepub);
	if (pKeUpdateTotalCyclesCurrentThread != 0) {
		ULONG64 pos = Utils::get().FindSignatureCode_nocheck((PVOID)pKeUpdateTotalCyclesCurrentThread, 0x50, patten_str, 0);
		if (pos != -1) {
			latestStiRet = pKeUpdateTotalCyclesCurrentThread + pos;
			this->stiretGadgetType = 0;
		}
		else {
			ULONG_PTR pos = (ULONG_PTR)Utils::get().ScanSection_Image(ntBase, section_str, patten_str);
			if (pos != -1) {
				latestStiRet = pos;
				this->stiretGadgetType = 0;
			}
		}
	}
	else {
		ULONG_PTR pos = (ULONG_PTR)Utils::get().ScanSection_Image(ntBase, section_str, patten_str);
		if (pos != -1) {
			latestStiRet = pos;
			this->stiretGadgetType = 0;
		}
	}

	if (!latestStiRet) {
		MYLOG(error_str, true);
		return false;
	}


	this->AddCB(kdxrender::get().WrapMainCallback);
	this->AddCB(InjectDwm::get().DwmInjectCallback);

	if (Gloable::get().Gvar_version.dwBuildNumber < WIN11_24H2){
		VTableFunc_Offset = 0xD0;
	}
	else {
		VTableFunc_Offset = 0xE0;
	}
	m_orifunc = (PVOID)(*(ULONG_PTR*)(new_DxgProcessVtabl + VTableFunc_Offset));
	m_orifunc = (m_orifunc);

	UCHAR* FunctionAddress = walker::GenericShellcode(GeneralCB, *(ULONG_PTR*)(new_DxgProcessVtabl + VTableFunc_Offset), latestStiRet);
	if (!FunctionAddress) {
		MYLOG(error_str2, true);
		return false;
	}


	*(ULONG_PTR*)(new_DxgProcessVtabl + VTableFunc_Offset) = (ULONG_PTR)FunctionAddress;
	g_pShellcode = *(ULONG_PTR*)(new_DxgProcessVtabl + VTableFunc_Offset);
	g_pShellcode = (g_pShellcode);
	m_OldDxgProcessVtab = *(PVOID*)(dxgkproc + dxgkVtableObject_Offset);
	*(ULONG_PTR*)(dxgkproc + dxgkVtableObject_Offset) = new_DxgProcessVtabl;
	m_oriVtableObject = (PVOID)(dxgkproc + dxgkVtableObject_Offset);

	return true;
}

bool khook3::UnInstallHook()
{
	if (!m_oriVtableObject) {
		return false;
	}
	*(ULONG_PTR*)m_oriVtableObject = (ULONG_PTR)m_OldDxgProcessVtab;

	if (kdxrender::get().g_pRenderCache) {
		((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(kdxrender::get().g_pRenderCache, 'Nxdk');
	}
	if (kdxrender::get().g_ProcessInfo) {
		((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(kdxrender::get().g_ProcessInfo, 'NxDc');
	}
	return true;
}

void khook3::AddCB(PVOID cb)
{
	this->m_hookcb[this->m_hookcb_cnt] = (PVOID)(cb);
	this->m_hookcb_cnt = ((this->m_hookcb_cnt)+1);
}

void khook3::SetShellcodeThread(PETHREAD Thread)
{
	*(ULONG_PTR*)((this->g_pShellcode) + 0xA0) = (ULONG_PTR)Thread;
	*(ULONG*)((this->g_pShellcode) + 0x8E) = 1;
}

bool walker::Init()
{
	ULONG BuildNumber = Gloable::get().Gvar_version.dwBuildNumber;
	PVOID dxgk = (PVOID)Gloable::get().dxgkrnlBase;
	if (BuildNumber >= WIN10_1903) {
		PVOID pDxgkGetDeviceState = (PVOID)(RsaImport::get().Decrypt64(Gloable::get().enc_fn_DxgkGetDeviceState, Gloable::get().Gloablepub));
		if (pDxgkGetDeviceState == 0) {
			pDxgkGetDeviceState = (PVOID)(RsaImport::get().Decrypt64(Gloable::get().enc_fn_NtGdiDdDDIGetDeviceState, Gloable::get().Gloablepub));
			if (pDxgkGetDeviceState == 0) {
				auto print_str = Encrypt("faild to get DxgkGetDeviceState address!");
				MYLOG(print_str, true);
				return false;
			}
		}

		auto ByteCode = Encrypt("8B ?? E8");
		ULONG_PTR pos = Utils::get().FindSignatureCode_nocheck(pDxgkGetDeviceState, 0x40, ByteCode, 0);
		if (pos == -1) {
			auto NewByteCode = Encrypt("94 C2 E8");
			pos = Utils::get().FindSignatureCode_nocheck(pDxgkGetDeviceState, 0x40, NewByteCode, 0);
			if (pos == -1)
			{
				auto print2_str = Encrypt("faild to get pos address!");
				MYLOG(print2_str, true);
				return false;
			}
		}

		auto uDxgkGetDeviceState = (ULONG_PTR)pDxgkGetDeviceState;
		this->g_DxgkGetDeviceStateRetaddr = pos + uDxgkGetDeviceState + 7;
		return true;
	}
	else if (BuildNumber <= WIN10_1809) {
		auto Section_str = Encrypt("PAGE");
		auto patten_str = Encrypt("3C 01 48 8B ?? 0F 94 C2 E8");
		ULONG_PTR pos = Utils::get().ScanSection_Image(dxgk, Section_str, patten_str);
		if (pos) {
			this->g_DxgkGetDeviceStateRetaddr = pos + 13;
			return true;
		}
		else {
			auto print3_str = Encrypt("faild to get g_DxgkGetDeviceStateRetaddr");
			MYLOG(print3_str, true);
			return false;
		}
	}
	auto print4_str = Encrypt("faild to get BuildNumber");
	MYLOG(print4_str, true);
	return false;
}

void walker::TryGetRetaddrOffset(ULONG_PTR pRsp)
{
	if (m_retaddr_offset == 0) {
		ULONG64 Low = 0, High = 0;
		IoGetStackLimits(&Low, &High);
		PULONG64 Rsp = (PULONG64)pRsp;

		ULONG64 MarkRsp = 0;
		bool flagMagic = 0;
		bool flagExFree = 0;
		for (int i = 0; (ULONG64)Rsp < High - 8; Rsp++, i++) {
			if (Rsp[0] == g_DxgkGetDeviceStateRetaddr) {
				MarkRsp = (ULONG64)Rsp;
				m_retaddr_offset = MarkRsp - pRsp;
				m_stacksize = m_retaddr_offset + 0x28;
			}
		}
	}
}

bool walker::IsDWM(PEPROCESS Process)
{
	auto dwm_str = Encrypt("dwm.exe");
	CHAR ProcName[16]{};
	memset(ProcName, 0, 16);
	memcpy(ProcName,  ((pPsGetProcessImageFileName)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsGetProcessImageFileName, Gloable::get().Gloablepub))(Process), 15);
	if (!_stricmp(ProcName, dwm_str)) {
		return TRUE;
	}
	return FALSE;
}

UCHAR* walker::GenericShellcode(HOOK_CB cb, ULONG_PTR jmptarget, ULONG_PTR stiret)
{
	auto shellcode_str = Encrypt("\xFA\x53\xE8\x00\x00\x00\x00\x48\x83\xC4\x08\x50\x75\x07\x74\x05\xCD\x16\x48\x89\x08\x90\x53\x4D\x89\xFF\x51\xE8\x00\x00\x00\x00\x48\x83\xC4\x08\x52\x89\xD2\x56\x50\x58\x57\x4D\x89\xFF\x55\x89\xD2\x41\x50\x50\x58\x41\x51\xE8\x00\x00\x00\x00\x48\x83\xC4\x08\x41\x52\xE8\x00\x00\x00\x00\x48\x83\xC4\x08\x41\x53\x4D\x89\xFF\x41\x54\x75\x07\x74\x05\xCD\x16\x48\x89\x08\x90\x41\x55\x75\x07\x74\x05\xCD\x16\x48\x89\x08\x90\x41\x56\x50\x58\x41\x57\x4D\x87\xC7\x4D\x87\xF8\x9C\x4D\x89\xFF\x89\xD2\x48\x89\xE1\x50\x58\x48\x31\xF6\xE8\x00\x00\x00\x00\x48\x83\xC4\x08\x48\xC7\xC0\x00\x00\x00\x00\x89\xD2\x48\x83\xF8\x01\x50\x58\x75\x65\x50\x58\x48\xB8\x00\x00\x00\x00\x00\x01\x00\x00\x89\xD2\x65\x48\x8B\x1C\x25\x88\x01\x00\x00\x89\xD2\x48\x39\xD8\x75\x07\x74\x05\xCD\x16\x48\x89\x08\x90\x75\x3D\x75\x07\x74\x05\xCD\x16\x48\x89\x08\x90\x50\x58\x90\x50\x58\x48\x89\xE3\x4D\x87\xC7\x4D\x87\xF8\x48\xB8\x00\x00\x00\x00\x00\x10\x00\x00\x89\xD2\x48\x89\xC4\x75\x07\x74\x05\xCD\x16\x48\x89\x08\x90\x53\x89\xD2\x48\xC7\xC6\x01\x00\x00\x00\x50\x58\x50\x58\x48\xBB\x00\x00\x00\x00\x00\x01\x00\x00\x4D\x89\xFF\x56\x89\xD2\xE8\xA8\x01\x00\x00\x89\xD2\xFF\xD3\x4D\x87\xC7\x4D\x87\xF8\xE8\x23\x02\x00\x00\x89\xD2\x5E\x4D\x89\xFF\x89\xD2\x48\x83\xFE\x01\x4D\x87\xC7\x4D\x87\xF8\x75\x16\xE8\x00\x00\x00\x00\x48\x83\xC4\x08\x58\x89\xD2\x48\x89\xC4\x89\xD2\x89\xD2\x4D\x89\xFF\x4D\x89\xFF\x9D\x89\xD2\x41\x5F\x89\xD2\x41\x5E\x75\x07\x74\x05\xCD\x16\x48\x89\x08\x90\x41\x5D\x4D\x89\xFF\x41\x5C\x4D\x89\xFF\x41\x5B\xE8\x00\x00\x00\x00\x48\x83\xC4\x08\x41\x5A\x4D\x89\xFF\x41\x59\x75\x07\x74\x05\xCD\x16\x48\x89\x08\x90\x41\x58\xE8\x00\x00\x00\x00\x48\x83\xC4\x08\x5D\xE8\x00\x00\x00\x00\x48\x83\xC4\x08\x5F\x75\x07\x74\x05\xCD\x16\x48\x89\x08\x90\x5E\xE8\x00\x00\x00\x00\x48\x83\xC4\x08\x5A\xE8\x00\x00\x00\x00\x48\x83\xC4\x08\x59\xE8\x00\x00\x00\x00\x48\x83\xC4\x08\x5B\x4D\x87\xC7\x4D\x87\xF8\x58\x50\x58\x89\xD2\x90\x4D\x87\xC7\x4D\x87\xF8\x90\x75\x07\x74\x05\xCD\x16\x48\x89\x08\x90\x90\x4D\x87\xC7\x4D\x87\xF8\x90\x4D\x89\xFF\x90\x50\x58\x90\x4D\x87\xC7\x4D\x87\xF8\x90\x75\x07\x74\x05\xCD\x16\x48\x89\x08\x90\x90\x89\xD2\x90\x4D\x87\xC7\x4D\x87\xF8\x90\x75\x07\x74\x05\xCD\x16\x48\x89\x08\x90\x90\x4D\x89\xFF\x90\x4D\x87\xC7\x4D\x87\xF8\x90\x4D\x87\xC7\x4D\x87\xF8\x90\x50\x58\x90\x4D\x87\xC7\x4D\x87\xF8\x90\x75\x07\x74\x05\xCD\x16\x48\x89\x08\x90\x90\x89\xD2\x90\xE8\x00\x00\x00\x00\x48\x83\xC4\x08\x90\x50\x58\x90\x50\x58\x90\x4D\x87\xC7\x4D\x87\xF8\x90\x75\x07\x74\x05\xCD\x16\x48\x89\x08\x90\x90\xE8\x00\x00\x00\x00\x48\x83\xC4\x08\x90\x50\x58\x90\x4D\x89\xFF\x90\x4D\x89\xFF\x4D\x89\xFF\x68\x00\x00\x00\x10\x89\xD2\xC7\x44\x24\x04\x00\x00\x00\x10\x89\xD2\x48\x83\xEC\x28\x50\x4D\x87\xC7\x4D\x87\xF8\xC7\x04\x24\x00\x00\x00\x10\x50\x58\xC7\x44\x24\x04\x00\x00\x00\x10\x89\xD2\xC3\xE8\x00\x00\x00\x00\x48\x83\xC4\x08\x4D\x89\xFF\x50\x58\x75\x07\x74\x05\xCD\x16\x48\x89\x08\x90\x4C\x8D\x5C\x24\x08\x50\x58\x90\x4D\x89\xFF\xEB\x0A\x4D\x89\xFF\x9D\x50\x58\x0F\x05\x50\x58\x75\x07\x74\x05\xCD\x16\x48\x89\x08\x90\x48\x83\xE4\xF0\x75\x07\x74\x05\xCD\x16\x48\x89\x08\x90\x90\x50\x58\x90\x4D\x89\xFF\x41\x53\x4D\x87\xC7\x4D\x87\xF8\x90\xE8\x00\x00\x00\x00\x48\x83\xC4\x08\x41\x53\x4D\x87\xC7\x4D\x87\xF8\x90\x4D\x89\xFF\x48\x83\xEC\x30\x4D\x89\xFF\x90\x75\x07\x74\x05\xCD\x16\x48\x89\x08\x90\x41\xFF\x73\xF8\x89\xD2\x90\xE8\x00\x00\x00\x00\x48\x83\xC4\x08\x48\x89\xFF\x50\x58\xC3\x50\x58\x50\x58\x89\xD2\x90\x4D\x87\xC7\x4D\x87\xF8\x48\x89\xFF\x89\xD2\x41\x5B\x4D\x89\xFF\x90\x50\x58\x48\x89\xFF\x4D\x87\xC7\x4D\x87\xF8\x48\x83\xC4\x38\x4D\x89\xFF\x90\x50\x58\x48\x89\xFF\xE8\x00\x00\x00\x00\x48\x83\xC4\x08\x5C\x89\xD2\x90\x75\x07\x74\x05\xCD\x16\x48\x89\x08\x90\x48\x89\xFF\xE8\x00\x00\x00\x00\x48\x83\xC4\x08\x41\x53\x75\x07\x74\x05\xCD\x16\x48\x89\x08\x90\x90\x89\xD2\x48\x89\xFF\x89\xD2\xC3\x4D\x87\xC7\x4D\x87\xF8\x4D\x87\xC7\x4D\x87\xF8");
	UCHAR shellcode[1000];
	memcpy(shellcode, shellcode_str, 955);

	*(ULONG_PTR*)(shellcode + 0x105) = (ULONG_PTR)cb;
	LARGE_INTEGER v{};

	auto Code90_str = Encrypt("\x90\x90");
	auto sub_rsp0x20_str = Encrypt("\x48\x83\xec\x20");
	memcpy(shellcode + 0x291, Code90_str, 2);
	memcpy(shellcode + 0x293, sub_rsp0x20_str, 4);
	memset(shellcode + 0x282, 0x90, 15);

	v.QuadPart = stiret;
	*(ULONG*)(shellcode + 0x2A1) = v.LowPart;
	*(ULONG*)(shellcode + 0x2AB) = v.HighPart;

	*(ULONG*)(shellcode + 0x8E) = 0;

	if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2){
		ULONG64 StackMem = (ULONG64)KCall::get().KAllocatePool(0x30000);
		if (!StackMem) {
			auto str_pr = Encrypt("falid to alloc Stack mem");
			MYLOG(str_pr, false);
		}
		StackMem += 0xC000;
		*(ULONG64*)(shellcode + 0xDE) = StackMem;
	}
	else {
		ULONG64 StackMem = ((pMmCreateKernelStack)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmCreateKernelStack, Gloable::get().Gloablepub))(false, 0, 0);
		if (!StackMem) {
			auto str_pr = Encrypt("falid to alloc Stack mem");
			MYLOG(str_pr, false);
		}
		*(ULONG64*)(shellcode + 0xDE) = StackMem;
	}

	UCHAR* code = (UCHAR*)KCall::get().KAllocatePool(sizeof(shellcode));
	memcpy(code, shellcode, sizeof(shellcode));
	return code;
}


