#include "..\..\Crypt\Crypter.hpp"

#include "..\..\PDB Analyze\GloableInitialize.h"
#include "..\..\Utils\Utils.h"
#include "..\..\AsmCode\KernelAsm.h"
#include "..\..\R3Mem\R3Mem.h"
#include "..\..\RW\RW.h"
#include "..\..\PTE\r0Memory.h"
#include "..\khook\khook3.h"
#include "kdxrender.h"
#include "KCall.h"
#include "InjectDwm.h"
#include <ntimage.h>
#include "dwm_dlldata.h"
#include "PeMapper.h"

ULONG64 alloc_starttime = 0;
UCHAR TmpTable[0x2000]{};

__forceinline VOID Reboot() {
	return;
}

__forceinline PULONG64 GetUserRspPtr() {
	ULONG64 pSyscall = ((ULONG64)AsmReadMsr(0xC0000082));
	if (!pSyscall)return 0;
	ULONG offset = *(ULONG*)(pSyscall + 8);
	return (PULONG64)__readgsqword(offset);
}

__forceinline bool checkinjectenv()
{
	PULONG64 ursp = GetUserRspPtr();
	bool result = false;
	if (R3Mem::get().MmiGetPhysicalAddress(ursp)) {
		PVOID uv = mem::r<PVOID>(ursp);
		if ((ULONG64)uv < MmUserProbeAddress)
		{
			if (R3Mem::get().MmiGetPhysicalAddress(uv)) {
				result = true;
			}
		}
	}
	return result;
}

__forceinline ULONG64 calcAllocSize() {
	IMAGE_DOS_HEADER* idh = (IMAGE_DOS_HEADER*)dwm_dlldata::dll;
	IMAGE_NT_HEADERS* inh = (IMAGE_NT_HEADERS*)(dwm_dlldata::dll + idh->e_lfanew);

	ULONG ImageSize = inh->OptionalHeader.SizeOfImage;
	ULONG DllDataSize = sizeof(dwm_dlldata::dll);
	ULONG ShellCodeSize = 130;
	ULONG UserModeHookCodeSize = 0x200;

	return ImageSize + ShellCodeSize + UserModeHookCodeSize + UserModeHookCodeSize;
}

ULONG GetTableOff() {
	ULONG bn = Gloable::get().Gvar_version.dwBuildNumber;
	if (bn < WIN10) {
		return 0x28;
	}
	else if (bn == WIN10_1511) {
		return 0x60;
	}
	else if (bn >= WIN10_1607 && bn <= WIN10_1809) {
		return 0xD8;
	}
	else if (bn >= WIN10_1903 && bn <= WIN10_1909) {
		return 0xB0;
	}
	else if (bn >= WIN10_2004) {
		return 0x90;
	}
	else if (bn >= WIN11_22H2) {
		return 0xE0;
	}
	return 0;

}

ULONG GetContextOff() {
	ULONG bn = Gloable::get().Gvar_version.dwBuildNumber;
	if (bn < WIN10) {
		return 0x50;
	}
	else if (bn == WIN10_1511) {
		return 0x90;
	}
	else if (bn >= WIN10_1607 && bn <= WIN10_1909) {
		return 0xE0;
	}
	else if (bn >= WIN10_2004) {
		return 0xC0;
	}
	else if (bn >= WIN11_22H2) {
		return 0x108;
	}
	return 0;
}

bool InjectDwm::initializeInjetDwm()
{
	m_History = R3Mem::get().NewHistory();
	WCHAR Name[300] = { 0 };
	auto path_Str = Encrypt("\\??\\C:\\Windows\\System32\\dwmcore.dll");
	Utils::get().AnsiToUnicode(path_Str, Name, 260);
	KBuffer dwmcore = KCall::get().KLoadLibrary(Name);

	auto Section_str = Encrypt(".text");
	auto Code_str = Encrypt("89 ?? 24 B8 01 00 00 E8 ?? ?? ?? ?? 85 C0");
	ULONG64 pos = Utils::get().ScanSection_Image(dwmcore.Address, Section_str, Code_str);
	if (pos != 0) {
		this->CComposition_Present = *(LONG*)(pos + 8) + pos + 12;
	}

	if (!this->CComposition_Present)
	{
		auto Code_str_WIN1124H2_25H2 = Encrypt("48 8B F9 45 33 ?? 48 8B 05 ?? ?? ?? ?? 48 85 C0 0F 85 ?? ?? ?? ?? F6 05");
		pos = Utils::get().ScanSection_Image((PVOID)dwmcore.Address, Section_str, Code_str_WIN1124H2_25H2);
		if (pos != 0) {
			this->CComposition_Present = (ULONG64)Utils::get().KGetFunctionBegin((PVOID)dwmcore.Address, (PVOID)pos);
		}
	}

	if (!this->CComposition_Present) {
		auto Code_str2 = Encrypt("49 8D 4B D8 48 FF 15");
		pos = Utils::get().ScanSection_Image((PVOID)dwmcore.Address, Section_str, Code_str2);
		if (pos != 0) {
			this->CComposition_Present = (ULONG64)Utils::get().KGetFunctionBegin((PVOID)dwmcore.Address, (PVOID)pos);
		}
		else {
			auto Code_str3 = Encrypt("40 B7 01 FF 15");
			pos = Utils::get().ScanSection_Image((PVOID)dwmcore.Address, Section_str, Code_str3);
			if (pos != 0) {
				this->CComposition_Present = (ULONG64)Utils::get().KGetFunctionBegin((PVOID)dwmcore.Address, (PVOID)pos);
			}
		}
	}

	if (!this->CComposition_Present)
	{
		auto Code_str4 = Encrypt("48 33 C4 48 89 ?? ?? 48 8B 05 ?? ?? ?? ?? 45 33 ED 48 8B F9 48 85 C0 0F 85");
		pos = Utils::get().ScanSection_Image((PVOID)dwmcore.Address, Section_str, Code_str4);
		if (pos != 0) {
			this->CComposition_Present = (ULONG64)Utils::get().KGetFunctionBegin((PVOID)dwmcore.Address, (PVOID)pos);
			this->CComposition_Present += 10;
		}
	}

	if (this->CComposition_Present != 0) {
		this->Offset_CComposition_Present = this->CComposition_Present - (ULONG64)dwmcore.Address;
		this->CComposition_Present_HdeSize = Utils::get().HdeCalc(this->CComposition_Present, 12);
		memcpy(this->CComposition_Present_Oricode, (PVOID)this->CComposition_Present, this->CComposition_Present_HdeSize);
	}

	KCall::get().KFreeLibrary(dwmcore);
	if (this->Offset_CComposition_Present == 0) {
		auto error_str = Encrypt("faild to find CComposition_Present or CComposition_ProcessComposition");
		MYLOG(error_str, true);
		return false;
	}

	return true;
}


bool InjectDwm::initializeInjectDwm2()
{
	auto path_str = Encrypt("\\SystemRoot\\system32\\ntdll.dll");
	WCHAR wstr[100]{};
	Utils::get().AnsiToUnicode(path_str, wstr, 99);
	KBuffer ntdll = KCall::get().KLoadLibrary(wstr);

	PVOID krnl = (PVOID)ntdll.Address;
	auto Section_str = Encrypt(".text");
	auto Code_str = Encrypt("48 8D 0D ?? ?? ?? ?? FF 15 ?? ?? ?? ?? 48 8B 05 ?? ?? ?? ?? 48 89 ?? ?? ?? 45 33 C0");
	ULONG_PTR pos = Utils::get().ScanSection_Image(krnl, Section_str, Code_str);
	if (pos) {
		ULONG_PTR v = *(LONG*)(pos + 3) + pos + 7;
		this->m_offset_ContextRecord = v - (ULONG_PTR)krnl;
	}
	else {
		auto Code_str2 = Encrypt("48 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 48 8B 05 ?? ?? ?? ?? 48 89 ?? ?? ?? 45 33 C0");
		pos = Utils::get().ScanSection_Image(krnl, Section_str, Code_str2);
		if (pos) {
			ULONG_PTR v = *(LONG*)(pos + 3) + pos + 7;
			this->m_offset_ContextRecord = v - (ULONG_PTR)krnl;
		}
		else {
			auto Code_str3 = Encrypt("48 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 48 8B 44 24 ?? 48 89 05");
			pos = Utils::get().ScanSection_Image(krnl, Section_str, Code_str3);
			if (pos) {
				ULONG_PTR v = *(LONG*)(pos + 3) + pos + 7;
				this->m_offset_ContextRecord = v - (ULONG_PTR)krnl;
			}
		}
	}

	KCall::get().KFreeLibrary(ntdll);
	if (!this->m_offset_ContextRecord) {
		auto error_str = Encrypt("faild to find ContextRecord");
		MYLOG(error_str, true);
		return false;
	}

	return true;
}

void InjectDwm::DwmInjectCallback()
{
	InjectDwm::get().DwmHandlerInject(false);
}

void InjectDwm::DwmHandlerInject(bool FreeExec)
{
	if (this->m_zeroed == false)
		this->DwmHandlerInjectImpl(FreeExec);
}

void InjectDwm::DwmHandlerInjectImpl(bool FreeExec)
{
	if (AsmReadCr8() >= 2)
		return;
	if (ExGetPreviousMode() != UserMode)
		return;

	if (!this->m_bEnd) {
		if (!this->m_bInjected) {
			this->TrySwitchDWM();
			if (this->DWMProcess != 0) {
				TryInjectDWM();
			}
			if (this->m_BaseAddr && alloc_starttime) {
				if (Utils::get().GetRealTime() - alloc_starttime > 15000)
					Reboot();
			}
		}
		else {
			this->TryFreeDWM();
		}

		if (this->m_bInjected && this->m_uInjectedTime) {
			if (Utils::get().GetRealTime() - this->m_uInjectedTime > 15000) {
				Reboot();
			}
		}
	}
}

void InjectDwm::TrySwitchDWM()
{
	if (m_zeroed == false)
		this->TrySwitchDWMImpl();
}

void InjectDwm::TrySwitchDWMImpl()
{
	if (this->DWMProcess == 0) {
		CHAR pName[16] = { 0 };
		UCHAR* Name =  ((pPsGetProcessImageFileName)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsGetProcessImageFileName, Gloable::get().Gloablepub))(PsGetCurrentProcess());
		if (Name) {
			memcpy(pName, Name, 15);
			auto process_str = Encrypt("dwm.exe");
			if (!_stricmp(pName, process_str)) {
				DWMProcess = PsGetCurrentProcess();
			}
		}
	}
}

void InjectDwm::TryInjectDWM()
{
	if (this->m_zeroed == false) {
		this->TryInjectDWMImpl();
	}
}

void InjectDwm::TryInjectDWMImpl()
{
	if (((pPsGetCurrentThreadProcess)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsGetCurrentThreadProcess, Gloable::get().Gloablepub))() == PsGetCurrentProcess() && ExGetPreviousMode() == UserMode) {

		if (DWMProcess != 0 && PsGetCurrentProcess() == DWMProcess) {
			if (m_bInjected == false) {
				if (checkinjectenv() == true)
				{
					static SHORT exec_lock = 0;
					static ULONG64 exec_last_time = 0;
					if (InterlockedCompareExchange16(&exec_lock, 1, 0) == 0) {
						ULONG64 now_time = Utils::get().GetRealTime();
						int detal_time = 1000;
						if (now_time - exec_last_time > detal_time) {
							exec_last_time = now_time;
							bool resu = 0;
							DPC_CLI_BEGIN

							resu = this->DoInjectDWM();

							DPC_CLI_END

							m_bInjected = resu;
							if (m_bInjected)
								m_uInjectedTime = Utils::get().GetRealTime();
						}
						exec_lock = 0;
					}
				}
			}
		}
	}
}

void InjectDwm::TryFreeDWM()
{
	if (m_zeroed == false)
		this->TryFreeDWMImpl();
}

void InjectDwm::TryFreeDWMImpl()
{
	static int step = 0;
	if (step == 0) {
		if (m_bInjected == true) {
			static SHORT exec_lock = 0;
			static ULONG64 exec_last_time = 0;
			if (InterlockedCompareExchange16(&exec_lock, 1, 0) == 0) {
				ULONG64 now_time = Utils::get().GetRealTime();
				int detal_time = 300;
				if (now_time - exec_last_time > detal_time) {
					exec_last_time = now_time;

					if (Utils::get().GetRealTime() - m_uInjectedTime > 1000) {
						if (step == 0) {
							if (this->GetDWMVarsImpl()) {
								step = 1;
							}
						}
						if (step == 1) {
							if (this->FreeDWMImpl()) {
								m_bEnd = true;
								step = 999;
							}
						}
					}
					if (Utils::get().GetRealTime() - m_uInjectedTime > 10000) {
						Reboot();
					}
				}
				exec_lock = 0;
			}
		}
	}
}

void InjectDwm::ProcessSwapChain(ULONG64 SwapChain)
{
	return;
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

	ULONG Tableoff = GetTableOff();
	ULONG Contextoff = GetContextOff();
	ULONG64 Table = mem::r<ULONG64>(SwapChain + Tableoff);
	ULONG64 pFunctionTable = mem::r<ULONG64>(Table + Contextoff);


	ULONG_PTR NewTable = m_userbuffer + 0x3000;

	Utils::get().MmiReadVirtualAddressSafe((DWORD64)(pFunctionTable - 0x1000), (PVOID)TmpTable, 0x2000);
	mem::w_t(NewTable, (PVOID)(pFunctionTable - 0x1000), 0x2000);
	PULONG64 pNewFunctionTable = (PULONG64)(NewTable + 0x1000);
	mem::w<ULONG64>((ULONG64)&pNewFunctionTable[0], m_pBeep);

	mem::w<ULONG64>(Table + Contextoff, (ULONG64)pNewFunctionTable);

	if (smap == true) {
		cr4.SMAP = 1;
		AsmWriteCr4(cr4.all);
	}
	if (i_enable)
		AsmSti();
}

void InjectDwm::GenericShellcode(PVOID cb, ULONG_PTR jmptarget, PVOID buffer)
{
	UCHAR shellcode[200] = {};

	auto shellcode_str = Encrypt("\x90\x50\x53\x51\x52\x56\x57\x55\x41\x50\x41\x51\x41\x52\x41\x53\x41\x54\x41\x55\x41\x56\x41\x57\x9C\x48\xBB\x00\x00\x00\x00\x00\x01\x00\x00\x48\x89\xE1\xE8\x4A\x00\x00\x00\xFF\xD3\xE8\x68\x00\x00\x00\x9D\x41\x5F\x41\x5E\x41\x5D\x41\x5C\x41\x5B\x41\x5A\x41\x59\x41\x58\x5D\x5F\x5E\x5A\x59\x5B\x58\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x50\xC7\x04\x24\x00\x00\x00\x10\xC7\x44\x24\x04\x00\x00\x00\x10\xC3\x4C\x8D\x5C\x24\x08\x90\xEB\x03\x9D\x0F\x05\x48\x83\xE4\xF0\x90\x90\x41\x53\x90\x41\x53\x90\x48\x83\xEC\x30\x90\x41\xFF\x73\xF8\x90\x48\x89\xFF\xC3\x90\x48\x89\xFF\x41\x5B\x90\x48\x89\xFF\x48\x83\xC4\x38\x90\x48\x89\xFF\x5C\x90\x48\x89\xFF\x41\x53\x90\x48\x89\xFF\xC3");
	memcpy(shellcode, shellcode_str, 185);

	*(ULONG_PTR*)(shellcode + 0x1b) = (ULONG_PTR)cb;
	LARGE_INTEGER v{};
	v.QuadPart = jmptarget;
	*(ULONG*)(shellcode + 0x68) = v.LowPart;
	*(ULONG*)(shellcode + 0x70) = v.HighPart;

	memcpy(buffer, shellcode, sizeof(shellcode));
}

bool InjectDwm::DoInjectDWM()
{
	if (!this->ReadyDwmCore())
		return false;
	if (m_BaseAddr == 0) {
		this->AllocateMemImpl();
		if (m_BaseAddr)
		{
			alloc_starttime = Utils::get().GetRealTime();
		}
	}
	if (m_BaseAddr == 0)
		return false;
	ULONG64 pSyscall = ((ULONG64)AsmReadMsr(0xC0000082));
	if (!pSyscall)return false;
	ULONG offset = *(ULONG*)(pSyscall + 8);
	if ((offset & 0xFF) != 0x10) {
		return false;
	}
	bool result = false;

	PULONG64 ursp = (PULONG64)(KCall::get().KGetRspBase() - 0x28);

	ULONG64 rspOriginValue = mem::r<ULONG64>(ursp);
	if (!R0Mem::get().MiAddrIsExecute(rspOriginValue)) {
		return false;
	}

	unsigned char shellcode[200] = { 0 };
	auto shellcode_str = Encrypt("\x90\x50\x53\x51\x52\x56\x57\x55\x41\x50\x41\x51\x41\x52\x41\x53\x41\x54\x41\x55\x41\x56\x41\x57\x9C\x48\xB9\x00\x00\x00\x00\x00\x00\x10\x00\x48\xBB\x00\x00\x00\x00\x00\x00\x01\x00\xE8\x30\x00\x00\x00\xFF\xD3\xE8\x3E\x00\x00\x00\x9D\x41\x5F\x41\x5E\x41\x5D\x41\x5C\x41\x5B\x41\x5A\x41\x59\x41\x58\x5D\x5F\x5E\x5A\x59\x5B\x58\x50\xC7\x04\x24\x00\x00\x00\x10\xC7\x44\x24\x04\x00\x00\x00\x10\xC3\x4C\x8D\x5C\x24\x08\x48\x83\xE4\xF0\x41\x53\x41\x53\x48\x83\xEC\x30\x41\xFF\x63\xF8\x41\x5B\x48\x83\xC4\x38\x5C\x41\xFF\xE3");
	memcpy(shellcode, shellcode_str, 130);
	IMAGE_DOS_HEADER* idh = (IMAGE_DOS_HEADER*)dwm_dlldata::dll;
	IMAGE_NT_HEADERS* inh = (IMAGE_NT_HEADERS*)(dwm_dlldata::dll + idh->e_lfanew);

	ULONG ImageSize = inh->OptionalHeader.SizeOfImage;
	ULONG DllDataSize = sizeof(dwm_dlldata::dll);
	ULONG ShellCodeSize = 130;
	ULONG UserModeHookCodeSize = 0x200;

	int all_size = ImageSize + ShellCodeSize + UserModeHookCodeSize + UserModeHookCodeSize;

	ULONG_PTR pMem = m_BaseAddr;
	if (pMem) {
		RenderThread = PsGetCurrentThread();
		khook3::get().SetShellcodeThread(RenderThread);
		ULONG_PTR pImage = pMem;
		ULONG_PTR pShellcode = pMem + ImageSize;
		ULONG_PTR pHookCode = pMem + ImageSize + ShellCodeSize;

		PE::MapPE((PUCHAR)dwm_dlldata::dll, (PUCHAR)pMem);
		auto str1 = Encrypt("Entry");
		ULONG64 Entry = (ULONG64)PE::GetMemProcAddress((PVOID)pImage, str1);

		auto str2 = Encrypt("exp_swapchain");
		ULONG SymbolOffset = PE::GetSymbolOffset((PVOID)dwm_dlldata::dll, str2);
		ULONG64 Value = *(ULONG64*)(SymbolOffset + (PUCHAR)dwm_dlldata::dll);
		ULONG64 DataOffset = Value - inh->OptionalHeader.ImageBase;

		ULONG64 SwapChainPointer = (ULONG64)(DataOffset + pImage);
		m_SwapChainPointer = SwapChainPointer;

		auto str3 = Encrypt("exp_beep");
		SymbolOffset = PE::GetSymbolOffset((PVOID)dwm_dlldata::dll, str3);
		Value = *(ULONG64*)(SymbolOffset + (PUCHAR)dwm_dlldata::dll);
		DataOffset = Value - inh->OptionalHeader.ImageBase;
		ULONG64 BeepPointer = (ULONG64)(DataOffset + pImage);
		m_BeepPointer = BeepPointer;

		auto str4 = Encrypt("exp_buffer");
		SymbolOffset = PE::GetSymbolOffset((PVOID)dwm_dlldata::dll, str4);
		Value = *(ULONG64*)(SymbolOffset + (PUCHAR)dwm_dlldata::dll);
		DataOffset = Value - inh->OptionalHeader.ImageBase;
		ULONG64 UserBufferPointer = (ULONG64)(DataOffset + pImage);
		m_UserBufferPointer = UserBufferPointer;
		mem::w<ULONG_PTR>(m_UserBufferPointer, InjectDwm::get().m_offset_ContextRecord);

		if (R3Mem::get().MmiGetPhysicalAddress(ursp)) {
			ULONG64 OriginValue = mem::r<ULONG64>(ursp);

			this->GenericShellcode((PVOID)Entry, OriginValue, shellcode);

			mem::w_t(pShellcode, shellcode, sizeof(shellcode));

			{
				ULONG_PTR pCComposition_Present = m_dwmcore + Offset_CComposition_Present;

				UCHAR HookCode[0x200] = { 0 };

				auto shellcode_str2 = Encrypt("\x90\x50\x53\x51\x52\x56\x57\x55\x41\x50\x41\x51\x41\x52\x41\x53\x41\x54\x41\x55\x41\x56\x41\x57\x9C\x48\x89\xE1\x48\xBB\x00\x00\x00\x00\x00\x01\x00\x00\xE8\x4A\x00\x00\x00\xFF\xD3\xE8\x68\x00\x00\x00\x9D\x41\x5F\x41\x5E\x41\x5D\x41\x5C\x41\x5B\x41\x5A\x41\x59\x41\x58\x5D\x5F\x5E\x5A\x59\x5B\x58\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x50\xC7\x04\x24\x00\x00\x00\x10\xC7\x44\x24\x04\x00\x00\x00\x10\xC3\x4C\x8D\x5C\x24\x08\x90\xEB\x03\x9D\x0F\x05\x48\x83\xE4\xF0\x90\x90\x41\x53\x90\x41\x53\x90\x48\x83\xEC\x30\x90\x41\xFF\x73\xF8\x90\x48\x89\xFF\xC3\x90\x48\x89\xFF\x41\x5B\x90\x48\x89\xFF\x48\x83\xC4\x38\x90\x48\x89\xFF\x5C\x90\x48\x89\xFF\x41\x53\x90\x48\x89\xFF\xC3");
				memcpy(HookCode, shellcode_str2, 185);
				*(ULONG64*)(HookCode + 0x1E) = Entry;
				UCHAR dwmcoreOricode[50] = { 0 };
				mem::read(pCComposition_Present, dwmcoreOricode, 50);
				CComposition_Present_HdeSize = Utils::get().HdeCalc((ULONG_PTR)dwmcoreOricode, 12);
				memcpy(HookCode + 0x4a, dwmcoreOricode, CComposition_Present_HdeSize);
				memcpy(CComposition_Present_Oricode, dwmcoreOricode, CComposition_Present_HdeSize);

				LARGE_INTEGER intAddr = { 0 };
				intAddr.QuadPart = pCComposition_Present + CComposition_Present_HdeSize;

				*(ULONG*)(HookCode + 0x68) = intAddr.LowPart;
				*(ULONG*)(HookCode + 0x70) = intAddr.HighPart;

				mem::w_t(pHookCode, HookCode, 185);

				UCHAR jmpcode[12];
				auto shellcode_str3 = Encrypt("\x48\xB8\x00\x00\x00\x00\x00\x10\x00\x00\x50\xC3");
				memcpy(jmpcode, shellcode_str3, 12);
				int hdelen = CComposition_Present_HdeSize;

				*(ULONG_PTR*)(jmpcode + 2) = pHookCode;

				mem::w_t(pCComposition_Present, jmpcode, 12);
			}

			memset((PVOID)dwm_dlldata::dll, 0, sizeof(dwm_dlldata::dll));

			result = true;
		}
	}
	return result;
}

bool InjectDwm::GetDWMVarsImpl()
{
	bool i_enable = AsmReadRFlags() & 0x200;
	if (i_enable){
		AsmCli();
	}
	ULONG64 oldcr3 = this->SwitchToProcessCr3(DWMProcess);

	bool result = false;
	m_userbuffer = mem::r<ULONG64>(m_UserBufferPointer);
	ULONG_PTR DWMSwapChain = mem::r<ULONG64>(m_SwapChainPointer);
	if (DWMSwapChain != 0  ) {
		m_pBeep = mem::r<ULONG64>(m_BeepPointer);
		kdxrender::get().SetDWM(DWMProcess, DWMSwapChain, m_userbuffer);
		kdxrender::get().KernelDxHook_SetDwm((ULONG64)DWMProcess);
		this->ProcessSwapChain(m_DWMSwapChain);
		result = true;
	}

	AsmWriteCr3(oldcr3);

	if (i_enable)
		AsmSti();

	return result;
}

ULONG64 InjectDwm::SwitchToProcessCr3(PEPROCESS proc)
{
	ULONG64 newcr3 = KCall::get().KGetProcessCr3(proc);
	ULONG64 oldcr3 = AsmReadCr3();

	ULONG64 tail = oldcr3 & 0xFFF;
	newcr3 = (newcr3 & 0xFFFFFFFFFFFFF000) | tail;

	AsmWriteCr3(newcr3);
	return oldcr3;
}

bool InjectDwm::FreeDWMImpl()
{
	if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_23H2)
		return true;
	bool i_enable = AsmReadRFlags() & 0x200;
	if (i_enable)
		AsmCli();
	ULONG64 oldcr3 = SwitchToProcessCr3(DWMProcess);

	mem::w_t(m_dwmcore + Offset_CComposition_Present,
		CComposition_Present_Oricode, CComposition_Present_HdeSize);

	bool result = R3Mem::get().FreeHistory(m_History);
	if (result) {
		for (int i = 0; i < m_AllocateSize / 0x1000; i++) {
			if (R3Mem::get().MmiGetPhysicalAddress((PVOID)(m_BaseAddr + i * 0x1000)))
				Reboot();
			R3Mem::get().MmiFlushTLB((PVOID)(m_BaseAddr + i * 0x1000));
		}
	}
	AsmWriteCr3(oldcr3);
	if (i_enable)
		AsmSti();

	memset((PVOID)dwm_dlldata::dll, 0, sizeof(dwm_dlldata::dll));
	if (result)
		R3Mem::get().DeleteHistory(m_History);

	return result;
}

bool InjectDwm::ReadyDwmCore()
{
	auto dwmcore_str = Encrypt("dwmcore.dll");
	if (m_dwmcore == 0) {
		m_dwmcore = (ULONG_PTR)Utils::get().GetUserModeModuleBaseX64A(dwmcore_str);
		return m_dwmcore != 0;
	}
	return true;
}

VOID InjectDwm::AllocateMemImpl()
{
	m_BaseAddr = this->AllocR3Mem(calcAllocSize());
	m_AllocateSize = calcAllocSize();
}

ULONG_PTR InjectDwm::AllocR3Mem(SIZE_T sz)
{
	return R3Mem::get().AllocR3Mem(sz, m_History);
}
