#include "..\Crypt\Crypter.hpp"

#include <ntifs.h>
#include <intrin.h>
#include "Dispatch.h"
#include "..\PDB Analyze/GloableInitialize.h"
#include "..\RW/RW.h"
#include "..\VAD/VAD.h"
#include "..\Utils/Utils.h"
#include "..\Common/Common.h"
#include "..\PTE\r0Memory.h"
#include "..\DWM\Draw\Draw.h"
#include "..\DWM\Draw\kdxrender.h"

void Dispatch::Test(PVOID data)
{

}

void Dispatch::GetModule(PVOID data)
{
	PModuleInfo info = (PModuleInfo)data;
	if (info && info->moduleName && info->pid)
	{
		if (info->flags == 0){
			VAD::get().QueryR3ModuleBasebyVad((HANDLE)info->pid, info->moduleName, info->Module, info->ModuleSize, false);
		}
		else if(info->flags == 1){
			VAD::get().GetMoudleBase_EAC((HANDLE)info->pid, info->moduleName, info->Module, info->ModuleSize);
		}
		else if (info->flags == 2) {
			RW::get().GetModuleBaseEx((HANDLE)info->pid, info->moduleName, info->Module, info->ModuleSize, info->Is64bit);
		}
	}
}

void Dispatch::ReadMem(PVOID data)
{
	PReadWriteInfo info = (PReadWriteInfo)data;
	if (info && info->BaseAddress && info->pid && info->Buffer)
	{
		HANDLE Npid = (HANDLE)info->pid;
		if (this->Opid == NULL || this->Opid != Npid)
		{
			this->G_TargetCR3 = NULL;
			this->Opid = Npid;
		}
		if (!this->G_TargetCR3)
		{
			PReadWriteInfo info = (PReadWriteInfo)data;
			this->G_TargetCR3 = RW::get().GetTarget_Cr3((HANDLE)info->pid);
		}
		if (info->ReadFlags == 1 || !info->ReadFlags)
		{
			RW::get().Physical_Read((HANDLE)info->pid, this->G_TargetCR3, info->BaseAddress, info->size, info->Buffer);
		}
		else if (info->ReadFlags == 2)
		{
			RW::get().Physical_Read2((HANDLE)info->pid, this->G_TargetCR3, info->BaseAddress, info->size, info->Buffer);
		}
	}
}

void Dispatch::WriteMem(PVOID data)
{
	PReadWriteInfo info = (PReadWriteInfo)data;
	if (info && info->BaseAddress && info->pid && info->Buffer)
	{
		HANDLE Npid = (HANDLE)info->pid;
		if (this->Opid == NULL || this->Opid != Npid)
		{
			this->G_TargetCR3 = NULL;
			this->Opid = Npid;
		}
		if (!this->G_TargetCR3)
		{
			PReadWriteInfo info = (PReadWriteInfo)data;
			this->G_TargetCR3 = RW::get().GetTarget_Cr3((HANDLE)info->pid);
		}
		RW::get().Physical_Write2((HANDLE)info->pid, G_TargetCR3, info->BaseAddress, info->size, info->Buffer);
	}
}

void Dispatch::QueryMem(PVOID data)
{
	PEPROCESS process{};
	MY_ATTACH_OBJ Obj{};
	PQueryMemoryInfo info = (PQueryMemoryInfo)data;
	if (info && info->memoryInfo && info->pid && info->BaseAddress)
	{
		PVOID VirtualAddress = (PVOID)info->BaseAddress;
		ULONG64 KernelPhysical{};
		MyMEMORY_BASIC_INFORMATION mbi{};
		OWN_HARDWARE_PTE kernelpte{};
		process = RW::get().LookupProcess((HANDLE)info->pid);
		if (!process) { return; }
		ULONG64 Cr3 = RW::get().GetTarget_Cr3((HANDLE)info->pid);

		Utils::get().AttackProcess2(Cr3, &Obj);

		((pZwQueryVirtualMemory)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwQueryVirtualMemory, Gloable::get().Gloablepub))(NtCurrentProcess(), VirtualAddress, MemoryBasicInformation, &mbi, sizeof(mbi), NULL);
		kernelpte.pte_value = *(ULONG64*)RW::get().GetPte((ULONG64)VirtualAddress);
		kernelpte.pde_value = *(ULONG64*)RW::get().GetPde((ULONG64)VirtualAddress);
		kernelpte.pdpte_value = *(ULONG64*)RW::get().GetPdpte((ULONG64)VirtualAddress);
		kernelpte.pxe_value = *(ULONG64*)RW::get().GetPml4e((ULONG64)VirtualAddress);

		KernelPhysical = (kernelpte.pte_value & ((~0xfull << 8) & 0xfffffffffull)) + ((ULONG64)VirtualAddress & 0xFFF);

		Utils::get().DeatchProcess2(&Obj);

		memcpy(info->memoryInfo, &mbi, sizeof(mbi));
		memcpy(info->pte_info, &kernelpte, sizeof(kernelpte));
		*info->PhysicalAddress = KernelPhysical;
		*info->Cr3 = Cr3;
	}

}

void Dispatch::ProtectProcess(PVOID data)
{
	PProtectInfo info = (PProtectInfo)data;
	if (info && info->pid)
	{
	}
}

void Dispatch::RemoteCall(PVOID data)
{
	PRemoteCallInfo info = (PRemoteCallInfo)data;
	if (info && info->shellcode && info->shellcodeSize)
	{
	}
}

void Dispatch::GetPid(PVOID data)
{
	PGetPIDInfo info = (PGetPIDInfo)data;
	if (info && info->ProcessName && info->NameSize)
	{
		info->pid = (ULONG64)RW::get().GetPid(info->ProcessName, info->PathName, info->NameSize, info->InheritedID, info->VadNodeName);
	}
}

void Dispatch::KmInit(PVOID data)
{
	PMouseInfo info = (PMouseInfo)data;
	static NTSTATUS status_km = STATUS_UNSUCCESSFUL;
	if (NT_SUCCESS(status_km))
	{
		info->ErrorCode = 1;
		return;
	}
	if (info)
	{
		if (!NT_SUCCESS(status_km))
			info->ErrorCode = -1;
		else
			info->ErrorCode = 1;
	}
}

void Dispatch::MM(PVOID data)
{
	PMouseInfo info = (PMouseInfo)data;
	if (info)
	{
		if ((info->LastX == 0) && (info->LastY == 0)) return;
	}
}

void Dispatch::MClick(PVOID data)
{
	PMouseInfo info = (PMouseInfo)data;
	if (info)
	{
	}
}

void Dispatch::KClick(PVOID data)
{
	PKeyboardInfo info = (PKeyboardInfo)data;
	if (info)
	{
	}
}

void Dispatch::HideDebug(PVOID data)
{
	PDebugDriverInfo info = (PDebugDriverInfo)data;
	static BOOLEAN InitFlags = FALSE;
	if (info)
	{
		if (InitFlags == FALSE)
		{
			InitFlags = TRUE;
		}
	}
}

void Dispatch::ProtectW(PVOID data)
{
	PProtectWindowsInfo info = (PProtectWindowsInfo)data;
	if (info->HWnd)
	{
		HANDLE CurhWnd = info->HWnd;

		KAPC_STATE apc{};


		((pKeStackAttachProcess)RsaImport::get().Decrypt64(Gloable::get().enc_fn_KeStackAttachProcess, Gloable::get().Gloablepub))((PRKPROCESS)RW::get().GetwinlogonEP(), &apc);


		((pKeUnstackDetachProcess)RsaImport::get().Decrypt64(Gloable::get().enc_fn_KeUnstackDetachProcess, Gloable::get().Gloablepub))(&apc);
	}
}

void Dispatch::UnProtectW(PVOID data)
{
	PProtectWindowsInfo info = (PProtectWindowsInfo)data;
	if (info->HWnd)
	{
		HANDLE CurhWnd = info->HWnd;

		KAPC_STATE apc{};


		((pKeStackAttachProcess)RsaImport::get().Decrypt64(Gloable::get().enc_fn_KeStackAttachProcess, Gloable::get().Gloablepub))((PRKPROCESS)RW::get().GetwinlogonEP(), &apc);


		((pKeUnstackDetachProcess)RsaImport::get().Decrypt64(Gloable::get().enc_fn_KeUnstackDetachProcess, Gloable::get().Gloablepub))(&apc);
	}
}

void Dispatch::UnCom(PVOID data)
{
	PUnCommonInfo info = (PUnCommonInfo)data;
	Common::get().UnRegisterComm();
}

void Dispatch::QueryVad(PVOID data)
{
	PQueryVADInfo info = (PQueryVADInfo)data;
	if (info->nPid > 0 && info->pBuffer != 0 && info->nCount != 0);
}

void Dispatch::InjectByApc(PVOID data)
{
}

void Dispatch::Inject(PVOID data)
{
}

void Dispatch::GetR3FuncAddr(PVOID data)
{
	PR3FunctionAddressInfo info = (PR3FunctionAddressInfo)data;
	SIZE_T size1{}, size2{};
	static ULONG_PTR kernel32 = NULL;
	static ULONG_PTR ntdll = NULL;
	if (!info->FunctionName)
	{
		auto error_str = Encrypt("faild to get funcName");
		MYLOG(error_str, true);
		return;
	}
	char R0FunctionName[256] = { 0 };
	strcpy(R0FunctionName, info->FunctionName);
	if (!kernel32 || !ntdll)
	{
		auto ProcessName = Encrypt("d|m|e|e");
		auto ProcessPathName = Encrypt(L"System32");
		HANDLE dwm = RW::get().GetPid(ProcessName, ProcessPathName, 7, 0, nullptr);
		if (dwm)
		{
			auto kerStr = Encrypt(L"Kernel32.dll");
			auto ntStr = Encrypt(L"ntdll.dll");
			VAD::get().QueryR3ModuleBasebyVad(dwm, kerStr, &kernel32, &size1, false);
			VAD::get().QueryR3ModuleBasebyVad(dwm, ntStr, &ntdll, &size2, false);
		}
		else
		{
			auto error_str2 = Encrypt("failed to get dwm.exe pid");
			MYLOG(error_str2, true);
		}
	}
	if (kernel32 && ntdll)
	{
		switch (info->ModuleIndex)
		{
		case R3_MODULE_NTDLL:
		{
			info->FunctionAddress = Utils::get().GetModuleExport((PVOID)ntdll, (PCCHAR)R0FunctionName);
		}
		break;
		case R3_MODULE_KERNEL32:
		{
			info->FunctionAddress = Utils::get().GetModuleExport((PVOID)kernel32, (PCCHAR)R0FunctionName);
		}
		break;
		default:
			break;
		}
	}
}

void Dispatch::R0MemAnalyze(PVOID data)
{
	PR0MemCheck info = (PR0MemCheck)data;

	R0Mem::get().ParseKernelNonPagedPoolX64();

}

void Dispatch::Process(PVOID data)
{
	RW::get().EnumProcessByMmPfnDataBase();
}

void Dispatch::R0ThreadAnalyze(PVOID data)
{
	return;
}

void Dispatch::R0EnumWindow(PVOID data)
{
	KAPC_STATE apc{};


	((pKeStackAttachProcess)RsaImport::get().Decrypt64(Gloable::get().enc_fn_KeStackAttachProcess, Gloable::get().Gloablepub))((PRKPROCESS)RW::get().GetwinlogonEP(), &apc);


	((pKeUnstackDetachProcess)RsaImport::get().Decrypt64(Gloable::get().enc_fn_KeUnstackDetachProcess, Gloable::get().Gloablepub))(&apc);
}

void Dispatch::AllocMem(PVOID data)
{
	PR0AllocMem info = (PR0AllocMem)data;
	char* pStartMapAddr = nullptr;

	if (info->MemType) {
		pStartMapAddr = (char*)Utils::get().R3alloc(RW::get().GetTarget_Cr3((HANDLE)info->PID), (HANDLE)info->PID, info->MemSize);
		*(ULONG64*)info->MemBuffer = (ULONG64)pStartMapAddr;
	}
	else {
		pStartMapAddr = (char*)Utils::get().kalloc(RW::get().GetTarget_Cr3((HANDLE)info->PID), (HANDLE)info->PID, info->MemSize, false, false);
		*(ULONG64*)info->MemBuffer = (ULONG64)pStartMapAddr;
	}
}

void Dispatch::GetCr3Value(PVOID data)
{
	PGetCr3 info = (PGetCr3)data;
	if (info->PID)
	{
		*info->Cr3 = RW::get().GetTarget_Cr3((HANDLE)info->PID);
		*info->EP_Cr3 = RW::get().GetTarget_Cr3_ByEProcess((HANDLE)info->PID);
		info->vir_hp_struct->pxe_value = RW::get().GetPml4e(*info->Cr3, info->VirtualAddress);
		info->vir_hp_struct->pdpte_value = RW::get().GetPdpte(*info->Cr3, info->VirtualAddress);
		info->vir_hp_struct->pde_value = RW::get().GetPde(*info->Cr3, info->VirtualAddress);
		info->vir_hp_struct->pte_value = RW::get().GetPte(*info->Cr3, info->VirtualAddress);
		*info->PhysicalAddress = (info->vir_hp_struct->pte_value & ((~0xfull << 8) & 0xfffffffffull)) + (info->VirtualAddress & 0xFFF);
	}
}

void Dispatch::HWID_SPOOFER(PVOID data)
{
}

void Dispatch::GetTLSPoint(PVOID data)
{
	PGET_TLS_POINT info = (PGET_TLS_POINT)data;
}

void Dispatch::GetTebPoint(PVOID data)
{
	PGET_TEB_POINT info = (PGET_TEB_POINT)data;
}

void Dispatch::StartKernelDwm(PVOID data)
{
	DbgPrintEx(77, 0, "Yes\n");
}

void Dispatch::StopKernelDwm(PVOID data)
{
	Draw::get().UnHook();
}

void Dispatch::DrawLine(PVOID data)
{
	PDraw_LINE info = (PDraw_LINE)data;
	kdxrender::get().R3DrawLine(info->x1, info->y1, info->x2, info->y2,info->color);
}

void Dispatch::DrawBox(PVOID data)
{
	PDraw_Box info = (PDraw_Box)data;
	kdxrender::get().R3DrawBox(info->x, info->y, info->w, info->h, info->color);
}

void Dispatch::DrawString(PVOID data)
{
	PDraw_String info = (PDraw_String)data;
	char tempStr[0x256]{};
	strcpy(tempStr, info->Str);
	kdxrender::get().R3DrawString(info->x, info->y, tempStr, info->Size, info->col);
}

void Dispatch::DrawBegine(PVOID data)
{
	kdxrender::get().g_OnceDrawBegin = true;
}

void Dispatch::DrawEnd(PVOID data)
{
	kdxrender::get().g_OnceDrawEnd = true;
}

void Dispatch::DrawCircle(PVOID data)
{
	PDraw_Circle info = (PDraw_Circle)data;
	kdxrender::get().R3DrawCircle(info->centerx, info->centery, info->rad, info->pointCount, info->col);
}

void Dispatch::FillRect(PVOID data)
{
	PDraw_Fill_Rect info = (PDraw_Fill_Rect)data;
	kdxrender::get().R3DrawFillRect(info->x, info->y, info->w, info->h, info->col);
}

void Dispatch::testfn0()
{
}

void Dispatch::testfn1()
{
}

void Dispatch::testfn2()
{
}

void Dispatch::testfn3()
{
}

void Dispatch::testfn4()
{
}


