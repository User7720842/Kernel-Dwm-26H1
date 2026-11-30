#include "..\Crypt\Crypter.hpp"

#include "..\PDB Analyze\GloableInitialize.h"
#include "Common.h"
#include "..\Utils\Utils.h"
#include "..\Crypt\Crypter.hpp"
#include "..\Dispatch\Dispatch.h"
#include "..\RW\RW.h"

CommCallbackProc gCommCallbackWin7 = NULL;

typedef NTSTATUS(*FileCallBack)(HANDLE FileHandle, PVOID info, PVOID un1, PVOID un2);

FileCallBack oldExpDisQueryAttributeInformationFunc = NULL;
FileCallBack oldExpDisSetAttributeInformationFunc = NULL;

PULONG64 gWin7CallbackVar = NULL;

typedef struct _RegisterCallback
{
	FileCallBack QueryFileCallback{};
	FileCallBack SetFileCallBack{};

}RegisterCallback, * PRegisterCallback;

typedef NTSTATUS(*ExRegisterAttributeInformationCallbackProc)(PRegisterCallback callbacks);

NTSTATUS Common::QueryFileCallBack(HANDLE FileHandle, PVOID info, PVOID un1, PVOID un2)
{
	if (Utils::get().IsVaildAddr((UINT_PTR)info))
	{
		PCommPackage package = (PCommPackage)info;
		if (package->Id == 0x12345678)
		{
			package->retStatus = gCommCallbackWin7(package);
		}
		else
		{
			if (oldExpDisQueryAttributeInformationFunc) return oldExpDisQueryAttributeInformationFunc(FileHandle, info, un1, un2);
		}
	}
	return STATUS_SUCCESS;
}

NTSTATUS Common::SetFileCallBack(HANDLE FileHandle, PVOID info, PVOID un1, PVOID un2)
{
	if (Utils::get().IsVaildAddr((UINT_PTR)info))
	{
		PCommPackage package = (PCommPackage)info;
		if (package->Id == 0x12345678)
		{
			package->retStatus = gCommCallbackWin7(package);
		}
		else
		{
			if (oldExpDisSetAttributeInformationFunc) return oldExpDisSetAttributeInformationFunc(FileHandle, info, un1, un2);
		}
	}
	return STATUS_SUCCESS;
}


CommCallbackProc gCommCallbackWin10 = NULL;

typedef NTSTATUS(NTAPI* NewKdEnumerateDebuggingDevicesProc)(PVOID un1, PVOID un2, PVOID un3);

NewKdEnumerateDebuggingDevicesProc gOldNewKdEnumerateDebuggingDevicesFunc = NULL;
PULONG64 gWin10HookPoint = NULL;

NTSTATUS Common::NewKdEnumerateDebuggingDevices(PVOID info, PVOID un2, PVOID un3)
{
	if (Utils::get().IsVaildAddr((UINT_PTR)info))
	{
		PCommPackage package = (PCommPackage)info;
		if (package->Id == 0x12345678)
		{
			package->retStatus = gCommCallbackWin10(package);
		}
		else
		{
			if (gOldNewKdEnumerateDebuggingDevicesFunc) return gOldNewKdEnumerateDebuggingDevicesFunc(info, un2, un3);
		}
	}
	return STATUS_SUCCESS;
}

CommCallbackProc gCommCallbackWin10_NtSetCachedSigningLevel2 = NULL;

typedef NTSTATUS(NTAPI* NewNtSetCachedSigningLevel2)(char PreviousMode, __int64 TargetFile, __int64 CatalogDirectoryPath, PVOID pool);

NewNtSetCachedSigningLevel2 gOldNtSetCachedSigningLevel2 = NULL;
PULONG64 gWin10HookPoint_NtSetCachedSigningLevel2 = NULL;

NTSTATUS Common::NewFnNtSetCachedSigningLevel2(char PreviousMode, __int64 TargetFile, __int64 CatalogDirectoryPath, PVOID pool)
{
	if (TargetFile)
	{
		PCommPackage package = (PCommPackage)TargetFile;
		if (package->Id == 0x12345678)
		{
			package->retStatus = gCommCallbackWin10_NtSetCachedSigningLevel2(package);
		}
		else
		{
			if (gOldNtSetCachedSigningLevel2) return gOldNtSetCachedSigningLevel2(PreviousMode, TargetFile, CatalogDirectoryPath, pool);
		}
	}
	return STATUS_SUCCESS;
}

CommCallbackProc gCommCallbackWin10_win32kbase_ApiSetEditionCreateDesktopEntryPoint = NULL;

typedef NTSTATUS(NTAPI* New_win32kbase_ApiSetEditionCreateDesktopEntryPoint)(__int64 a1, __int64 a2, __int64 a3, unsigned int a4, int a5, int a6);

New_win32kbase_ApiSetEditionCreateDesktopEntryPoint gOld_win32kbase_ApiSetEditionCreateDesktopEntryPoint = NULL;
PULONG64 gWin10HookPoint__win32kbase_ApiSetEditionCreateDesktopEntryPoint = NULL;

NTSTATUS Common::NewApiSetEditionCreateDesktopEntryPoint(__int64 a1, __int64 a2, __int64 info, unsigned int a4, int a5, int a6) {

	if (!info) {
		if (gOld_win32kbase_ApiSetEditionCreateDesktopEntryPoint) {
			return gOld_win32kbase_ApiSetEditionCreateDesktopEntryPoint(a1, a2, info, a4, a5, a6);
		}
	}

	PCommPackage package = (PCommPackage)info;
	if (package->Id == 0x12345678)
	{
		package->retStatus = gCommCallbackWin10_win32kbase_ApiSetEditionCreateDesktopEntryPoint(package);
	}
	else
	{
		if (gOld_win32kbase_ApiSetEditionCreateDesktopEntryPoint) {
			return gOld_win32kbase_ApiSetEditionCreateDesktopEntryPoint(a1, a2, info, a4, a5, a6);
		}
	}

	return STATUS_SUCCESS;
}

NTSTATUS Common::DispatchComm(PCommPackage package)
{
	PVOID data = (PVOID)package->Data;
	NTSTATUS status = STATUS_UNSUCCESSFUL;

	switch (package->cmd)
	{
	case CMD_TEST:
	{
		Dispatch::get().Test(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_GET_MODULE:
	{
		Dispatch::get().GetModule(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_READ_MEMORY:
	{
		Dispatch::get().ReadMem(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_WRITE_MEMORY:
	{
		Dispatch::get().WriteMem(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_QUERY_MEMORY:
	{
		Dispatch::get().QueryMem(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_PROTECT_PROCESS:
	{
		Dispatch::get().ProtectProcess(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_REMOTE_CALL:
	{
		Dispatch::get().RemoteCall(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_GET_PID:
	{
		Dispatch::get().GetPid(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_KM_Init:
	{
		Dispatch::get().KmInit(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_MOUSE_MOVE:
	{
		Dispatch::get().MM(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_MOUSE_OnClick:
	{
		Dispatch::get().MClick(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_KEYBOARD_OnClick:
	{
		Dispatch::get().KClick(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_HIDE_DEBUG_DRIVER:
	{
		Dispatch::get().HideDebug(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_PROTECT_WINDOWS:
	{
		Dispatch::get().ProtectW(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_UNPROTECE_WINDOWS:
	{
		Dispatch::get().UnProtectW(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_UNCOMMN:
	{
		Dispatch::get().UnCom(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_QUERY_VAD:
	{
		Dispatch::get().QueryVad(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_INJECT_BYAPC:
	{
		Dispatch::get().InjectByApc(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_INJECT_BYGENERAL:
	{
		Dispatch::get().Inject(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_R3_FUNCTION_ADDRESS:
	{
		Dispatch::get().GetR3FuncAddr(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_R0_MEMORY_ANALYZE:
	{
		Dispatch::get().R0MemAnalyze(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_R3_PROCESS_DETECTION:
	{
		Dispatch::get().Process(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_R0_THREAD_ANALYZE:
	{
		Dispatch::get().R0ThreadAnalyze(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_R0_ENUM_WINDOW:
	{
		Dispatch::get().R0EnumWindow(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_R0_ALLOCMEM:
	{
		Dispatch::get().AllocMem(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_GET_Cr3:
	{
		Dispatch::get().GetCr3Value(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_HWID_SPOOFER:
	{
		Dispatch::get().HWID_SPOOFER(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_GET_MAINTHREAD_TLSPOINT:
	{
		Dispatch::get().GetTLSPoint(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_GET_MAINTHREAD_TEBPOINT:
	{
		Dispatch::get().GetTebPoint(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_START_KERNEL_DWM_DRAW:
	{
		Dispatch::get().StartKernelDwm(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_STOP_KERNEL_DWM_DRAW:
	{
		Dispatch::get().StopKernelDwm(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_Draw_LINE:
	{
		Dispatch::get().DrawLine(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_Draw_Box:
	{
		Dispatch::get().DrawBox(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_Draw_String:
	{
		Dispatch::get().DrawString(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_Draw_Begin:
	{
		Dispatch::get().DrawBegine(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_Draw_End:
	{
		Dispatch::get().DrawEnd(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_Draw_Circle:
	{
		Dispatch::get().DrawCircle(data);
		status = STATUS_SUCCESS;
	}
	break;

	case CMD_Draw_FillRect:
	{
		Dispatch::get().FillRect(data);
		status = STATUS_SUCCESS;
	}
	break;

	default:
		status = STATUS_NOT_IMPLEMENTED;
		break;
	}
	return status;
}

NTSTATUS Common::RegisterComm(CommCallbackProc callback)
{

	NTSTATUS status = STATUS_UNSUCCESSFUL;

	if (Gloable::get().Gvar_version.dwBuildNumber == WIN7_SP1 || Gloable::get().Gvar_version.dwBuildNumber == WIN7_SP2)
	{
		return this->RegisterCommWin7(callback);
	}
	if (Gloable::get().Gvar_version.dwBuildNumber >= WIN10_1703)
	{
		if (Gloable::get().Gvar_version.dwBuildNumber < WIN10_2004){
			status = this->RegisterCommWin10(callback);
		}
		else {
			status = this->RegisterCommWin10Bywin32kbase_ApiSetEditionCreateDesktopEntryPoint(callback);
		}
	}
	else {
		status = this->RegisterCommWin10ByNtSetCachedSigningLevel2(callback);
	}

	return status;
}

NTSTATUS Common::RegisterCommWin7(CommCallbackProc callback)
{
	PUCHAR pFunc = Gloable::get().Common_ExRegisterAttributeInformationCallback;

	ULONG64 offset = *(PLONG)(pFunc + 0xD + 3);
	PULONG64 ExpDisQueryAttributeInformation = (PULONG64)((pFunc + 0xD + 7) + offset);

	oldExpDisQueryAttributeInformationFunc = (FileCallBack)ExpDisQueryAttributeInformation[0];
	oldExpDisSetAttributeInformationFunc = (FileCallBack)ExpDisQueryAttributeInformation[1];

	ExpDisQueryAttributeInformation[0] = 0;
	ExpDisQueryAttributeInformation[1] = 0;

	RegisterCallback rcb = { 0 };
	rcb.SetFileCallBack = SetFileCallBack;
	rcb.QueryFileCallback = QueryFileCallBack;

	ExRegisterAttributeInformationCallbackProc callFunc = (ExRegisterAttributeInformationCallbackProc)pFunc;

	NTSTATUS status = callFunc(&rcb);
	if (NT_SUCCESS(status))
	{
		gCommCallbackWin7 = (CommCallbackProc)this->DispatchComm;
		gWin7CallbackVar = ExpDisQueryAttributeInformation;
	}
	return status;
}

VOID Common::UnRegisterCommWin7()
{
	if (gWin7CallbackVar)
	{
		gWin7CallbackVar[0] = (ULONG64)oldExpDisQueryAttributeInformationFunc;
		gWin7CallbackVar[1] = (ULONG64)oldExpDisSetAttributeInformationFunc;
	}
}

NTSTATUS Common::RegisterCommWin10(CommCallbackProc callback)
{
	NTSTATUS status = STATUS_SUCCESS;
	auto print_str = Encrypt("Common_NtConvertBetweenAuxiliaryCounterAndPerformanceCounter is null!");
	if (!Gloable::get().Common_NtConvertBetweenAuxiliaryCounterAndPerformanceCounter)
	{
		MYLOG(print_str, true);
		return STATUS_UNSUCCESSFUL;
	}
	PUCHAR func = Gloable::get().Common_NtConvertBetweenAuxiliaryCounterAndPerformanceCounter;

	auto Code = Encrypt("488B05****75*488B05****E8");
	if (func) func = (PUCHAR)Utils::get().searchOtherCode((ULONG_PTR)func, (ULONG_PTR)(func + 0x200), Code, 0);

	if (func)
	{
		ULONG64 offset = *(PLONG)(func + 3);
		PULONG64 RepFunc = (PULONG64)((func + 7) + offset);
		gWin10HookPoint = RepFunc;
		gOldNewKdEnumerateDebuggingDevicesFunc = (NewKdEnumerateDebuggingDevicesProc)RepFunc[0];
		RepFunc[0] = (ULONG64)NewKdEnumerateDebuggingDevices;
		gCommCallbackWin10 = (CommCallbackProc)this->DispatchComm;
	}
	else
	{
		auto print_str2 = Encrypt("Serch code is error ");
		MYLOG(print_str2, true);
	}
	return status;
}

NTSTATUS Common::RegisterCommWin10ByNtSetCachedSigningLevel2(CommCallbackProc callback)
{
	UNREFERENCED_PARAMETER(callback);

	NTSTATUS status = STATUS_SUCCESS;
	if (!Gloable::get().Common_NtSetCachedSigningLevel2)
	{
		auto print_str = Encrypt("Common_NtSetCachedSigningLevel2 is null!");
		MYLOG(print_str, true);
		return STATUS_UNSUCCESSFUL;
	}
	PUCHAR func = Gloable::get().Common_NtSetCachedSigningLevel2;

	auto Code = Encrypt("4C8BC3488B******418ACEE8");
	if (func) {
		func = (PUCHAR)Utils::get().searchOtherCode((ULONG_PTR)func, (ULONG_PTR)(func + 0x200), Code, -12);
	}

	if (func)
	{
		ULONG64 offset = *(PLONG)(func + 3);
		PULONG64 RepFunc = (PULONG64)((func + 7) + offset);
		gWin10HookPoint_NtSetCachedSigningLevel2 = RepFunc;
		gOldNtSetCachedSigningLevel2 = (NewNtSetCachedSigningLevel2)RepFunc[0];
		RepFunc[0] = (ULONG64)NewFnNtSetCachedSigningLevel2;
		gCommCallbackWin10_NtSetCachedSigningLevel2 = (CommCallbackProc)this->DispatchComm;
	}
	else
	{
		auto print_str2 = Encrypt("Serch code is error");
		MYLOG(print_str2, true);
	}
	return status;
}

NTSTATUS Common::EndVTableFunction(ULONG64 arg1, ULONG64 arg2, ULONG64 arg3, ULONG64 arg4)
{
	return NTSTATUS();
}

NTSTATUS Common::RegisterCommWin10Bywin32kbase_ApiSetEditionCreateDesktopEntryPoint(CommCallbackProc callback)
{
	UNREFERENCED_PARAMETER(callback);
	KAPC_STATE apc{};
	NTSTATUS status = STATUS_SUCCESS;
	ULONG64 Offset_1{};
	ULONG64 Offset_2{};

	if (Gloable::get().Gvar_version.dwBuildNumber == WIN11_23H2)
	{
		((pKeStackAttachProcess)RsaImport::get().Decrypt64(Gloable::get().enc_fn_KeStackAttachProcess, Gloable::get().Gloablepub))((PRKPROCESS)RW::get().GetwinlogonEP(), &apc);
		PUCHAR func = (PUCHAR)Gloable::get().fn_NtUserCreateDesktopEx;
		auto PattenCode = Encrypt("78344C8B15");
		if (func) {
			func = (PUCHAR)Utils::get().searchOtherCode((ULONG_PTR)func, (ULONG_PTR)(func + 0x200), PattenCode, +2);
		}

		if (func)
		{
			ULONG64 offset = *(PLONG)(func + 3);
			PULONG64 RepFunc = (PULONG64)((func + 7) + offset);
			gWin10HookPoint__win32kbase_ApiSetEditionCreateDesktopEntryPoint = RepFunc;
			gOld_win32kbase_ApiSetEditionCreateDesktopEntryPoint = (New_win32kbase_ApiSetEditionCreateDesktopEntryPoint)RepFunc[0];
			RepFunc[0] = (ULONG64)NewApiSetEditionCreateDesktopEntryPoint;
			gCommCallbackWin10_win32kbase_ApiSetEditionCreateDesktopEntryPoint = (CommCallbackProc)this->DispatchComm;
		}
		else
		{
			auto print_str2 = Encrypt("Serch code is error");
			MYLOG(print_str2, true);
		}

		((pKeUnstackDetachProcess)RsaImport::get().Decrypt64(Gloable::get().enc_fn_KeUnstackDetachProcess, Gloable::get().Gloablepub))(&apc);
		return status;
	}
	if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2){
		if (Gloable::get().Gvar_version.dwBuildNumber == WIN11_24H2)
		{
			Offset_1 = 0x30;
			Offset_2 = 0x278;
		}
		else if (Gloable::get().Gvar_version.dwBuildNumber == WIN11_25H2)
		{
			Offset_1 = 0x30;
			Offset_2 = 0x290;
		}
		else if (Gloable::get().Gvar_version.dwBuildNumber == WIN11_26H1)
		{
			Offset_1 = 0x30;
			Offset_2 = 0x280;
		}

		((pKeStackAttachProcess)RsaImport::get().Decrypt64(Gloable::get().enc_fn_KeStackAttachProcess, Gloable::get().Gloablepub))((PRKPROCESS)RW::get().GetwinlogonEP(), &apc);

		PULONG64 RepFunc = (PULONG64)((*(ULONG64*)(Gloable::get().fn_W32GetWin32kBaseApiSetTable() + Offset_1)) + Offset_2);
		gWin10HookPoint__win32kbase_ApiSetEditionCreateDesktopEntryPoint = RepFunc;
		gOld_win32kbase_ApiSetEditionCreateDesktopEntryPoint = (New_win32kbase_ApiSetEditionCreateDesktopEntryPoint)RepFunc[0];
		RepFunc[0] = (ULONG64)NewApiSetEditionCreateDesktopEntryPoint;
		gCommCallbackWin10_win32kbase_ApiSetEditionCreateDesktopEntryPoint = (CommCallbackProc)this->DispatchComm;

		((pKeUnstackDetachProcess)RsaImport::get().Decrypt64(Gloable::get().enc_fn_KeUnstackDetachProcess, Gloable::get().Gloablepub))(&apc);
		return status;
	}
	else {
		if (!Gloable::get().fn_ApiSetEditionCreateDesktopEntryPoint)
		{
			auto print_str = Encrypt("fn_ApiSetEditionCreateDesktopEntryPoint is null!");
			MYLOG(print_str, true);
			return STATUS_UNSUCCESSFUL;
		}

		PUCHAR func = (PUCHAR)Gloable::get().fn_ApiSetEditionCreateDesktopEntryPoint;
		((pKeStackAttachProcess)RsaImport::get().Decrypt64(Gloable::get().enc_fn_KeStackAttachProcess, Gloable::get().Gloablepub))((PRKPROCESS)RW::get().GetwinlogonEP(), &apc);
		auto PattenCode = Encrypt("783A4C8B15");
		if (func) {
			func = (PUCHAR)Utils::get().searchOtherCode((ULONG_PTR)func, (ULONG_PTR)(func + 0x200), PattenCode, +2);
		}

		if (func)
		{
			ULONG64 offset = *(PLONG)(func + 3);
			PULONG64 RepFunc = (PULONG64)((func + 7) + offset);
			gWin10HookPoint__win32kbase_ApiSetEditionCreateDesktopEntryPoint = RepFunc;
			gOld_win32kbase_ApiSetEditionCreateDesktopEntryPoint = (New_win32kbase_ApiSetEditionCreateDesktopEntryPoint)RepFunc[0];
			RepFunc[0] = (ULONG64)NewApiSetEditionCreateDesktopEntryPoint;
			gCommCallbackWin10_win32kbase_ApiSetEditionCreateDesktopEntryPoint = (CommCallbackProc)this->DispatchComm;
		}
		else
		{
			auto print_str2 = Encrypt("Serch code is error");
			MYLOG(print_str2, true);
		}

		((pKeUnstackDetachProcess)RsaImport::get().Decrypt64(Gloable::get().enc_fn_KeUnstackDetachProcess, Gloable::get().Gloablepub))(&apc);
		return status;
	}
}

VOID Common::UnRegisterComm()
{
	if (Gloable::get().Gvar_version.dwBuildNumber == 7600 || Gloable::get().Gvar_version.dwBuildNumber == 7601)
	{
		this->UnRegisterCommWin7();
		return;
	}
	if (Gloable::get().Gvar_version.dwBuildNumber >= WIN10_1703)
	{



		this->UnRegisterCommWin10Bywin32kbase_ApiSetEditionCreateDesktopEntryPoint();
	}
}

VOID Common::UnRegisterCommWin10()
{
	if (gOldNewKdEnumerateDebuggingDevicesFunc) gWin10HookPoint[0] = (ULONG64)gOldNewKdEnumerateDebuggingDevicesFunc;
	gOldNewKdEnumerateDebuggingDevicesFunc = NULL;
}

VOID Common::UnRegisterCommWin10ByNtSetCachedSigningLevel2()
{
	if (gOldNtSetCachedSigningLevel2) gWin10HookPoint_NtSetCachedSigningLevel2[0] = (ULONG64)gOldNtSetCachedSigningLevel2;
	gOldNtSetCachedSigningLevel2 = NULL;
}

VOID Common::UnRegisterCommWin10Bywin32kbase_ApiSetEditionCreateDesktopEntryPoint()
{
	KAPC_STATE apc{};
	((pKeStackAttachProcess)RsaImport::get().Decrypt64(Gloable::get().enc_fn_KeStackAttachProcess, Gloable::get().Gloablepub))((PRKPROCESS)RW::get().GetwinlogonEP(), &apc);

	if (gOld_win32kbase_ApiSetEditionCreateDesktopEntryPoint) gWin10HookPoint__win32kbase_ApiSetEditionCreateDesktopEntryPoint[0] = (ULONG64)gOld_win32kbase_ApiSetEditionCreateDesktopEntryPoint;
	gOld_win32kbase_ApiSetEditionCreateDesktopEntryPoint = NULL;

	((pKeUnstackDetachProcess)RsaImport::get().Decrypt64(Gloable::get().enc_fn_KeUnstackDetachProcess, Gloable::get().Gloablepub))(&apc);
}
