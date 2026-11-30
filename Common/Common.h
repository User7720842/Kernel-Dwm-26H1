#pragma once
#include <ntifs.h>
#include "commStruct.h"

class Common
{
public:

	static Common& get()
	{
		static Common Temp;
		return Temp;
	}

	static NTSTATUS DispatchComm(PCommPackage package);
	static NTSTATUS QueryFileCallBack(HANDLE FileHandle, PVOID info, PVOID un1, PVOID un2);
	static NTSTATUS SetFileCallBack(HANDLE FileHandle, PVOID info, PVOID un1, PVOID un2);
	static NTSTATUS NewKdEnumerateDebuggingDevices(PVOID info, PVOID un2, PVOID un3);
	static NTSTATUS NewFnNtSetCachedSigningLevel2(char PreviousMode, __int64 TargetFile, __int64 CatalogDirectoryPath, PVOID pool);
	static NTSTATUS NewApiSetEditionCreateDesktopEntryPoint(__int64 a1, __int64 a2, __int64 a3, unsigned int a4, int a5, int a6);

public:
	virtual NTSTATUS RegisterComm(CommCallbackProc callback);

private:
	virtual NTSTATUS RegisterCommWin7(CommCallbackProc callback);
	virtual VOID UnRegisterCommWin7();
	virtual NTSTATUS RegisterCommWin10(CommCallbackProc callback);
	virtual NTSTATUS RegisterCommWin10ByNtSetCachedSigningLevel2(CommCallbackProc callback);
	virtual NTSTATUS EndVTableFunction(ULONG64 arg1, ULONG64 arg2, ULONG64 arg3, ULONG64 arg4);
	virtual NTSTATUS RegisterCommWin10Bywin32kbase_ApiSetEditionCreateDesktopEntryPoint(CommCallbackProc callback);

public:
	virtual VOID UnRegisterComm();

private:
	virtual VOID UnRegisterCommWin10();
	virtual VOID UnRegisterCommWin10ByNtSetCachedSigningLevel2();
	virtual VOID UnRegisterCommWin10Bywin32kbase_ApiSetEditionCreateDesktopEntryPoint();

};
