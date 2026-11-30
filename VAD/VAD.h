#pragma once
#include <ntifs.h>
#include "NativeStructs10.h"

struct VADRawData
{
	ULONG64    VpnEnd;
	ULONG64     VpnStart;
	PEPROCESS   Process;
	ULONG64     address;
	PMMVAD_SHORT VadShot;
};

struct struobf_test8
{
	int a1;
	float a2;
	UINT64 a3;
	int a4;
	int a5;
	int a6;
}OBF_STRUCT8;

class IBaseInterface8
{
public:
	virtual void testfn0() = 0;
};

class ITestClass8 : public IBaseInterface8
{
public:
	virtual void testfn1() = 0;
	virtual void testfn2() = 0;
	virtual void testfn3() = 0;
	virtual void testfn4() = 0;
};

class VAD : public ITestClass8
{
public:
	static VAD& get()
	{
		static VAD Temp;
		return Temp;
	}

	virtual void testfn2() override;
	virtual void testfn3() override;
	virtual void testfn4() override;
	virtual void testfn0() override;
	virtual void testfn1() override;

	virtual void QueryR3ModuleBasebyVad(HANDLE PID, const wchar_t* ModuleName, ULONG_PTR* ModuleAddress, SIZE_T* size, bool Query);
	virtual void QueryAllVad(HANDLE PID);
	virtual void GetModuleBaseBySize(HANDLE PID, ULONG_PTR* ModuleAddress, SIZE_T size);
	virtual void GetModuleBasebyVad(HANDLE PID, const wchar_t* ModuleName, ULONG_PTR* ModuleAddress, SIZE_T* size, bool Query, ULONG64* StartingVpn, ULONG64* StartingHigh, bool base7);
	virtual void GetModuleSizebyVad(HANDLE PID, const wchar_t* ModuleName, SIZE_T* size);
	virtual void QueryVad(PEPROCESS EPROCESS);
	virtual BOOLEAN HideVad(ULONG Pid, PVOID TargetAddress, bool ChainBreakingFlags);
	virtual void GetMoudleBase_EAC(HANDLE PID, const wchar_t* ModuleName, ULONG_PTR* ModuleAddress, SIZE_T* size);
private:
	virtual void EnumVad(PMMVAD Root, const wchar_t* ModuleName, ULONG_PTR* ModuleAddress, SIZE_T* size, bool Query);
	virtual void EnumVad(PMMVAD Root, const wchar_t* ModuleName, ULONG_PTR* ModuleAddress, SIZE_T* size, bool Query, ULONG64* StartingVpn, ULONG64* StartingHigh, bool base7);
	virtual void EnumVad(PMMVAD Root, const wchar_t* ModuleName, SIZE_T* size);
	virtual void EnumVad(PMMVAD Root);
	virtual void EnumAllVad(PMMVAD Root);
	virtual void EnumAllVadBySize(PMMVAD Root, ULONG_PTR* ModuleAddress, SIZE_T size);
	virtual VOID EnumVad(PMMVAD Root, PVOID TargetAddress, bool ChainBreakingFlags);
private:
	struct struobf_test8 obf;
};
