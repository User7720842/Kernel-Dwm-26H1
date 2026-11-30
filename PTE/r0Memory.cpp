#include "..\Crypt\Crypter.hpp"

#include <ntifs.h>
#include "..\PDB Analyze\GloableInitialize.h"
#include "..\RW\RW.h"
#include "r0Memory.h"
#include "..\R3Mem\R3Mem.h"
#include "../Utils/Utils.h"

ULONG64 KernelMem_Base = *Gloable_1_GVar::get().Gvar_pMmSystemRangeStart;
#define MAX_KernelMem  0xFFFFFFFFFFFFF000
#define VA_BEGIN_OFFSET 0x40
#define VA_TYPE_BIT_MAP_SIZE 0x100

#define VAD_FILE_OBJECT 0x20646156020A0000
#define VADS 0x53646156
#define WIN11_23H2_MIALLOCATEPOOL_BASE_OFFSET 0x3900
#define WIN11_23H2_MIALLOCATEPOOL_BASE_OFFSET_2 0x8

struct Range {
	int StartIndex;
	int EndIndex;
};

bool R0Mem::MiAddrIsExecute(ULONG64 VirtualAddress)
{
	HardwarePteX64 pxepage{}, pdptepage{}, pdepage{}, ptepage{};

	PULONG64 p_pxe = (PULONG64)RW::get().GetPml4e(VirtualAddress);
	pxepage.all = *p_pxe;
	if (pxepage.valid == 0 || pxepage.large_page)
	{
		return false;
	}

	PULONG64 p_pdpte = (PULONG64)RW::get().GetPdpte(VirtualAddress);
	pdptepage.all = *p_pdpte;
	if (pdptepage.valid == 0)
	{
		return false;
	}

	PULONG64 p_pde = (PULONG64)RW::get().GetPde(VirtualAddress);
	pdepage.all = *p_pde;
	if (pdepage.valid == 0)
	{
		return false;
	}
	if (pdepage.large_page)
	{
		if (pdepage.no_execute == 0)
		{
			return true;
		}
		else
		{
			return false;
		}
	}

	PULONG64 p_pte = (PULONG64)RW::get().GetPte(VirtualAddress);
	ptepage.all = *p_pte;
	if (ptepage.valid == 0)
	{
		return false;
	}
	if (ptepage.no_execute == 0)
	{
		return true;
	}
	else
	{
		return false;
	}
}

bool R0Mem::MiAddrIsExecuteByPte(ULONG64 VirtualAddress)
{
	ULONG64 Temp = *(ULONG64*)(RW::get().GetPte(VirtualAddress));
	Temp = Temp >> 63;
	if (Temp == 0)
	{
		return true;
	}
	else
	{
		return false;
	}

}

bool R0Mem::MiAddrIsValid(ULONG64 VirtualAddress)
{
	HardwarePteX64 page{};

	PULONG64 p_pxe = (PULONG64)RW::get().GetPml4e(VirtualAddress);
	page.all = *p_pxe;
	if (page.valid == 0 || page.large_page) { return false; }

	PULONG64 p_pdpte = (PULONG64)RW::get().GetPdpte(VirtualAddress);
	page.all = *p_pdpte;
	if (page.valid == 0) { return false; }

	PULONG64 p_pde = (PULONG64)RW::get().GetPde(VirtualAddress);
	page.all = *p_pde;
	if (page.valid == 0) { return false; }
	if (page.large_page) { return true; }

	PULONG64 p_pte = (PULONG64)RW::get().GetPte(VirtualAddress);
	page.all = *p_pte;
	if (page.valid == 0) { return false; }
	return true;
}

UINT_PTR R0Mem::AnalyzeMemBegin()
{
	HardwarePteX64 page{}, pxePage{}, pdptePage{}, pdePage{}, ptePage{};
	UINT_PTR Address{};


	PULONG64 p_pxe_Begin = (PULONG64)RW::get().GetPml4e(KernelMem_Base);
	PULONG64 p_pxe_end = (PULONG64)RW::get().GetPml4e(MAX_KernelMem);
	if ((ULONG64)p_pxe_Begin == 0 || (ULONG64)p_pxe_end <= (ULONG64)p_pxe_Begin) return 0;
	SIZE_T pxeNum = ((SIZE_T)p_pxe_end - (SIZE_T)p_pxe_Begin) / 8;
	for (size_t pxe_index = 0; pxe_index < pxeNum; pxe_index++)
	{
		pxePage.all = *((PUCHAR)p_pxe_Begin + pxe_index * 8);
		if (pxePage.all == 0 || pxePage.valid ==0) continue;
		Address = KernelMem_Base + pxe_index * 0x8000000000;

		PULONG64 p_pdpte_Begin = (PULONG64)RW::get().GetPdpte(Address);
		PULONG64 p_pdpte_end = (PULONG64)RW::get().GetPdpte(MAX_KernelMem);
		if ((ULONG64)p_pdpte_Begin == 0 || (ULONG64)p_pdpte_end <= (ULONG64)p_pdpte_Begin) return 0;
		SIZE_T pdpteNum = ((SIZE_T)p_pdpte_end - (SIZE_T)p_pdpte_Begin) / 8;
		for (size_t pdpte_index = 0; pdpte_index < pdpteNum; pdpte_index++)
		{
			pdptePage.all = *((PUCHAR)p_pdpte_Begin + pdpte_index * 8);
			if (pdptePage.all == 0 || pdptePage.valid == 0) continue;
			Address = KernelMem_Base + pxe_index * 0x8000000000 + pdpte_index * 0x40000000;
			if (pdptePage.large_page) return Address;

			PULONG64 p_pde_Begin = (PULONG64)RW::get().GetPde(Address);
			PULONG64 p_pde_end = (PULONG64)RW::get().GetPde(MAX_KernelMem);
			if ((ULONG64)p_pde_Begin == 0 || (ULONG64)p_pde_end <= (ULONG64)p_pde_Begin) return 0;
			SIZE_T pdeNum = ((SIZE_T)p_pde_end - (SIZE_T)p_pde_Begin) / 8;
			for (size_t pde_index = 0; pde_index < pdeNum; pde_index++)
			{
				pdePage.all = *((PUCHAR)p_pde_Begin + pde_index * 8);
				if (pdePage.all == 0 || pdePage.valid == 0) continue;
				Address = KernelMem_Base + pxe_index * 0x8000000000 + pdpte_index * 0x40000000 + pde_index * 0x200000;
				if (pdePage.large_page) return Address;

				PULONG64 p_pte_Begin = (PULONG64)RW::get().GetPte(Address);
				PULONG64 p_pte_end = (PULONG64)RW::get().GetPte(MAX_KernelMem);
				if ((ULONG64)p_pte_Begin == 0 || (ULONG64)p_pte_end <= (ULONG64)p_pte_Begin) return 0;
				SIZE_T pteNum = ((SIZE_T)p_pte_end - (SIZE_T)p_pte_Begin) / 8;
				for (size_t pte_index = 0; pte_index < pteNum; pte_index++)
				{
					ptePage.all = *((PUCHAR)p_pte_Begin + pte_index * 8);
					if (ptePage.all == 0 || ptePage.valid == 0)continue;
					Address = KernelMem_Base + pxe_index * 0x8000000000 + pdpte_index * 0x40000000 + pde_index * 0x200000 +
						pte_index * 0x1000;
					return Address;
				}
			}
		}
	}
	return 0;
}

void R0Mem::ParseKernelNonPagedPoolX64()
{
	this->ParseMemoryBitmap();

	ptr_t VaNonPagePoolStart {}, VaNonPagePoolEnd{};
	ptr_t VaSystemPtesStart{}, VaSystemPtesEnd{};
	ptr_t VaMmPfnDataBaseStart{}, VaMmPfnDataBaseEnd{};

	this->GetVaTypeAddress(Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2 ? _MI_SYSTEM_VA_TYPE_ENUM_WIN11_24H2::MiVaNonPagedPool_WIN11_24H2 : _MI_SYSTEM_VA_TYPE_ENUM::MiVaNonPagedPool, VaNonPagePoolStart, VaNonPagePoolEnd);
	this->GetVaTypeAddress(Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2 ? _MI_SYSTEM_VA_TYPE_ENUM_WIN11_24H2::MiVaSystemPtes_WIN11_24H2 : _MI_SYSTEM_VA_TYPE_ENUM::MiVaSystemPtes, VaSystemPtesStart, VaSystemPtesEnd);
	this->GetVaTypeAddress(Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2 ? _MI_SYSTEM_VA_TYPE_ENUM_WIN11_24H2::MiVaPfnDatabase_WIN11_24H2 : _MI_SYSTEM_VA_TYPE_ENUM::MiVaPfnDatabase, VaMmPfnDataBaseStart, VaMmPfnDataBaseEnd);



	this->SearchMemory2(VaNonPagePoolStart, VaNonPagePoolEnd, true);
	this->SearchMemory2(VaSystemPtesStart, VaSystemPtesEnd, true);
}

void R0Mem::ParseRing3PoolX64()
{
	KAPC_STATE apc{};

	MY_ATTACH_OBJ Obj{};

	((pKeStackAttachProcess)RsaImport::get().Decrypt64(Gloable::get().enc_fn_KeStackAttachProcess, Gloable::get().Gloablepub))((PRKPROCESS)RW::get().GetwinlogonEP(), &apc);

	this->SearchMemory2(0x0, 0x7FFFFFFFFFFF, false);

	((pKeUnstackDetachProcess)RsaImport::get().Decrypt64(Gloable::get().enc_fn_KeUnstackDetachProcess, Gloable::get().Gloablepub))(&apc);
}

void R0Mem::GetVaTypeAddress(int TypeIndex, ptr_t& BeginAddr, ptr_t& EndAddr)
{
	Range results[20][10]{};
	int rangeCount[20] = { 0 };
	int currentValue = -1;
	int startIndex = -1;
	UINT64 Key = 0x100;

	PUCHAR VaStart = (PUCHAR)this->InitializeSystemVaTypeBase();
	for (int i = 0; i < VA_TYPE_BIT_MAP_SIZE; i++) {
		int value = VaStart[i];

		if (value != currentValue) {
			if (currentValue >= 0 && currentValue <= 19) {
				results[currentValue][rangeCount[currentValue]].StartIndex = startIndex;
				results[currentValue][rangeCount[currentValue]].EndIndex = i;
				rangeCount[currentValue]++;
			}

			currentValue = value;
			startIndex = i;
		}
	}

	for (int i = 0; i <= 19; i++)
	{
		for (int j = 0; j < rangeCount[i]; j++)
		{
			ptr_t CurrentVaStart = (Key | results[i][j].StartIndex) << 0x27 | 0xFFFF000000000000;
			ptr_t CurrentVaEnd = (Key | results[i][j].EndIndex) << 0x27 | 0xFFFF000000000000;
			if (TypeIndex == i)
			{
				if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2)
				{
					if (TypeIndex == 3)
					{
						if (this->MiAddrIsValid(CurrentVaStart))
						{
							BeginAddr = CurrentVaStart;
							EndAddr = CurrentVaEnd;
							return;
						}
						continue;
					}
				}
				else
				{
					if (TypeIndex == 4)
					{
						if (this->MiAddrIsValid(CurrentVaStart))
						{
							BeginAddr = CurrentVaStart;
							EndAddr = CurrentVaEnd;
							return;
						}
						continue;
					}
				}
				BeginAddr = CurrentVaStart;
				EndAddr = CurrentVaEnd;
				return;
			}
		}
	}
}

void R0Mem::GetAllVaildVaTypeAddress(PALL_VAILD_VA_TYPE VaInfo)
{
	Range results[20][10]{};
	int rangeCount[20] = { 0 };
	int currentValue = -1;
	int startIndex = -1;
	UINT64 Key = 0x100;

	PUCHAR VaStart = (PUCHAR)this->InitializeSystemVaTypeBase();
	for (int i = 0; i < VA_TYPE_BIT_MAP_SIZE; i++) {
		int value = VaStart[i];
		if (value != currentValue) {
			if (currentValue >= 0 && currentValue <= 19) {
				results[currentValue][rangeCount[currentValue]].StartIndex = startIndex;
				results[currentValue][rangeCount[currentValue]].EndIndex = i;
				rangeCount[currentValue]++;
			}
			currentValue = value;
			startIndex = i;
		}
	}
	for (int i = 0; i <= 19; i++)
	{
		for (int j = 0; j < rangeCount[i]; j++)
		{
			ptr_t CurrentVaStart = (Key | results[i][j].StartIndex) << 0x27 | 0xFFFF000000000000;
			ptr_t CurrentVaEnd = (Key | results[i][j].EndIndex) << 0x27 | 0xFFFF000000000000;
			switch (i)
			{
			case 1:
			{
				if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2) {
					VaInfo->MiVaProcessSpaceStart = CurrentVaStart;
					VaInfo->MiVaProcessSpaceEnd = CurrentVaEnd;
				}
				else {
					VaInfo->MiVaSessionSpaceStart = CurrentVaStart;
					VaInfo->MiVaSessionSpaceEnd = CurrentVaEnd;
				}
			}
			break;
			case 2:
			{
				if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2) {
					VaInfo->MiVaBootLoadedStart = CurrentVaStart;
					VaInfo->MiVaBootLoadedEnd = CurrentVaEnd;
				}
				else {
					VaInfo->MiVaProcessSpaceStart = CurrentVaStart;
					VaInfo->MiVaProcessSpaceEnd = CurrentVaEnd;
				}
			}
			break;
			case 3:
			{
				if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2) {
					if (this->MiAddrIsValid(CurrentVaStart))
					{
						VaInfo->MiVaPfnDatabaseStart = CurrentVaStart;
						VaInfo->MiVaPfnDatabaseEnd = CurrentVaEnd;
					}
				}
				else {
					VaInfo->MiVaBootLoadedStart = CurrentVaStart;
					VaInfo->MiVaBootLoadedEnd = CurrentVaEnd;
				}
			}
			break;
			case 4:
			{
				if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2) {
					VaInfo->MiVaNonPagedPoolStart = CurrentVaStart;
					VaInfo->MiVaNonPagedPoolEnd = CurrentVaEnd;
				}
				else {
					if (this->MiAddrIsValid(CurrentVaStart))
					{
						VaInfo->MiVaPfnDatabaseStart = CurrentVaStart;
						VaInfo->MiVaPfnDatabaseEnd = CurrentVaEnd;
					}
				}
			}
			break;
			case 5:
			{
				if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2) {
					VaInfo->MiVaPagedPoolStart = CurrentVaStart;
					VaInfo->MiVaPagedPoolEnd = CurrentVaEnd;
				}
				else {
					VaInfo->MiVaNonPagedPoolStart = CurrentVaStart;
					VaInfo->MiVaNonPagedPoolEnd = CurrentVaEnd;
				}
			}
			break;
			case 6:
			{
				if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2) {
					VaInfo->MiVaNonCachedMappingsStart = CurrentVaStart;
					VaInfo->MiVaNonCachedMappingsEnd = CurrentVaEnd;
				}
				else {
					VaInfo->MiVaPagedPoolStart = CurrentVaStart;
					VaInfo->MiVaPagedPoolEnd = CurrentVaEnd;
				}
			}
			break;
			case 7:
			{
				if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2) {
					VaInfo->MiVaSystemCacheStart = CurrentVaStart;
					VaInfo->MiVaSystemCacheEnd = CurrentVaEnd;
				}
				else {
					VaInfo->MiVaSpecialPoolPagedStart = CurrentVaStart;
					VaInfo->MiVaSpecialPoolPagedEnd = CurrentVaEnd;
				}
			}
			break;
			case 8:
			{
				if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2) {
					VaInfo->MiVaSystemPtesStart = CurrentVaStart;
					VaInfo->MiVaSystemPtesEnd = CurrentVaEnd;
				}
				else {
					VaInfo->MiVaSystemCacheStart = CurrentVaStart;
					VaInfo->MiVaSystemCacheEnd = CurrentVaEnd;
				}
			}
			break;
			case 9:
			{
				if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2) {
					VaInfo->MiVaHalStart = CurrentVaStart;
					VaInfo->MiVaHalEnd = CurrentVaEnd;
				}
				else {
					VaInfo->MiVaSystemPtesStart = CurrentVaStart;
					VaInfo->MiVaSystemPtesEnd = CurrentVaEnd;
				}
			}
			break;
			case 10:
			{
				if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2) {
					VaInfo->MiVaNonCachedMappingsLargeStart = CurrentVaStart;
					VaInfo->MiVaNonCachedMappingsLargeEnd = CurrentVaEnd;
				}
				else {
					VaInfo->MiVaHalStart = CurrentVaStart;
					VaInfo->MiVaHalEnd = CurrentVaEnd;
				}
			}
			break;
			case 11:
			{
				if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2) {
					VaInfo->MiVaDriverImagesStart = CurrentVaStart;
					VaInfo->MiVaDriverImagesEnd = CurrentVaEnd;
				}
				else {
					VaInfo->MiVaFormerlySessionGlobalSpaceStart = CurrentVaStart;
					VaInfo->MiVaFormerlySessionGlobalSpaceEnd = CurrentVaEnd;
				}
			}
			break;
			case 12:
			{
				if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2) {
					VaInfo->MiVaSystemPtesLargeStart = CurrentVaStart;
					VaInfo->MiVaSystemPtesLargeEnd = CurrentVaEnd;
				}
				else {
					VaInfo->MiVaDriverImagesStart = CurrentVaStart;
					VaInfo->MiVaDriverImagesEnd = CurrentVaEnd;
				}
			}
			break;
			case 13:
			{
				if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2) {
					VaInfo->MiVaKernelStacksStart = CurrentVaStart;
					VaInfo->MiVaKernelStacksEnd = CurrentVaEnd;
				}
				else {
					VaInfo->MiVaSystemPtesLargeStart = CurrentVaStart;
					VaInfo->MiVaSystemPtesLargeEnd = CurrentVaEnd;
				}
			}
			break;
			case 14:
			{
				if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2) {
					VaInfo->MiVaSecureNonPagedPoolStart = CurrentVaStart;
					VaInfo->MiVaSecureNonPagedPoolEnd = CurrentVaEnd;
				}
				else {
					VaInfo->MiVaKernelStacksStart = CurrentVaStart;
					VaInfo->MiVaKernelStacksEnd = CurrentVaEnd;
				}
			}
			break;
			case 15:
			{
				if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2) {
					VaInfo->MiVaKernelShadowStacksStart = CurrentVaStart;
					VaInfo->MiVaKernelShadowStacksEnd = CurrentVaEnd;
				}
				else {
					VaInfo->MiVaSecureNonPagedPoolStart = CurrentVaStart;
					VaInfo->MiVaSecureNonPagedPoolEnd = CurrentVaEnd;
				}
			}
			break;
			case 16:
			{
				if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2) {
					VaInfo->MiVaSoftWslesStart = CurrentVaStart;
					VaInfo->MiVaSoftWslesEnd = CurrentVaEnd;
				}
				else {
					VaInfo->MiVaKernelShadowStacksStart = CurrentVaStart;
					VaInfo->MiVaKernelShadowStacksEnd = CurrentVaEnd;
				}
			}
			break;
			case 17:
			{
				if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2) {
					VaInfo->MiVaSystemDataViewsStart = CurrentVaStart;
					VaInfo->MiVaSystemDataViewsEnd = CurrentVaEnd;
				}
				else {
					VaInfo->MiVaKasanStart = CurrentVaStart;
					VaInfo->MiVaKasanEnd = CurrentVaEnd;
				}
			}
			break;
			case 18:
			{
				if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2) {
					VaInfo->MiVaKernelControlFlowGuardStart = CurrentVaStart;
					VaInfo->MiVaKernelControlFlowGuardEnd = CurrentVaEnd;
				}
				else {

				}
			}
			break;
			case 19:
			{
				if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2) {
					VaInfo->MiVaKasanStart = CurrentVaStart;
					VaInfo->MiVaKasanEnd = CurrentVaEnd;
				}
				else {

				}
			}
			break;
			default:
				break;
			}
		}
	}
}

void R0Mem::InsertModuleSorted(PMODULE_INFO* head, ptr_t baseAddress, ULONG size, const WCHAR* moduleName)
{
	PMODULE_INFO newModule = (PMODULE_INFO)(((pExAllocatePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePoolWithTag, Gloable::get().Gloablepub))(NonPagedPool, sizeof(MODULE_INFO), 'ModL'));
	if (!newModule)
	{
		auto print_str = Encrypt("Failed to allocate memory for MODULE_INFO");
		MYLOG(print_str, false);
		return;
	}

	newModule->BaseAddress = baseAddress;
	newModule->Size = size;
	RtlZeroMemory(newModule->ModuleName, sizeof(newModule->ModuleName));
	wcsncpy(newModule->ModuleName, moduleName, MODULE_NAME_MAX_LEN - 1);
	newModule->Next = NULL;

	if (*head == NULL || (*head)->BaseAddress > baseAddress)
	{
		newModule->Next = *head;
		*head = newModule;
	}
	else
	{
		PMODULE_INFO current = *head;
		while (current->Next != NULL && current->Next->BaseAddress < baseAddress)
		{
			current = current->Next;
		}
		newModule->Next = current->Next;
		current->Next = newModule;
	}
}

void R0Mem::FreeModuleList(PMODULE_INFO head)
{
	PMODULE_INFO current = head;
	while (current)
	{
		PMODULE_INFO temp = current;
		current = current->Next;
		((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(temp, 'ModL');
	}
}

void R0Mem::SearchMemory(ptr_t VaStart, ptr_t VaEnd)
{
	HardwarePteX64 page{}, pxePage{}, pdptePage{}, pdePage{}, ptePage{};
	ptr_t BeginAddress{}, EndAddress{};
	bool bpxe{}, bpdpte{}, bpde{}, bpte{};
	UINT_PTR pxeAddress{}, pdpteAddress{}, pdeAddress{}, pteAddress{};

	ptr_t p_pxe_Begin = RW::get().GetPml4e(VaStart);
	ptr_t p_pxe_End = RW::get().GetPml4e(VaEnd);
	if (p_pxe_Begin == 0 || p_pxe_End <= p_pxe_Begin || !this->MiAddrIsValid(p_pxe_Begin))
	{
		auto print_str = Encrypt("pxe error");
		MYLOG(print_str, true);
		return;
	}
	SIZE_T pxeNum = (p_pxe_End - p_pxe_Begin) / 8;

	for (size_t pxe_index = 0; pxe_index < pxeNum; pxe_index++)
	{
		ptr_t pxeBase = RW::get().GetPml4e(VaStart);
		if (!pxeBase)
		{
			break;
		}
		if (!this->MiAddrIsValid(pxeBase + pxe_index * 8))
		{
			break;
		}

		pxePage.all = *(ULONG64*)(pxeBase + pxe_index * 8);
		if (pxePage.all == 0 || pxePage.valid == 0)
		{
			continue;
		}

		pxeAddress = VaStart + pxe_index * 0x8000000000;

		ptr_t p_pdpte_Begin = RW::get().GetPdpte(pxeAddress);

		if (p_pdpte_Begin == 0 || !this->MiAddrIsValid(p_pdpte_Begin))
		{
			auto print_str2 = Encrypt("pdpte error");
			MYLOG(print_str2, true);
			continue;
		}
		SIZE_T pdpteNum = 0x8000000000 / 0x40000000;

		for (size_t pdpte_index = 0; pdpte_index < pdpteNum; pdpte_index++)
		{
			ptr_t pdpteBase = RW::get().GetPdpte(pxeAddress);

			if (!pdpteBase)
			{
				break;
			}

			if (!this->MiAddrIsValid(pdpteBase + pdpte_index * 8))
			{
				break;
			}

			pdptePage.all = *(ULONG64*)(pdpteBase + pdpte_index * 8);
			if (pdptePage.all == 0 || pdptePage.valid == 0)
			{
				continue;
			}

			pdpteAddress = VaStart + pxe_index * 0x8000000000 + pdpte_index * 0x40000000;

			if (pdptePage.large_page)
			{
				continue;
			}

			ptr_t p_pde_Begin = RW::get().GetPde(pdpteAddress);

			if (p_pde_Begin == 0 || !this->MiAddrIsValid(p_pde_Begin))
			{
				auto print_str3 = Encrypt("pde error");
				MYLOG(print_str3, true);
				continue;
			}

			SIZE_T pdeNum = 0x40000000 / 0x200000;

			for (size_t pde_index = 0; pde_index < pdeNum; pde_index++)
			{
				ptr_t pdeBase = RW::get().GetPde(pdpteAddress);

				if (!pdeBase)
				{
					break;
				}

				if (!this->MiAddrIsValid(pdeBase + pde_index * 8))
				{
					break;
				}
				pdePage.all = *(ULONG64*)(pdeBase + pde_index * 8);
				if (pdePage.all == 0 || pdePage.valid == 0)
				{
					continue;
				}
				pdeAddress = VaStart + pxe_index * 0x8000000000 + pdpte_index * 0x40000000 + pde_index * 0x200000;
				if (pdePage.large_page)
				{
					continue;
				}

				ptr_t p_pte_Begin = RW::get().GetPte(pdeAddress);

				if (p_pte_Begin == 0 || !this->MiAddrIsValid(p_pte_Begin))
				{
					auto print_str4 = Encrypt("pte error");
					MYLOG(print_str4, true);
					continue;
				}

				SIZE_T pteNum = 0x200000 / 0x1000;

				for (size_t pte_index = 0; pte_index < pteNum; pte_index++)
				{
					ptr_t pteBase = RW::get().GetPte(pdeAddress);
					if (!pteBase)
					{
						break;
					}

					if (!this->MiAddrIsValid(pteBase + pte_index * 8))
					{
						break;
					}

					ptePage.all = *(ULONG64*)(pteBase + pte_index * 8);
					if (ptePage.all == 0 || ptePage.valid == 0)
					{
						if (bpte)
						{
							EndAddress = VaStart + pxe_index * 0x8000000000 + pdpte_index * 0x40000000 + pde_index * 0x200000 +
								pte_index * 0x1000;
							size_t Size = EndAddress - BeginAddress;
							page.all = *(ULONG64*)RW::get().GetPte(BeginAddress);
							if (Size > 0x5000 && !page.no_execute)
							{
								size_t R0MemSize = this->GetR0MemorySize(BeginAddress);
								auto print_str5 = Encrypt("BeginAddress = 0x%llX | EndAddress = 0x%llX | Size1 = %llX | Size2 = %llX");
								MYLOG(print_str5, false, BeginAddress, EndAddress, Size, R0MemSize);
							}
							bpte = 0;
							continue;
						}
					}

					if (ptePage.valid == 1 && !bpte)
					{
						BeginAddress = VaStart + pxe_index * 0x8000000000 + pdpte_index * 0x40000000 + pde_index * 0x200000 +
							pte_index * 0x1000;
						bpte = 1;
					}


				}
			}
		}
	}
	auto end = Encrypt("Ending");
	MYLOG(end, false);
}

void R0Mem::SearchMemory2(ptr_t VaStart, ptr_t VaEnd, bool PrintBigPageAndExquate)
{
	UINT_PTR pxeAddress{}, pdpteAddress{}, pdeAddress{}, pteAddress{};
	Mem_Attribute MemStruct{}, OriganalMemStruct{};
	auto no_execute = Encrypt(L"不可执行");
	auto execute = Encrypt(L"可执行");
	auto OnlyRead = Encrypt(L"只读");
	auto ReadandWrite = Encrypt(L"读写");
	auto No_Access = Encrypt(L"不可访问");
	auto error_str = Encrypt("Start = 0x%llX | End = 0x%llX | Size = 0x%llX\n");
	auto error_strsss = Encrypt("%s \n");
	auto error_strsss1 = Encrypt("%s");

	OriganalMemStruct.MemStart = VaStart;
	ptr_t p_pxe_Begin = RW::get().GetPml4e(OriganalMemStruct.MemStart);
	ptr_t p_pxe_End = RW::get().GetPml4e(VaEnd);

	if (p_pxe_Begin == 0 || p_pxe_End <= p_pxe_Begin || !this->MiAddrIsValid(p_pxe_Begin))
	{
		auto error_str = Encrypt("pxe error");
		MYLOG(error_str, true);
		return;
	}

	OriganalMemStruct.pxe.all = *(ptr_t*)(p_pxe_Begin);
	if (OriganalMemStruct.pxe.valid)
	{
		ptr_t temp_ppe = RW::get().GetPdpte(OriganalMemStruct.MemStart);
		OriganalMemStruct.ppe.all = *(ptr_t*)temp_ppe;
		if (OriganalMemStruct.ppe.valid)
		{
			ptr_t temp_pde = RW::get().GetPde(OriganalMemStruct.MemStart);
			OriganalMemStruct.pde.all = *(ptr_t*)temp_pde;
			if (OriganalMemStruct.pde.valid)
			{
				ptr_t temp_pte = RW::get().GetPte(OriganalMemStruct.MemStart);
				OriganalMemStruct.pte.all = *(ptr_t*)temp_pte;
			}
		}
	}

	SIZE_T pxeNum = (p_pxe_End - p_pxe_Begin) / 8;
	for (size_t pxe_index = 0; pxe_index < pxeNum; pxe_index++)
	{
		ptr_t pxeBase = RW::get().GetPml4e(VaStart);
		if (!pxeBase) { break; }
		if (!this->MiAddrIsValid(pxeBase + pxe_index * 8)) { break; }

		MemStruct.pxe.all = *(ULONG64*)(pxeBase + pxe_index * 8);
		pxeAddress = VaStart + pxe_index * 0x8000000000;
		MemStruct.MemStart = pxeAddress;

		if (OriganalMemStruct.pxe.valid != MemStruct.pxe.valid || OriganalMemStruct.pxe.no_execute != MemStruct.pxe.no_execute || OriganalMemStruct.pxe.write != MemStruct.pxe.write)
		{
			if (PrintBigPageAndExquate)
			{
			}
			else
			{
				((pDbgPrintEx)RsaImport::get().Decrypt64(Gloable::get().enc_fn_DbgPrintEx,Gloable::get().Gloablepub))(77, 0, error_str, OriganalMemStruct.MemStart, MemStruct.MemStart, MemStruct.MemStart - OriganalMemStruct.MemStart);
				if (!OriganalMemStruct.pxe.valid)
				{
					((pDbgPrintEx)RsaImport::get().Decrypt64(Gloable::get().enc_fn_DbgPrintEx,Gloable::get().Gloablepub))(77, 0, error_strsss, No_Access);
				}
				else
				{
					((pDbgPrintEx)RsaImport::get().Decrypt64(Gloable::get().enc_fn_DbgPrintEx,Gloable::get().Gloablepub))(77, 0, error_strsss1, OriganalMemStruct.pxe.no_execute ? no_execute : execute);
					((pDbgPrintEx)RsaImport::get().Decrypt64(Gloable::get().enc_fn_DbgPrintEx,Gloable::get().Gloablepub))(77, 0, error_strsss, OriganalMemStruct.pxe.write ? ReadandWrite : OnlyRead);
				}
			}

			OriganalMemStruct.pxe.all = MemStruct.pxe.all;
			OriganalMemStruct.MemStart = MemStruct.MemStart;
			if (OriganalMemStruct.pxe.valid)
			{
				ptr_t temp_ppe = RW::get().GetPdpte(OriganalMemStruct.MemStart);
				OriganalMemStruct.ppe.all = *(ptr_t*)temp_ppe;
				if (OriganalMemStruct.ppe.valid)
				{
					ptr_t temp_pde = RW::get().GetPde(OriganalMemStruct.MemStart);
					OriganalMemStruct.pde.all = *(ptr_t*)temp_pde;
					if (OriganalMemStruct.pde.valid)
					{
						ptr_t temp_pte = RW::get().GetPte(OriganalMemStruct.MemStart);
						OriganalMemStruct.pte.all = *(ptr_t*)temp_pte;
					}
				}
			}
		}
		if (MemStruct.pxe.all == 0 || MemStruct.pxe.valid == 0) { continue; }

		ptr_t p_pdpte_Begin = RW::get().GetPdpte(pxeAddress);
		if (p_pdpte_Begin == 0 || !this->MiAddrIsValid(p_pdpte_Begin))
		{
			auto e_esr = Encrypt("pdpte error");
			MYLOG(e_esr, true);
			continue;
		}
		SIZE_T pdpteNum = 0x8000000000 / 0x40000000;

		for (size_t pdpte_index = 0; pdpte_index < pdpteNum; pdpte_index++)
		{
			ptr_t pdpteBase = RW::get().GetPdpte(pxeAddress);
			if (!pdpteBase) { break; }
			if (!this->MiAddrIsValid(pdpteBase + pdpte_index * 8)) { break; }

			MemStruct.ppe.all = *(ULONG64*)(pdpteBase + pdpte_index * 8);
			pdpteAddress = VaStart + pxe_index * 0x8000000000 + pdpte_index * 0x40000000;
			MemStruct.MemStart = pdpteAddress;
			if (OriganalMemStruct.ppe.valid != MemStruct.ppe.valid || OriganalMemStruct.ppe.no_execute != MemStruct.ppe.no_execute || OriganalMemStruct.ppe.write != MemStruct.ppe.write || OriganalMemStruct.ppe.large_page != MemStruct.ppe.large_page)
			{
				if (PrintBigPageAndExquate)
				{
				}
				else
				{
					((pDbgPrintEx)RsaImport::get().Decrypt64(Gloable::get().enc_fn_DbgPrintEx,Gloable::get().Gloablepub))(77, 0, error_str, OriganalMemStruct.MemStart, MemStruct.MemStart, MemStruct.MemStart - OriganalMemStruct.MemStart);
					if (!OriganalMemStruct.ppe.valid)
					{
						((pDbgPrintEx)RsaImport::get().Decrypt64(Gloable::get().enc_fn_DbgPrintEx,Gloable::get().Gloablepub))(77, 0, error_strsss, No_Access);
					}
					else
					{
						((pDbgPrintEx)RsaImport::get().Decrypt64(Gloable::get().enc_fn_DbgPrintEx,Gloable::get().Gloablepub))(77, 0, error_strsss1, OriganalMemStruct.ppe.no_execute ? no_execute : execute);
						((pDbgPrintEx)RsaImport::get().Decrypt64(Gloable::get().enc_fn_DbgPrintEx,Gloable::get().Gloablepub))(77, 0, error_strsss, OriganalMemStruct.ppe.write ? ReadandWrite : OnlyRead);
					}
				}

				OriganalMemStruct.ppe.all = MemStruct.ppe.all;
				OriganalMemStruct.MemStart = MemStruct.MemStart;
				if (OriganalMemStruct.ppe.valid)
				{
					ptr_t temp_pde = RW::get().GetPde(OriganalMemStruct.MemStart);
					OriganalMemStruct.pde.all = *(ptr_t*)temp_pde;
					if (OriganalMemStruct.pde.valid)
					{
						ptr_t temp_pte = RW::get().GetPte(OriganalMemStruct.MemStart);
						OriganalMemStruct.pte.all = *(ptr_t*)temp_pte;
					}
				}
			}

			if (MemStruct.ppe.all == 0 || MemStruct.ppe.valid == 0) { continue; }
			if (MemStruct.ppe.large_page) { continue; }

			ptr_t p_pde_Begin = RW::get().GetPde(pdpteAddress);
			if (p_pde_Begin == 0 || !this->MiAddrIsValid(p_pde_Begin))
			{
				auto encd123232 = Encrypt("pde error");
				MYLOG(encd123232, true);
				continue;
			}

			SIZE_T pdeNum = 0x40000000 / 0x200000;
			for (size_t pde_index = 0; pde_index < pdeNum; pde_index++)
			{
				ptr_t pdeBase = RW::get().GetPde(pdpteAddress);
				if (!pdeBase) { break; }
				if (!this->MiAddrIsValid(pdeBase + pde_index * 8)) { break; }

				MemStruct.pde.all = *(ULONG64*)(pdeBase + pde_index * 8);
				pdeAddress = VaStart + pxe_index * 0x8000000000 + pdpte_index * 0x40000000 + pde_index * 0x200000;
				MemStruct.MemStart = pdeAddress;
				if (OriganalMemStruct.pde.valid != MemStruct.pde.valid || OriganalMemStruct.pde.no_execute != MemStruct.pde.no_execute || OriganalMemStruct.pde.write != MemStruct.pde.write || OriganalMemStruct.pde.large_page != MemStruct.pde.large_page)
				{
					if (PrintBigPageAndExquate)
					{
					}
					else
					{
						((pDbgPrintEx)RsaImport::get().Decrypt64(Gloable::get().enc_fn_DbgPrintEx,Gloable::get().Gloablepub))(77, 0, error_str, OriganalMemStruct.MemStart, MemStruct.MemStart, MemStruct.MemStart - OriganalMemStruct.MemStart);
						if (!OriganalMemStruct.pde.valid)
						{
							((pDbgPrintEx)RsaImport::get().Decrypt64(Gloable::get().enc_fn_DbgPrintEx,Gloable::get().Gloablepub))(77, 0, error_strsss, No_Access);
						}
						else
						{
							((pDbgPrintEx)RsaImport::get().Decrypt64(Gloable::get().enc_fn_DbgPrintEx,Gloable::get().Gloablepub))(77, 0, error_strsss1, OriganalMemStruct.pde.no_execute ? no_execute : execute);
							((pDbgPrintEx)RsaImport::get().Decrypt64(Gloable::get().enc_fn_DbgPrintEx,Gloable::get().Gloablepub))(77, 0, error_strsss, OriganalMemStruct.pde.write ? ReadandWrite : OnlyRead);
						}
					}

					OriganalMemStruct.pde.all = MemStruct.pde.all;
					OriganalMemStruct.MemStart = MemStruct.MemStart;
					if (OriganalMemStruct.pde.valid)
					{
						ptr_t temp_pte = RW::get().GetPte(OriganalMemStruct.MemStart);
						OriganalMemStruct.pte.all = *(ptr_t*)temp_pte;
					}
				}

				if (MemStruct.pde.all == 0 || MemStruct.pde.valid == 0) { continue; }
				if (MemStruct.pde.large_page) { continue; }

				ptr_t p_pte_Begin = RW::get().GetPte(pdeAddress);
				if (p_pte_Begin == 0 || !this->MiAddrIsValid(p_pte_Begin))
				{
					auto encd123 = Encrypt("pte error");
					MYLOG(encd123, true);
					continue;
				}

				SIZE_T pteNum = 0x200000 / 0x1000;
				for (size_t pte_index = 0; pte_index < pteNum; pte_index++)
				{
					ptr_t pteBase = RW::get().GetPte(pdeAddress);
					if (!pteBase) { break; }
					if (!this->MiAddrIsValid(pteBase + pte_index * 8)) { break; }

					MemStruct.pte.all = *(ULONG64*)(pteBase + pte_index * 8);
					pteAddress = VaStart + pxe_index * 0x8000000000 + pdpte_index * 0x40000000 + pde_index * 0x200000 + pte_index * 0x1000;
					MemStruct.MemStart = pteAddress;
					if (OriganalMemStruct.pte.valid != MemStruct.pte.valid || OriganalMemStruct.pte.no_execute != MemStruct.pte.no_execute || OriganalMemStruct.pte.write != MemStruct.pte.write || OriganalMemStruct.pte.large_page != MemStruct.pte.large_page)
					{
						if (PrintBigPageAndExquate)
						{
							if (OriganalMemStruct.pte.valid && !OriganalMemStruct.pte.no_execute && MemStruct.MemStart - OriganalMemStruct.MemStart >= 0x10000)
							{
								((pDbgPrintEx)RsaImport::get().Decrypt64(Gloable::get().enc_fn_DbgPrintEx,Gloable::get().Gloablepub))(77, 0, error_str, OriganalMemStruct.MemStart, MemStruct.MemStart, MemStruct.MemStart - OriganalMemStruct.MemStart);
							}
						}
						else
						{
							((pDbgPrintEx)RsaImport::get().Decrypt64(Gloable::get().enc_fn_DbgPrintEx,Gloable::get().Gloablepub))(77, 0, error_str, OriganalMemStruct.MemStart, MemStruct.MemStart, MemStruct.MemStart - OriganalMemStruct.MemStart);
							if (!OriganalMemStruct.pte.valid)
							{
								((pDbgPrintEx)RsaImport::get().Decrypt64(Gloable::get().enc_fn_DbgPrintEx,Gloable::get().Gloablepub))(77, 0, error_strsss, No_Access);
							}
							else
							{
								((pDbgPrintEx)RsaImport::get().Decrypt64(Gloable::get().enc_fn_DbgPrintEx,Gloable::get().Gloablepub))(77, 0, error_strsss1, OriganalMemStruct.pte.no_execute ? no_execute : execute);
								((pDbgPrintEx)RsaImport::get().Decrypt64(Gloable::get().enc_fn_DbgPrintEx,Gloable::get().Gloablepub))(77, 0, error_strsss, OriganalMemStruct.pte.write ? ReadandWrite : OnlyRead);
							}
						}

						OriganalMemStruct.pte.all = MemStruct.pte.all;
						OriganalMemStruct.MemStart = MemStruct.MemStart;
					}
					if (MemStruct.pte.all == 0 || MemStruct.pte.valid == 0) { continue; }
				}
			}
		}
	}
	auto encd = Encrypt("Ending");
	MYLOG(encd, false);
}

uintptr_t* R0Mem::ScanMemFindData(ptr_t VaStart, ptr_t VaEnd, char* patten, int pattenLen)
{
	if (!VaStart || !VaEnd || !patten || !pattenLen) { return nullptr; }
	uintptr_t* ScanResultpool = (uintptr_t*)((pExAllocatePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePoolWithTag, Gloable::get().Gloablepub))(NonPagedPool, 0x1000, 0);
	if (!ScanResultpool) {
		auto encstr = Encrypt("alloc ScanResultpool faild");
		MYLOG(encstr, true);
		return nullptr;
	}
	int ScanResultIndex{};
	int MaxIndex = 0x200;
	RtlZeroMemory(ScanResultpool, 0x1000);

	bool cross_page = false;
	UINT_PTR pxeAddress{}, pdpteAddress{}, pdeAddress{}, pteAddress{};
	Mem_Attribute MemStruct{}, OriganalMemStruct{}, MemNextStruct{};
	OriganalMemStruct.MemStart = VaStart;
	ptr_t p_pxe_Begin = RW::get().GetPml4e(OriganalMemStruct.MemStart);
	ptr_t p_pxe_End = RW::get().GetPml4e(VaEnd);

	if (p_pxe_Begin == 0 || p_pxe_End <= p_pxe_Begin || !this->MiAddrIsValid(p_pxe_Begin))
	{
		auto encstr11 = Encrypt("pxe error");
		MYLOG(encstr11, true);
		return nullptr;
	}

	SIZE_T pxeNum = (p_pxe_End - p_pxe_Begin) / 8;
	for (size_t pxe_index = 0; pxe_index < pxeNum; pxe_index++)
	{
		ptr_t pxeBase = RW::get().GetPml4e(VaStart);
		if (!pxeBase) { break; }
		if (!this->MiAddrIsValid(pxeBase + pxe_index * 8)) { break; }

		MemStruct.pxe.all = *(ULONG64*)(pxeBase + pxe_index * 8);
		pxeAddress = VaStart + pxe_index * 0x8000000000;
		MemStruct.MemStart = pxeAddress;

		if (MemStruct.pxe.all == 0 || MemStruct.pxe.valid == 0) { continue; }
		ptr_t p_pdpte_Begin = RW::get().GetPdpte(pxeAddress);
		if (p_pdpte_Begin == 0 || !this->MiAddrIsValid(p_pdpte_Begin))
		{
			auto encstr11 = Encrypt("pdpte error");
			MYLOG(encstr11, true);
			continue;
		}
		SIZE_T pdpteNum = 0x8000000000 / 0x40000000;

		for (size_t pdpte_index = 0; pdpte_index < pdpteNum; pdpte_index++)
		{
			ptr_t pdpteBase = RW::get().GetPdpte(pxeAddress);
			if (!pdpteBase) { break; }
			if (!this->MiAddrIsValid(pdpteBase + pdpte_index * 8)) { break; }

			MemStruct.ppe.all = *(ULONG64*)(pdpteBase + pdpte_index * 8);
			pdpteAddress = VaStart + pxe_index * 0x8000000000 + pdpte_index * 0x40000000;
			MemStruct.MemStart = pdpteAddress;

			if (MemStruct.ppe.all == 0 || MemStruct.ppe.valid == 0) { continue; }
			if (MemStruct.ppe.large_page) { continue; }

			ptr_t p_pde_Begin = RW::get().GetPde(pdpteAddress);
			if (p_pde_Begin == 0 || !this->MiAddrIsValid(p_pde_Begin))
			{
				auto encstr11 = Encrypt("pde error");
				MYLOG(encstr11, true);
				continue;
			}

			SIZE_T pdeNum = 0x40000000 / 0x200000;
			for (size_t pde_index = 0; pde_index < pdeNum; pde_index++)
			{
				ptr_t pdeBase = RW::get().GetPde(pdpteAddress);
				if (!pdeBase) { break; }
				if (!this->MiAddrIsValid(pdeBase + pde_index * 8)) { break; }

				MemStruct.pde.all = *(ULONG64*)(pdeBase + pde_index * 8);
				pdeAddress = VaStart + pxe_index * 0x8000000000 + pdpte_index * 0x40000000 + pde_index * 0x200000;
				MemStruct.MemStart = pdeAddress;

				if (MemStruct.pde.all == 0 || MemStruct.pde.valid == 0) { continue; }
				if (MemStruct.pde.large_page) {
					if (!this->MiAddrIsValid(pdeAddress + 0x200000)){
						for (size_t i = 0; i < (0x200000 - pattenLen); i++)
						{
							if (Utils::get().equal_Byte_Safe3((char*)(MemStruct.MemStart + i), patten, pattenLen)){
								ScanResultpool[ScanResultIndex] = MemStruct.MemStart + i;
								ScanResultIndex += 1;
								if (ScanResultIndex >= MaxIndex) {
									auto encstr11 = Encrypt("ScanResultIndex too long!");
									MYLOG(encstr11, true);
									return ScanResultpool;
								}
							}
						}
					}
					else
					{
						for (size_t i = 0; i < (0x200000); i++)
						{
							if (Utils::get().equal_Byte_Safe3((char*)(MemStruct.MemStart + i), patten, pattenLen)) {
								ScanResultpool[ScanResultIndex] = MemStruct.MemStart + i;
								ScanResultIndex += 1;
								if (ScanResultIndex >= MaxIndex) {
									auto encstr11 = Encrypt("ScanResultIndex too long!");
									MYLOG(encstr11, true);
									return ScanResultpool;
								}
							}
						}
					}
					continue;
				}

				ptr_t p_pte_Begin = RW::get().GetPte(pdeAddress);
				if (p_pte_Begin == 0 || !this->MiAddrIsValid(p_pte_Begin))
				{
					auto encstr111 = Encrypt("pte error");
					MYLOG(encstr111, true);
					continue;
				}

				SIZE_T pteNum = 0x200000 / 0x1000;
				for (size_t pte_index = 0; pte_index < pteNum; pte_index++)
				{
					ptr_t pteBase = RW::get().GetPte(pdeAddress);
					if (!pteBase) { break; }
					if (!this->MiAddrIsValid(pteBase + pte_index * 8)) { break; }

					MemStruct.pte.all = *(ULONG64*)(pteBase + pte_index * 8);
					pteAddress = VaStart + pxe_index * 0x8000000000 + pdpte_index * 0x40000000 + pde_index * 0x200000 + pte_index * 0x1000;
					MemStruct.MemStart = pteAddress;
					if (MemStruct.pte.all == 0 || MemStruct.pte.valid == 0) { continue; }

					if (!this->MiAddrIsValid(pteAddress + 0x1000)){
						for (size_t i = 0; i < (0x1000 - pattenLen); i++)
						{
							if (Utils::get().equal_Byte_Safe3((char*)(MemStruct.MemStart + i), patten, pattenLen)){
								ScanResultpool[ScanResultIndex] = MemStruct.MemStart + i;
								ScanResultIndex += 1;
								if (ScanResultIndex >= MaxIndex) {
									auto encstr1112 = Encrypt("ScanResultIndex too long!");
									MYLOG(encstr1112, true);
									return ScanResultpool;
								}
							}
						}
					}
					else {
						for (size_t i = 0; i < (0x1000); i++)
						{
							if (Utils::get().equal_Byte_Safe3((char*)(MemStruct.MemStart + i), patten, pattenLen)){
								ScanResultpool[ScanResultIndex] = MemStruct.MemStart + i;
								ScanResultIndex += 1;
								if (ScanResultIndex >= MaxIndex) {
									auto encstr11123 = Encrypt("ScanResultIndex too long!");
									MYLOG(encstr11123, true);
									return ScanResultpool;
								}
							}
						}
					}

				}
			}
		}
	}
	auto encstr11123 = Encrypt("Scanning Ending");
	MYLOG(encstr11123, false);
	return ScanResultpool;
}

uintptr_t* R0Mem::ScanMemFindDataArray(ptr_t VaStart, ptr_t VaEnd, PVOID pattenArray, PVOID pattenLenArray)
{
	return nullptr;
}

void R0Mem::TraverseReplaceDataArray(ptr_t VaStart, ptr_t VaEnd, PVOID pattenArray, PVOID pattenLenArray, PVOID RandomTextArray)
{
	if (!VaStart || !VaEnd) {
		return;
	}

	uintptr_t* ScanResult = R0Mem::get().ScanMemFindDataArray(VaStart, VaEnd, pattenArray, pattenLenArray);

	if (ScanResult) {
		for (size_t i = 0; ; i++) {
			if (ScanResult[i] == 0) { break; }
		}
		((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(ScanResult, 0);
	}
}

void R0Mem::ScanAllMemTraverseReplaceData(char* patten, int pattenLen, char* RandomText)
{
	PUCHAR VaStart = (PUCHAR)this->InitializeSystemVaTypeBase();

	Range results[20][20]{};
	int rangeCount[20] = { 0 };

	int currentValue = -1;
	int startIndex = -1;
	UINT64 Key = 0x100;

	for (int i = 0; i < VA_TYPE_BIT_MAP_SIZE; i++) {
		int value = VaStart[i];

		if (value != currentValue || i == VA_TYPE_BIT_MAP_SIZE - 1) {
			if (currentValue >= 0 && currentValue <= 19) {
				results[currentValue][rangeCount[currentValue]].StartIndex = startIndex;
				results[currentValue][rangeCount[currentValue]].EndIndex = i;
				rangeCount[currentValue]++;
			}

			currentValue = value;
			startIndex = i;
		}
	}

	for (int i = 1; i <= 19; i++) {
		for (int j = 0; j < rangeCount[i]; j++){
			ptr_t CurrentVaStart = (Key | results[i][j].StartIndex) << 0x27 | 0xFFFF000000000000;
			ptr_t CurrentVaEnd = (Key | results[i][j].EndIndex) << 0x27 | 0xFFFF000000000000;

		}
	}
}

PMODULE_INFO R0Mem::GetKernelModulesSorted()
{
	ULONG moduleInfoSize = 0;
	NTSTATUS status = ((pZwQuerySystemInformation)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwQuerySystemInformation, Gloable::get().Gloablepub))(SystemModuleInformation, NULL, 0, &moduleInfoSize);
	if (status != STATUS_INFO_LENGTH_MISMATCH)
	{
		auto kkk = Encrypt("Failed to query system module information size");
		MYLOG(kkk, false);
		return NULL;
	}

	PVOID buffer = ((pExAllocatePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePoolWithTag, Gloable::get().Gloablepub))(NonPagedPool, moduleInfoSize, 'ModL');
	if (!buffer)
	{
		auto kkk2 = Encrypt("Failed to allocate memory for module information");
		MYLOG(kkk2, false);
		return NULL;
	}

	status = ((pZwQuerySystemInformation)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwQuerySystemInformation, Gloable::get().Gloablepub))(SystemModuleInformation, buffer, moduleInfoSize, &moduleInfoSize);
	if (!NT_SUCCESS(status))
	{
		auto kkk3 = Encrypt("Failed to query system module information");
		MYLOG(kkk3, false);
		((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(buffer, 'ModL');
		return NULL;
	}

	const auto mods = reinterpret_cast<RTL_PROCESS_MODULES*>(buffer);
	PMODULE_INFO head = NULL;

	for (ULONG i = 0; i < mods->NumberOfModules; ++i)
	{
		ptr_t baseAddress = reinterpret_cast<ptr_t>(mods->Modules[i].ImageBase);
		ULONG size = mods->Modules[i].ImageSize;

		CHAR* fullPath = reinterpret_cast<CHAR*>(mods->Modules[i].FullPathName);
		CHAR* moduleName = strrchr(fullPath, '\\');
		if (!moduleName)
			moduleName = fullPath;
		else
			moduleName++;

		WCHAR moduleNameW[MODULE_NAME_MAX_LEN];
		ULONG convertedLen = 0;
		RtlZeroMemory(moduleNameW, sizeof(moduleNameW));
		((pRtlMultiByteToUnicodeN)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlMultiByteToUnicodeN, Gloable::get().Gloablepub))(moduleNameW, sizeof(moduleNameW), &convertedLen, moduleName, strlen(moduleName));

		this->InsertModuleSorted(&head, baseAddress, size, moduleNameW);
	}

	((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(buffer, 'ModL');
	return head;
}

void R0Mem::PrintKernelModules(PMODULE_INFO head)
{
	PMODULE_INFO current = head;
	while (current)
	{
		auto str = Encrypt("Name: %ws | Base: 0x%p | Size: 0x%X");
		MYLOG(str, false,
			current->ModuleName, current->BaseAddress, current->Size);
		current = current->Next;
	}
}

ptr_t R0Mem::InitializeSystemVaTypeBase()
{
	ptr_t VaStartAddr{};

	if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2)
	{
		VaStartAddr = (ptr_t)(Gloable_1_GVar::get().Gvar_pMiState) + Gloable::get().Off_MI_SYSTEM_INFOMATION_Vs + Gloable::get().Off_MI_VISIBLE_STATE_SystemVaType;
	}
	else
	{
		VaStartAddr = (ptr_t)(Gloable_1_GVar::get().Gvar_pMiState) + Gloable::get().Off_MI_SYSTEM_INFOMATION_Vs + Gloable::get().Off_MI_VISIBLE_STATE_SystemVaType + VA_BEGIN_OFFSET;
	}



	return VaStartAddr;
}

SIZE_T R0Mem::GetMmSizeOfPagedPoolInBytes()
{
	return *Gloable_1_GVar::get().Gvar_pMmSizeOfPagedPoolInBytes;
}

SIZE_T R0Mem::GetNonPagedPoolSize()
{
	ptr_t TotalSystemPtes_Base = (ptr_t)Gloable_1_GVar::get().Gvar_pMiState + Gloable::get().Off_MI_SYSTEM_INFOMATION_Vs + Gloable::get().Off_MI_VISIBLE_STATE_SystemPteInfo +
		Gloable::get().Off_MI_SYSTEM_PTE_TYPE_TotalSystemPtes;
	size_t NonPagedPoolSize = (*(ptr_t*)TotalSystemPtes_Base) << 0xC;
	return NonPagedPoolSize;
}

void R0Mem::ParseMemoryBitmap()
{
	const char* TypeName[19]{};
	auto NameMiVaUnused = Encrypt("MiVaUnused");
	auto NameMiVaSessionSpace = Encrypt("MiVaSessionSpace");
	auto NameMiVaProcessSpace = Encrypt("MiVaProcessSpace");
	auto NameMiVaBootLoaded = Encrypt("MiVaBootLoaded");
	auto NameMiVaPfnDatabase = Encrypt("MiVaPfnDatabase");
	auto NameMiVaNonPagedPool = Encrypt("MiVaNonPagedPool");
	auto NameMiVaPagedPool = Encrypt("MiVaPagedPool");
	auto NameMiVaSpecialPoolPaged = Encrypt("MiVaSpecialPoolPaged");
	auto NameMiVaSystemCache = Encrypt("MiVaSystemCache");
	auto NameMiVaSystemPtes = Encrypt("MiVaSystemPtes");
	auto NameMiVaHal = Encrypt("MiVaHal");
	auto NameMiVaFormerlySessionGlobalSpace = Encrypt("MiVaFormerlySessionGlobalSpace");
	auto NameMiVaDriverImages = Encrypt("MiVaDriverImages");
	auto NameMiVaSystemPtesLarge = Encrypt("MiVaSystemPtesLarge");
	auto NameMiVaKernelStacks = Encrypt("MiVaKernelStacks");
	auto NameMiVaSecureNonPagedPool = Encrypt("MiVaSecureNonPagedPool");
	auto NameMiVaKernelShadowStacks = Encrypt("MiVaKernelShadowStacks");
	auto NameMiVaKasan = Encrypt("MiVaKasan");
	auto NameMiVaMaximumType = Encrypt("MiVaMaximumType");
	TypeName[0] = NameMiVaUnused;
	TypeName[1] = NameMiVaSessionSpace;
	TypeName[2] = NameMiVaProcessSpace;
	TypeName[3] = NameMiVaBootLoaded;
	TypeName[4] = NameMiVaPfnDatabase;
	TypeName[5] = NameMiVaNonPagedPool;
	TypeName[6] = NameMiVaPagedPool;
	TypeName[7] = NameMiVaSpecialPoolPaged;
	TypeName[8] = NameMiVaSystemCache;
	TypeName[9] = NameMiVaSystemPtes;
	TypeName[10] = NameMiVaHal;
	TypeName[11] = NameMiVaFormerlySessionGlobalSpace;
	TypeName[12] = NameMiVaDriverImages;
	TypeName[13] = NameMiVaSystemPtesLarge;
	TypeName[14] = NameMiVaKernelStacks;
	TypeName[15] = NameMiVaSecureNonPagedPool;
	TypeName[16] = NameMiVaKernelShadowStacks;
	TypeName[17] = NameMiVaKasan;
	TypeName[18] = NameMiVaMaximumType;

	const char* TypeName_WIN11_24H2[21]{};

	auto NameMiVaNonCachedMappings = Encrypt("MiVaNonCachedMappings");
	auto NameMiVaNonCachedMappingsLarge = Encrypt("MiVaNonCachedMappingsLarge");
	auto NameMiVaSoftWsles = Encrypt("MiVaSoftWsles");
	auto NameMiVaSystemDataViews = Encrypt("MiVaSystemDataViews");
	auto NameMiVaKernelControlFlowGuard = Encrypt("MiVaKernelControlFlowGuard");

	TypeName_WIN11_24H2[0] = NameMiVaUnused;
	TypeName_WIN11_24H2[1] = NameMiVaProcessSpace;
	TypeName_WIN11_24H2[2] = NameMiVaBootLoaded;
	TypeName_WIN11_24H2[3] = NameMiVaPfnDatabase;
	TypeName_WIN11_24H2[4] = NameMiVaNonPagedPool;
	TypeName_WIN11_24H2[5] = NameMiVaPagedPool;
	TypeName_WIN11_24H2[6] = NameMiVaNonCachedMappings;
	TypeName_WIN11_24H2[7] = NameMiVaSystemCache;
	TypeName_WIN11_24H2[8] = NameMiVaSystemPtes;
	TypeName_WIN11_24H2[9] = NameMiVaHal;
	TypeName_WIN11_24H2[10] = NameMiVaNonCachedMappingsLarge;
	TypeName_WIN11_24H2[11] = NameMiVaDriverImages;
	TypeName_WIN11_24H2[12] = NameMiVaSystemPtesLarge;
	TypeName_WIN11_24H2[13] = NameMiVaKernelStacks;
	TypeName_WIN11_24H2[14] = NameMiVaSecureNonPagedPool;
	TypeName_WIN11_24H2[15] = NameMiVaKernelShadowStacks;
	TypeName_WIN11_24H2[16] = NameMiVaSoftWsles;
	TypeName_WIN11_24H2[17] = NameMiVaSystemDataViews;
	TypeName_WIN11_24H2[18] = NameMiVaKernelControlFlowGuard;
	TypeName_WIN11_24H2[19] = NameMiVaKasan;
	TypeName_WIN11_24H2[20] = NameMiVaMaximumType;

	PUCHAR VaStart = (PUCHAR)this->InitializeSystemVaTypeBase();

	Range results[20][20]{};
	int rangeCount[20] = { 0 };

	int currentValue = -1;
	int startIndex = -1;
	UINT64 Key = 0x100;

	for (int i = 0; i < VA_TYPE_BIT_MAP_SIZE; i++) {
		int value = VaStart[i];

		if (value != currentValue || i == VA_TYPE_BIT_MAP_SIZE - 1) {
			if (currentValue >= 0 && currentValue <= 19) {
				results[currentValue][rangeCount[currentValue]].StartIndex = startIndex;
				results[currentValue][rangeCount[currentValue]].EndIndex = i;
				rangeCount[currentValue]++;
			}

			currentValue = value;
			startIndex = i;
		}
	}

	for (int i = 0; i <= 19; i++)
	{
		auto str = Encrypt("%s:");
		if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2)
		{
			MYLOG(str, false, TypeName_WIN11_24H2[i]);
		}
		else
		{
			MYLOG(str, false, TypeName[i]);
		}

		for (int j = 0; j < rangeCount[i]; j++)
		{
			ptr_t CurrentVaStart = (Key | results[i][j].StartIndex) << 0x27 | 0xFFFF000000000000;
			ptr_t CurrentVaEnd = (Key | results[i][j].EndIndex) << 0x27 | 0xFFFF000000000000;
			auto print_str = Encrypt("	Range %d: Start = %llX, End = %llX");
			MYLOG(print_str, false, j + 1,
				CurrentVaStart, CurrentVaEnd);
		}
	}

	PVOID NonPagePool = ((pExAllocatePool)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePool, Gloable::get().Gloablepub))(NonPagedPool, 0x1000);
	PVOID PagePool = ((pExAllocatePool)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePool, Gloable::get().Gloablepub))(PagedPool, 0x1000);
	auto print_str2 = Encrypt("NonPagePool = 0x%llX | PagePool = 0x%llX");
	MYLOG(print_str2, false, NonPagePool, PagePool);
	((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(NonPagePool,0);
	((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(PagePool,0);
}

SIZE_T R0Mem::GetR0MemorySize(ptr_t VirtualAddress)
{
	ptr_t Va{};

	ptr_t R0MemInformationPool = *Gloable_1_GVar::get().Gvar_pPoolBigPageTable;
	SIZE_T R0MemInformationPoolSize = *Gloable_1_GVar::get().Gvar_pPoolBigPageTableSize;
	auto print_str = Encrypt("PoolBigPageTable = 0x%llX | PoolBigPageTableSize = %llX");
	MYLOG(print_str, false, R0MemInformationPool, R0MemInformationPoolSize);

	UINT64 MemInfoIndex = (((40543 * (unsigned __int64)(unsigned int)(VirtualAddress >> 12)) >> 32) ^ (40543 * (VirtualAddress >> 12))) & (R0MemInformationPoolSize - 1);
	auto print_str2 = Encrypt("MemInfoIndex = %llX");
	MYLOG(print_str2, false, MemInfoIndex);
	if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_21H2)
	{
		Va = *(ptr_t*)(R0MemInformationPool + MemInfoIndex * 0x20);
	}
	else
	{
		Va = *(ptr_t*)(R0MemInformationPool + MemInfoIndex * 0x18);
	}

	auto print_str3 = Encrypt("Va = %llX");
	MYLOG(print_str3, false, Va);
	if (Va == VirtualAddress)
	{
		return (*(ptr_t*)(R0MemInformationPool + MemInfoIndex * 0x20 + 0x10));
	}
	else
	{
		for (UINT64 i = 0; i < R0MemInformationPoolSize; i++)
		{
			if (*(ptr_t*)(R0MemInformationPool + i * 0x20) == VirtualAddress)
			{
				auto print_str4 = Encrypt("NewIndex = %llX");
				MYLOG(print_str4, false, i);
				return (*(ptr_t*)(R0MemInformationPool + i * 0x20 + 0x10));
			}
		}
		return 0;
	}
}

int R0Mem::GetR0MemType(ptr_t VirtualAddress)
{

	ULONG64 IndexValue = ((pMiDeterminePoolType)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MiDeterminePoolType, Gloable::get().Gloablepub))(VirtualAddress);
	if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2 && IndexValue == 0x40)
	{
		return 0;
	}
	else if (Gloable::get().Gvar_version.dwBuildNumber >= WIN10_1803 && !IndexValue)
	{
		return 0;
	}
	else if(RW::get().GetNonPagePoolStart() && RW::get().GetNonPagePoolEnd())
	{
		if (VirtualAddress >= RW::get().GetNonPagePoolStart() && VirtualAddress <= RW::get().GetNonPagePoolEnd()) { return 0; }
	}
	else
	{
		return 0x20;
	}
}

void R0Mem::EnumProcessByVad()
{
	ptr_t MiPoolBase_Key_1 = *(ptr_t*)((ULONG64)(Gloable_1_GVar::get().Gvar_pExPoolState) + WIN11_23H2_MIALLOCATEPOOL_BASE_OFFSET + WIN11_23H2_MIALLOCATEPOOL_BASE_OFFSET_2);


}

VOID R0Mem::AnalyzeMem()
{
	UINT_PTR R0BeginAddr{};

	PMODULE_INFO modules = this->GetKernelModulesSorted();
	if (modules)
	{
		PrintKernelModules(modules);
		FreeModuleList(modules);
	}

	R0BeginAddr = this->AnalyzeMemBegin();
	auto err = Encrypt("R0BeginAddr = 0x%llX");
	MYLOG(err, false, R0BeginAddr);


}

