#include "..\Crypt\Crypter.hpp"

#include "Utils.h"
#include "..\PDB Analyze\GloableInitialize.h"
#include "..\VAD\VAD.h"
#include "..\RW\RW.h"
#include "..\R3Mem\R3Mem.h"
#include "..\PTE\r0Memory.h"
#include <ntimage.h>
#include <intrin.h>
#include "..\AsmCode\AsmCode.h"
#include "..\AsmCode\KernelAsm.h"
#include "..\Common\Common.h"
#include "..\RW\hde\hde64.h"
#include "..\DWM\Draw\Draw.h"

NTSTATUS Utils::BeginVTableFunction(ULONG64 arg1, ULONG64 arg2, ULONG64 arg3, ULONG64 arg4)
{
	return NTSTATUS();
}

void Utils::EncryptTextCode(void* VtablePoint, ULONG64 VtableFunctionCount)
{
	if (!VtablePoint || !VtableFunctionCount) { return; }
	ULONG64 IncrementalLink{}, VtableFunctionAddress{}, CodeCount{}, partCodeCount{};
	ULONG64 CodeHead{}, CodeEnd{};
	UCHAR r_Num1{}, r_Num2{}, r_Num3{}, r_Num4{}, r_Num5{};

	r_Num1 = Utils::get().dv_rand(0x10, 0xFF);
	r_Num2 = Utils::get().dv_rand(0x10, 0xFF);
	r_Num3 = Utils::get().dv_rand(0x10, 0xFF);
	r_Num4 = Utils::get().dv_rand(0x10, 0xFF);
	r_Num5 = Utils::get().dv_rand(0x10, 0xFF);

	for (size_t i = 0; i < VtableFunctionCount; i++)
	{
		VtableFunctionAddress = GetVirFuncAddr(VtablePoint, i, IncrementalLink);
		if (!VtableFunctionAddress) { continue; }
		if (IncrementalLink)
		{
			for (size_t i = 0; i < 5; i++)
			{
				UCHAR OriCode = *(UCHAR*)(IncrementalLink + i);
				if ((r_Num2 ^ r_Num4) % 2 == 0)
				{
					*(UCHAR*)(IncrementalLink + i) = OriCode ^ r_Num1;
				}
				else
				{
					*(UCHAR*)(IncrementalLink + i) = OriCode ^ r_Num3;
				}
			}
		}
	}

	CodeHead = GetVirFuncAddr(VtablePoint, 0, IncrementalLink);
	CodeEnd = GetVirFuncAddr(VtablePoint, VtableFunctionCount - 1, IncrementalLink);
	CodeCount = CodeEnd - CodeHead;
	partCodeCount = CodeCount / 5;

	for (size_t i = 0; i < CodeCount; i++)
	{
		UCHAR OriCode = *(UCHAR*)(CodeHead + i);
		if (i < partCodeCount)
		{
			*(UCHAR*)(CodeHead + i) = OriCode ^ r_Num1;
		}
		else if (i < partCodeCount * 2)
		{
			*(UCHAR*)(CodeHead + i) = OriCode ^ r_Num2;
		}
		else if (i < partCodeCount * 3)
		{
			*(UCHAR*)(CodeHead + i) = OriCode ^ r_Num3;
		}
		else if (i < partCodeCount * 4)
		{
			*(UCHAR*)(CodeHead + i) = OriCode ^ r_Num4;
		}
		else if (i < partCodeCount * 5)
		{
			*(UCHAR*)(CodeHead + i) = OriCode ^ r_Num5;
		}
	}

	for (size_t i = 0; i < VtableFunctionCount; i++)
	{
		void** vtable = *(void***)VtablePoint;
		vtable[i] = 0;
	}
}

ULONG64 Utils::GetVirFuncAddr(void* VtablePoint, ULONG64 VtableIndex, ULONG64& IncrementalLink)
{
	void** vtable = *(void***)VtablePoint;
	void* VirFuncAddr = vtable[VtableIndex];
	if (!VirFuncAddr) { return (ULONG64)VirFuncAddr; }
	UCHAR HeadCode = *(UCHAR*)VirFuncAddr;
	if (HeadCode == 0xE9)
	{
		IncrementalLink = (ULONG64)VirFuncAddr;
		VirFuncAddr = Utils::get().ResolveRelativeAddress(VirFuncAddr, 1, 5);
	}
	return (ULONG64)VirFuncAddr;
}

NTSTATUS Utils::EndVTableFunction(ULONG64 arg1, ULONG64 arg2, ULONG64 arg3, ULONG64 arg4)
{
	return NTSTATUS();
}

BOOLEAN Utils::MmiReadVirtualAddressSafe(DWORD64 VirtualAddress, PVOID64 Dst, ULONG Lenth)
{
	if (Lenth == 0) { return TRUE; }

	ULONG64 StartPhysicalAddress = (ULONG64)VirtualAddress;
	ULONG64 EndPhysicalAddress = StartPhysicalAddress + Lenth - 1;
	ULONG64 StartPhysicalAddressPage = StartPhysicalAddress & 0xFFFFFFFFFFFFF000;
	ULONG64 EndPhysicalAddressPage = EndPhysicalAddress & 0xFFFFFFFFFFFFF000;
	ULONG64 StartPFN = MmiGetPhysicalPFN(StartPhysicalAddress);
	ULONG64 EndPFN = MmiGetPhysicalPFN(EndPhysicalAddress);
	ULONG ThroughPages = EndPFN - StartPFN;
	if (ThroughPages == 0) {
		ULONG64 phy = R3Mem::get().MmiGetPhysicalAddress((PVOID)VirtualAddress);
		if (phy == 0)
			return FALSE;
		this->MmiReadPhysicalMemory(phy, Dst, Lenth);
	}
	else {
		ULONG64 FirstReadPage = StartPhysicalAddressPage;
		ULONG FirstReadOffset = StartPhysicalAddress & 0x0000000000000FFF;
		ULONG FirstReadSize = PAGE_SIZE - FirstReadOffset;
		ULONG64 phy = R3Mem::get().MmiGetPhysicalAddress((PVOID)VirtualAddress);
		if (phy == 0)
			return FALSE;
		this->MmiReadPhysicalMemory(phy, Dst, FirstReadSize);

		ULONG64 EndReadPage = EndPhysicalAddressPage;
		ULONG EndReadSize = (EndPhysicalAddress & 0x0000000000000FFF) + 1;
		ULONG EndReadDstOffset = (ThroughPages - 1) * PAGE_SIZE + FirstReadSize;

		phy = R3Mem::get().MmiGetPhysicalAddress((PVOID)EndReadPage);
		if (phy == 0)
			return FALSE;
		this->MmiReadPhysicalMemory(phy, ((PUCHAR)Dst) + EndReadDstOffset, EndReadSize);

		ULONG FullPageNum = ThroughPages - 1;
		if (FullPageNum) {
			for (ULONG i = 0; i < FullPageNum; ++i) {
				ULONG64 FullPageAddress = FirstReadPage + PAGE_SIZE + i * PAGE_SIZE;
				PUCHAR pDst = (PUCHAR)Dst + FirstReadSize + (i * PAGE_SIZE);

				phy = R3Mem::get().MmiGetPhysicalAddress((PVOID)FullPageAddress);
				if (phy == 0)
					return FALSE;
				this->MmiReadPhysicalMemory(phy, pDst, PAGE_SIZE);

			}
		}
	}
	return TRUE;
}

BOOLEAN Utils::MmiReadPhysicalMemory(DWORD64 PhysicalAddress, PVOID64 Dst, ULONG Lenth)
{
	if (Lenth == 0)return TRUE;

	ULONG old_irql = AsmReadCr8();
	if (old_irql < 2)
		AsmWriteCr8(2);

	MMI_PEND* pd = Draw::get().AcquirePendingPte();
	if (pd == NULL) {
		if (old_irql < 2)
			AsmWriteCr8(old_irql);
		return FALSE;
	}

	PULONG64 Pending_Pte = pd->Pending_Pte;
	PVOID Pending = pd->Pending;

	ULONG64 StartPhysicalAddress = (ULONG64)PhysicalAddress;
	ULONG64 EndPhysicalAddress = StartPhysicalAddress + Lenth - 1;
	ULONG64 StartPhysicalAddressPage = StartPhysicalAddress & 0xFFFFFFFFFFFFF000;
	ULONG64 EndPhysicalAddressPage = EndPhysicalAddress & 0xFFFFFFFFFFFFF000;
	ULONG64 StartPFN = MmiGetPhysicalPFN(StartPhysicalAddress);
	ULONG64 EndPFN = MmiGetPhysicalPFN(EndPhysicalAddress);
	ULONG ThroughPages = EndPFN - StartPFN;
	if (ThroughPages == 0) {
		ULONG64 offset = StartPhysicalAddress & 0x0000000000000FFF;
		*Pending_Pte = StartPhysicalAddressPage | MmiEntryFlag_ReadOnlyPage;
		R3Mem::get().MmiFlushTLB(Pending);
		memcpy(Dst, ((PUCHAR)Pending) + offset, Lenth);
	}
	else {
		ULONG64 FirstReadPage = StartPhysicalAddressPage;
		ULONG FirstReadOffset = StartPhysicalAddress & 0x0000000000000FFF;
		ULONG FirstReadSize = PAGE_SIZE - FirstReadOffset;

		*Pending_Pte = FirstReadPage | MmiEntryFlag_ReadOnlyPage;
		R3Mem::get().MmiFlushTLB(Pending);
		memcpy(Dst, ((PUCHAR)Pending) + FirstReadOffset, FirstReadSize);

		ULONG64 EndReadPage = EndPhysicalAddressPage;
		ULONG EndReadSize = (EndPhysicalAddress & 0x0000000000000FFF) + 1;
		ULONG EndReadDstOffset = (ThroughPages - 1) * PAGE_SIZE + FirstReadSize;

		*Pending_Pte = EndReadPage | MmiEntryFlag_ReadOnlyPage;
		R3Mem::get().MmiFlushTLB(Pending);
		memcpy(((PUCHAR)Dst) + EndReadDstOffset, Pending, EndReadSize);

		ULONG FullPageNum = ThroughPages - 1;
		if (FullPageNum) {
			for (ULONG i = 0; i < FullPageNum; ++i) {
				ULONG64 FullPageAddress = FirstReadPage + PAGE_SIZE + i * PAGE_SIZE;
				PUCHAR pDst = (PUCHAR)Dst + FirstReadSize + (i * PAGE_SIZE);
				*Pending_Pte = FullPageAddress | MmiEntryFlag_ReadOnlyPage;
				R3Mem::get().MmiFlushTLB(Pending);
				memcpy(pDst, Pending, PAGE_SIZE);
			}
		}
	}
	Draw::get().ReleasePendingPte(pd);

	if (old_irql < 2)
		AsmWriteCr8(old_irql);

	return TRUE;
}

BOOLEAN Utils::MmiWriteVirtualAddressSafe(DWORD64 VirtualAddress, PVOID64 Src, ULONG Lenth)
{
	PVOID64 Dst = Src;
	if (Lenth == 0)return TRUE;

	ULONG64 StartPhysicalAddress = (ULONG64)VirtualAddress;
	ULONG64 EndPhysicalAddress = StartPhysicalAddress + Lenth - 1;
	ULONG64 StartPhysicalAddressPage = StartPhysicalAddress & 0xFFFFFFFFFFFFF000;
	ULONG64 EndPhysicalAddressPage = EndPhysicalAddress & 0xFFFFFFFFFFFFF000;
	ULONG64 StartPFN = MmiGetPhysicalPFN(StartPhysicalAddress);
	ULONG64 EndPFN = MmiGetPhysicalPFN(EndPhysicalAddress);
	ULONG ThroughPages = EndPFN - StartPFN;
	if (ThroughPages == 0) {
		ULONG64 phy = R3Mem::get().MmiGetPhysicalAddress((PVOID)VirtualAddress);
		if (phy == 0)
			return FALSE;
		this->MmiWritePhysicalMemory(phy, Dst, Lenth);
	}
	else {
		ULONG64 FirstReadPage = StartPhysicalAddressPage;
		ULONG FirstReadOffset = StartPhysicalAddress & 0x0000000000000FFF;
		ULONG FirstReadSize = PAGE_SIZE - FirstReadOffset;
		ULONG64 phy = R3Mem::get().MmiGetPhysicalAddress((PVOID)VirtualAddress);
		if (phy == 0)
			return FALSE;
		this->MmiWritePhysicalMemory(phy, Dst, FirstReadSize);

		ULONG64 EndReadPage = EndPhysicalAddressPage;
		ULONG EndReadSize = (EndPhysicalAddress & 0x0000000000000FFF) + 1;
		ULONG EndReadDstOffset = (ThroughPages - 1) * PAGE_SIZE + FirstReadSize;

		phy = R3Mem::get().MmiGetPhysicalAddress((PVOID)EndReadPage);
		if (phy == 0)
			return FALSE;
		this->MmiWritePhysicalMemory(phy, ((PUCHAR)Dst) + EndReadDstOffset, EndReadSize);

		ULONG FullPageNum = ThroughPages - 1;
		if (FullPageNum) {
			for (ULONG i = 0; i < FullPageNum; ++i) {
				ULONG64 FullPageAddress = FirstReadPage + PAGE_SIZE + i * PAGE_SIZE;
				PUCHAR pDst = (PUCHAR)Dst + FirstReadSize + (i * PAGE_SIZE);

				phy = R3Mem::get().MmiGetPhysicalAddress((PVOID)FullPageAddress);
				if (phy == 0)
					return FALSE;
				this->MmiWritePhysicalMemory(phy, pDst, PAGE_SIZE);
			}
		}
	}
	return TRUE;
}

BOOLEAN Utils::MmiWritePhysicalMemory(DWORD64 PhysicalAddress, PVOID64 Src, ULONG Lenth)
{
	PVOID64 Dst = Src;
	if (Lenth == 0)return TRUE;

	ULONG old_irql = AsmReadCr8();
	if (old_irql < 2)
		AsmWriteCr8(2);

	MMI_PEND* pd = Draw::get().AcquirePendingPte();
	if (pd == NULL) {
		if (old_irql < 2)
			AsmWriteCr8(old_irql);
		return FALSE;
	}
	PULONG64 Pending_Pte = pd->Pending_Pte;
	PVOID Pending = pd->Pending;

	ULONG64 StartPhysicalAddress = (ULONG64)PhysicalAddress;
	ULONG64 EndPhysicalAddress = StartPhysicalAddress + Lenth - 1;
	ULONG64 StartPhysicalAddressPage = StartPhysicalAddress & 0xFFFFFFFFFFFFF000;
	ULONG64 EndPhysicalAddressPage = EndPhysicalAddress & 0xFFFFFFFFFFFFF000;
	ULONG64 StartPFN = MmiGetPhysicalPFN(StartPhysicalAddress);
	ULONG64 EndPFN = MmiGetPhysicalPFN(EndPhysicalAddress);
	ULONG ThroughPages = EndPFN - StartPFN;
	if (ThroughPages == 0) {
		ULONG64 offset = StartPhysicalAddress & 0x0000000000000FFF;
		*Pending_Pte = StartPhysicalAddress | MmiEntryFlag_EntryPage;
		R3Mem::get().MmiFlushTLB(Pending);
		memcpy(((PUCHAR)Pending) + offset, Dst, Lenth);
	}
	else {
		ULONG64 FirstReadPage = StartPhysicalAddressPage;
		ULONG FirstReadOffset = StartPhysicalAddress & 0x0000000000000FFF;
		ULONG FirstReadSize = PAGE_SIZE - FirstReadOffset;

		*Pending_Pte = FirstReadPage | MmiEntryFlag_EntryPage;
		R3Mem::get().MmiFlushTLB(Pending);
		memcpy(((PUCHAR)Pending) + FirstReadOffset, Dst, FirstReadSize);

		ULONG64 EndReadPage = EndPhysicalAddressPage;
		ULONG EndReadSize = (EndPhysicalAddress & 0x0000000000000FFF) + 1;
		ULONG EndReadDstOffset = (ThroughPages - 1) * PAGE_SIZE + FirstReadSize;

		*Pending_Pte = EndReadPage | MmiEntryFlag_EntryPage;
		R3Mem::get().MmiFlushTLB(Pending);
		memcpy(Pending, ((PUCHAR)Dst) + EndReadDstOffset, EndReadSize);

		ULONG FullPageNum = ThroughPages - 1;
		if (FullPageNum) {
			for (ULONG i = 0; i < FullPageNum; ++i) {
				ULONG64 FullPageAddress = FirstReadPage + PAGE_SIZE + i * PAGE_SIZE;
				PUCHAR pDst = (PUCHAR)Dst + FirstReadSize + (i * PAGE_SIZE);
				*Pending_Pte = FullPageAddress | MmiEntryFlag_EntryPage;
				R3Mem::get().MmiFlushTLB(Pending);
				memcpy(Pending, pDst, PAGE_SIZE);
			}
		}
	}
	Draw::get().ReleasePendingPte(pd);

	if (old_irql < 2)
		AsmWriteCr8(old_irql);
	return TRUE;
}

BOOLEAN Utils::MemCachedReadMemory(ULONG64 address, PVOID buffer, ULONG64 size, ULONG64* CacheVa, PVOID Cache)
{
	for (int i = 0; i < size; i++) {
		ULONG64 read_va = address + i;
		ULONG64 cur_cache = read_va & 0xFFFFFFFFFFFFF000;
		if (*CacheVa != cur_cache) {
			if (!this->MmiReadVirtualAddressSafe(cur_cache, Cache, 0x1000))
				return false;
			*CacheVa = cur_cache;
		}
		*(UCHAR*)((PUCHAR)buffer + i) = this->MemCachedReadByte(read_va, Cache);
	}
	return true;
}

UCHAR Utils::MemCachedReadByte(ULONG64 va, PVOID Cache)
{
	return *((PUCHAR)Cache + (va & 0xFFF));
}

LPCWSTR Utils::GetSuffixFileName(LPCWSTR a)
{
	LPCWSTR resu = a;
	int len = wcslen(a);
	for (int i = 0; i < len; i++) {
		if (a[i] == L'\\' || a[i] == L'/') {
			resu = &a[i + 1];
		}
	}
	return resu;
}

bool Utils::IsVaildAddr(UINT64 StartAddress)
{
#ifdef AMD64
	UINT_PTR toppart = (StartAddress >> 47);
	if (toppart & 1)
	{
		if (toppart != 0x1ffff)
			return FALSE;
	}
	else
	{
		if (toppart != 0)
			return FALSE;
	}
#endif
	{
#ifdef AMD64
		UINT_PTR kernelbase = 0x7fffffffffffffffULL;

		if (StartAddress < kernelbase)
			return TRUE;
		else
		{
			PHYSICAL_ADDRESS physical{};
			physical.QuadPart = 0;
			physical = ((pMmGetPhysicalAddress)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmGetPhysicalAddress, Gloable::get().Gloablepub))((PVOID)StartAddress);
			return (physical.QuadPart != 0);
		}
#endif
	}
}

void Utils::AttachProcess(uintptr_t CR3, uintptr_t Process, uintptr_t* OldCR3, uintptr_t* OldProcess)
{
	auto CurrentThread = __readgsqword(0x188);
	auto ApcState = *(uintptr_t*)(CurrentThread + 0x98);

	auto __OldProcess = *(uintptr_t*)(ApcState + 0x20);
	auto __OldCR3 = __readcr3();

	*(uintptr_t*)(ApcState + 0x20) = Process;

	__writecr3(CR3);

	if (OldCR3) *OldCR3 = __OldCR3;
	if (OldProcess) *OldProcess = __OldProcess;

	int Count = 0;
	while (true)
	{
		CurrentThread = __readgsqword(0x188);
		ApcState = *(uintptr_t*)(CurrentThread + 0x98);
		if (Count > 5 && __readcr3() == CR3 && *(uintptr_t*)(ApcState + 0x20) == Process) break;
		if (Count >= 255) break;
		Count++;
	}
}

void Utils::AttackProcess2(ULONG64 newcr3, MY_ATTACH_OBJ* obj)
{
	_disable();
	obj->cr4 = __readcr4();
	__writecr4(obj->cr4 & (~0x800080L));
	obj->cr0 = __readcr0();
	__writecr0(obj->cr0 & (~0x10000L));
	obj->cr3 = __readcr3();
	__writecr3(newcr3);
}

void Utils::DeatchProcess2(MY_ATTACH_OBJ* obj)
{
	__writecr3(obj->cr3);
	__writecr0(obj->cr0);
	__writecr4(obj->cr4);
	obj->cr3 = 0;
	obj->cr0 = 0;
	obj->cr4 = 0;
	_enable();
}

PVOID Utils::MdlMapRing0ToRing3(PVOID Address, ULONG Size)
{
	PVOID R3Address = 0;
	if (Address == NULL) {
		return 0;
	}
	memset(Address, 0, Size);

	PMDL MD = ((pIoAllocateMdl)RsaImport::get().Decrypt64(Gloable::get().enc_fn_IoAllocateMdl, Gloable::get().Gloablepub))(Address, Size, FALSE, FALSE, NULL);
	if (MD == NULL) {
		return 0;
	}
	((pMmBuildMdlForNonPagedPool)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmBuildMdlForNonPagedPool, Gloable::get().Gloablepub))(MD);
	R3Address = ((pMmMapLockedPagesSpecifyCache)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmMapLockedPagesSpecifyCache, Gloable::get().Gloablepub))(MD, UserMode, MmCached, NULL, FALSE, NormalPagePriority);
	return R3Address;
}

PVOID Utils::AllocMdlMemory(ULONG64 Size, ULONG Protect)
{
	PMDL Mdl{};
	PVOID UserVAToReturn{};
	PHYSICAL_ADDRESS LowAddress{};
	PHYSICAL_ADDRESS HighAddress{};
	SIZE_T TotalBytes;

	LowAddress.QuadPart = 0;
	HighAddress.QuadPart = -1;
	TotalBytes = Size;
	if (!((pMmAllocatePagesForMdlEx)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmAllocatePagesForMdlEx, Gloable::get().Gloablepub)))
	{
		auto faild_str = Encrypt("fn_MmAllocatePagesForMdlEx is not find");
		MYLOG(faild_str, true);
		return 0;
	}

	Mdl = ((pMmAllocatePagesForMdlEx)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmAllocatePagesForMdlEx, Gloable::get().Gloablepub))
	(LowAddress,
	HighAddress,
	LowAddress,
	TotalBytes,
	MmCached,
	MM_ALLOCATE_NO_WAIT);
	if (!Mdl)
	{
		auto faild_str = Encrypt("Mdl is zero");
		MYLOG(faild_str, true);
		return 0;
	}
	PVOID Address = this->MyMmGetSystemAddressForMdlSafe(Mdl, NormalPagePriority);
	if (Address != 0) {

		NTSTATUS Status = ((pMmProtectMdlSystemAddress)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmProtectMdlSystemAddress, Gloable::get().Gloablepub))(Mdl, Protect);
		if (!NT_SUCCESS(Status))
		{
			auto faild_str = Encrypt("fn_MmProtectMdlSystemAddress Unsuccessful");
			MYLOG(faild_str, true);
			Address = NULL;
		}
	}
	return Address;
}

bool Utils::PageToExecutable(PVOID pAddress, ULONG64 PTE)
{
	ULONG64* curItem;
	ULONG64 ulAddress = (ULONG64)pAddress;
	ULONG64 STA{};
	ulAddress = (ULONG64)pAddress;
	ulAddress = (ulAddress >> 12) << 3;
	ulAddress = ulAddress & 0x7FFFFFFFF8;
	curItem = (ULONG64*)(PTE + ulAddress);
	if (R0Mem::get().MiAddrIsValid((ULONG64)curItem)) {
		ULONG64 itemTmp = *(ULONG64*)curItem;
		*(ULONG64*)curItem &= ~0x8000000000000000;
		return TRUE;
	}
	return FALSE;
}

VOID Utils::ModifyPTEToExecutable(PVOID Addres, SIZE_T Sizs)
{
	ULONG64 Ptebase = RW::get().GetPTEBase();
	if (Addres != 0) {
		bool CG = TRUE;
		ULONG64 Star = (ULONG64)Addres & ~0xfff;
		ULONG64 End = ((ULONG64)Addres + Sizs) & ~0xfff;
		while (Star <= End) {
			if (this->PageToExecutable((PVOID)Star, Ptebase) == FALSE) {
				Addres = 0;
				CG = FALSE;
				break;
			}
			Star += 0x1000;
		}
	}
}

PVOID Utils::AllocRing3MdlMemory(ULONG sSIZE)
{
	PVOID ADD = this->AllocMdlMemory(sSIZE, PAGE_EXECUTE_READWRITE);
	if (ADD != 0) {
		ADD = this->MdlMapRing0ToRing3(ADD, sSIZE);
		this->ModifyPTEToExecutable(ADD, sSIZE);
		return ADD;
	}
	return NULL;
}

PVOID Utils::MyMmGetSystemAddressForMdlSafe(PMDL Mdl, ULONG Priority)
{
	if (Mdl->MdlFlags & (MDL_MAPPED_TO_SYSTEM_VA | MDL_SOURCE_IS_NONPAGED_POOL)) {
		return Mdl->MappedSystemVa;
	}
	else {
		return ((pMmMapLockedPagesSpecifyCache)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmMapLockedPagesSpecifyCache, Gloable::get().Gloablepub))(Mdl, KernelMode, MmCached,
			NULL, FALSE, Priority);
	}
}

INT64 Utils::FindSignatureCode_nocheck(PVOID Memory, UINT64 MemoryLenth, LPCSTR SignatureCode, UINT64 Pos)
{
	Memory = (PVOID)((PUCHAR)Memory + Pos);
	int result = sd::sd_search((const unsigned char*)Memory, MemoryLenth, SignatureCode);
	return result;
}

ULONG64 Utils::GetSystemTime()
{
	ULONG64 addr = 0;
	auto time_str = Encrypt("\x14\x00\x00\x00\x80\xF7\xFF\xFF");
	memcpy(&addr, (time_str), 8);
	return *(ULONG64*)addr;
}

PVOID64 Utils::GetUserModeModuleBaseX64WImpl1(LPCWSTR ModuleName)
{
	int mod_cnt = 0;
	PMYPEB peb = (PMYPEB)((pPsGetProcessPeb)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsGetProcessPeb, Gloable::get().Gloablepub))((ULONG64)PsGetCurrentProcess());
	if (peb && R3Mem::get().MmiGetPhysicalAddress(peb)) {
		PPEB_LDR_DATA ldr = (PPEB_LDR_DATA)mem::r<ULONG_PTR>(&peb->Ldr);
		if (!R3Mem::get().MmiGetPhysicalAddress(ldr))return 0;
		PLIST_ENTRY first = &ldr->InLoadOrderModuleList;
		PLIST_ENTRY query = (PLIST_ENTRY)mem::r<ULONG_PTR>(&first->Blink);
		if (!R3Mem::get().MmiGetPhysicalAddress(query))return 0;

		while (first != query) {
			if (!R3Mem::get().MmiGetPhysicalAddress(query) || !R3Mem::get().MmiGetPhysicalAddress(((PUCHAR)query + sizeof(LDR_DATA_TABLE_ENTRY) - 1)))return 0;
			PLDR_DATA_TABLE_ENTRY data = (PLDR_DATA_TABLE_ENTRY)query;

			PUNICODE_STRING Name = &data->BaseDllName;
			if (Name && R3Mem::get().MmiGetPhysicalAddress(Name)) {
				PVOID NameBuffer = (PVOID)mem::r<ULONG_PTR>(&Name->Buffer);
				USHORT NameLength = mem::r<USHORT>(&Name->Length);

				if (NameBuffer && R3Mem::get().MmiGetPhysicalAddress(NameBuffer) && NameLength && R3Mem::get().MmiGetPhysicalAddress((NameLength + ((PUCHAR)NameBuffer) - 1))) {
					WCHAR wName[80];
					memset(wName, 0, sizeof(wName));
					DWORD ReadLen = NameLength;
					if (ReadLen > 158)
						ReadLen = 158;
					if (this->MmiReadVirtualAddressSafe((DWORD64)NameBuffer, wName, ReadLen)) {
						if (!_wcsicmp(wName, ModuleName)) {
							return (PVOID)mem::r<ULONG_PTR>(&data->DllBase);
						}
					}
				}
			}
			else {
				return 0;
			}
			mod_cnt++;
			query = (PLIST_ENTRY)mem::r<ULONG_PTR>(&query->Blink);
		}
	}
	return 0;
}

PVOID Utils::GetUserModeModuleBaseX64WImpl2(LPCWSTR ModuleName)
{
	int mod_cnt = 0;
	PMYPEB peb = (PMYPEB)((pPsGetProcessPeb)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsGetProcessPeb, Gloable::get().Gloablepub))((ULONG64)PsGetCurrentProcess());
	if (peb && R3Mem::get().MmiGetPhysicalAddress(peb)) {

		PPEB_LDR_DATA ldr = (PPEB_LDR_DATA)mem::r<ULONG_PTR>(&peb->Ldr);
		if (!R3Mem::get().MmiGetPhysicalAddress(ldr))return 0;
		PLIST_ENTRY first = &ldr->InLoadOrderModuleList;
		PLIST_ENTRY query = (PLIST_ENTRY)mem::r<ULONG_PTR>(&first->Blink);
		if (!R3Mem::get().MmiGetPhysicalAddress(query))return 0;

		while (first != query) {
			if (!R3Mem::get().MmiGetPhysicalAddress(query) || !R3Mem::get().MmiGetPhysicalAddress(((PUCHAR)query + sizeof(LDR_DATA_TABLE_ENTRY) - 1)))return 0;
			PLDR_DATA_TABLE_ENTRY data = (PLDR_DATA_TABLE_ENTRY)query;

			PUNICODE_STRING Name = &data->FullDllName;
			if (Name && R3Mem::get().MmiGetPhysicalAddress(Name)) {
				PVOID NameBuffer = (PVOID)mem::r<ULONG_PTR>(&Name->Buffer);
				USHORT NameLength = mem::r<USHORT>(&Name->Length);

				if (NameBuffer && R3Mem::get().MmiGetPhysicalAddress(NameBuffer) && NameLength && R3Mem::get().MmiGetPhysicalAddress((NameLength + ((PUCHAR)NameBuffer) - 1))) {
					WCHAR wName[80];
					memset(wName, 0, sizeof(wName));
					DWORD ReadLen = NameLength;
					if (ReadLen > 158)
						ReadLen = 158;
					if (this->MmiReadVirtualAddressSafe((DWORD64)NameBuffer, wName, ReadLen)) {
						LPCWSTR sufMooduleName = this->GetSuffixFileName(wName);
						if (!_wcsicmp(sufMooduleName, ModuleName)) {
							return (PVOID)mem::r<ULONG_PTR>(&data->DllBase);
						}
					}
				}
			}
			else {
				return 0;
			}
			mod_cnt++;
			query = (PLIST_ENTRY)mem::r<ULONG_PTR>(&query->Blink);
		}
	}
	return 0;
}

void Utils::EncryptTextCodePro()
{



}

auto Utils::kalloc(ULONG_PTR cr3, HANDLE PID, size_t size, bool VadHideFlags ,bool MdlFlags)->PVOID
{
	auto alloc_size = size;
	void* alloc_addr = 0;
	PEPROCESS process{};
	MY_ATTACH_OBJ Obj{};
	uintptr_t OProcess{}, OCR3{};

	process = RW::get().LookupProcess(PID);
	if (!process) { return 0; }

	Utils::get().AttackProcess2(cr3, &Obj);

	if (MdlFlags)
	{
		alloc_addr = this->AllocRing3MdlMemory(alloc_size);
		if (!alloc_addr)
		{
			auto print_str1 = Encrypt("failed to alloc memory by Mdl!");
			MYLOG(print_str1, true);
			Utils::get().DeatchProcess2(&Obj);
			auto print_str2 = Encrypt("unhaved attach process");
			MYLOG(print_str2, false);
			return 0;
		}
	}
	else
	{
		if (!NT_SUCCESS(((pZwAllocateVirtualMemory)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwAllocateVirtualMemory, Gloable::get().Gloablepub))(NtCurrentProcess(), &alloc_addr, 0, &alloc_size, MEM_COMMIT, PAGE_EXECUTE_READWRITE)))
		{
			auto print_str3 = Encrypt("failed to alloc memory!");
			MYLOG(print_str3, true);
			Utils::get().DeatchProcess2(&Obj);
			auto print_str4 = Encrypt("unhaved attach process");
			MYLOG(print_str4, false);
			return 0;
		}
	}

	memset(alloc_addr, 0, size);

	Utils::get().DeatchProcess2(&Obj);

	if (VadHideFlags)
	{
		for (size_t index = 0; index < alloc_size; index += PAGE_SIZE)
		{
		}

		VAD _Vad;
		_Vad.HideVad((ULONG)PID, alloc_addr, VadHideFlags);
	}

	return alloc_addr;
}

PVOID Utils::R3alloc(ULONG_PTR cr3, HANDLE PID, SIZE_T size)
{
	auto alloc_size = size;
	void* alloc_addr = 0;
	PEPROCESS process{}, Current{};
	MY_ATTACH_OBJ Obj{};

	if (!NT_SUCCESS(((pPsLookupProcessByProcessId)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsLookupProcessByProcessId, Gloable::get().Gloablepub))(PID, &process)))
	{
		auto print_str5 = Encrypt("err pid!");
		MYLOG(print_str5, true);
		return 0;
	}
	else
	{
	}

	Utils::get().AttackProcess2(cr3, &Obj);

	alloc_addr = (PVOID)R3Mem::get().AllocR3Mem(alloc_size);

	if (!alloc_addr)
	{
		Utils::get().DeatchProcess2(&Obj);
		((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub))(process);
		return alloc_addr;
	}

	for (size_t index = 0; index < alloc_size; index += PAGE_SIZE)
	{
	}

	Utils::get().DeatchProcess2(&Obj);
	((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub))(process);
	return alloc_addr;
}

auto Utils::kfree(ULONG_PTR cr3, HANDLE PID, ULONG64 address) -> VOID
{
	SIZE_T Length{};
	PEPROCESS process{};
	uintptr_t OProcess{}, OCR3{};
	MY_ATTACH_OBJ Obj{};

	if (!NT_SUCCESS(((pPsLookupProcessByProcessId)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsLookupProcessByProcessId, Gloable::get().Gloablepub))(PID, &process)))
	{
		auto print_str5 = Encrypt("err pid!");
		MYLOG(print_str5, true);
		return;
	}

	Utils::get().AttackProcess2(cr3, &Obj);

	if (!NT_SUCCESS(((pZwFreeVirtualMemory)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwFreeVirtualMemory, Gloable::get().Gloablepub))(NtCurrentProcess(), (PVOID*)&address, &Length, MEM_RELEASE)))
	{
		auto print_str6 = Encrypt("free memory error!");
		MYLOG(print_str6, true);
		((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub))(process);
	}
	else
	{
		((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub))(process);
	}

	Utils::get().DeatchProcess2(&Obj);
}

PVOID Utils::GetModuleExport(IN PVOID pBase, IN PCCHAR name_ord)
{
	PIMAGE_DOS_HEADER pDosHdr = (PIMAGE_DOS_HEADER)pBase;
	PIMAGE_NT_HEADERS32 pNtHdr32 = NULL;
	PIMAGE_NT_HEADERS64 pNtHdr64 = NULL;
	PIMAGE_EXPORT_DIRECTORY pExport = NULL;
	ULONG expSize = 0;
	ULONG_PTR pAddress = 0;
	PUSHORT pAddressOfOrds;
	PULONG  pAddressOfNames;
	PULONG  pAddressOfFuncs;
	ULONG i;

	if (pBase == NULL)
	{
		auto print_str7 = Encrypt("failed to get KernelBase!");
		MYLOG(print_str7, true);
		return NULL;
	}
	if (pDosHdr->e_magic != IMAGE_DOS_SIGNATURE)
	{
		auto print_str8 = Encrypt("failed to get PEhead!");
		MYLOG(print_str8, true);
		return NULL;
	}

	pNtHdr32 = (PIMAGE_NT_HEADERS32)((PUCHAR)pBase + pDosHdr->e_lfanew);
	pNtHdr64 = (PIMAGE_NT_HEADERS64)((PUCHAR)pBase + pDosHdr->e_lfanew);

	if (pNtHdr32->Signature != IMAGE_NT_SIGNATURE)
	{
		auto print_str9 = Encrypt("failed to get PE64!");
		MYLOG(print_str9, true);
		return NULL;
	}
	if (pNtHdr32->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
	{
		pExport = (PIMAGE_EXPORT_DIRECTORY)(pNtHdr64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress + (ULONG_PTR)pBase);
		expSize = pNtHdr64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
	}
	else
	{
		pExport = (PIMAGE_EXPORT_DIRECTORY)(pNtHdr32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress + (ULONG_PTR)pBase);
		expSize = pNtHdr32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
	}
	pAddressOfOrds = (PUSHORT)(pExport->AddressOfNameOrdinals + (ULONG_PTR)pBase);
	pAddressOfNames = (PULONG)(pExport->AddressOfNames + (ULONG_PTR)pBase);
	pAddressOfFuncs = (PULONG)(pExport->AddressOfFunctions + (ULONG_PTR)pBase);

	for (i = 0; i < pExport->NumberOfFunctions; ++i)
	{
		USHORT OrdIndex = 0xFFFF;
		PCHAR  pName = NULL;

		if ((ULONG_PTR)name_ord <= 0xFFFF)
		{
			OrdIndex = (USHORT)i;
		}
		else if ((ULONG_PTR)name_ord > 0xFFFF && i < pExport->NumberOfNames)
		{
			pName = (PCHAR)(pAddressOfNames[i] + (ULONG_PTR)pBase);
			OrdIndex = pAddressOfOrds[i];
		}
		else return NULL;
		if (((ULONG_PTR)name_ord <= 0xFFFF && (USHORT)((ULONG_PTR)name_ord) == OrdIndex + pExport->Base) ||
			((ULONG_PTR)name_ord > 0xFFFF && strcmp(pName, name_ord) == 0))
		{
			pAddress = pAddressOfFuncs[OrdIndex] + (ULONG_PTR)pBase;
			if (pAddress >= (ULONG_PTR)pExport && pAddress <= (ULONG_PTR)pExport + expSize) return NULL;
			break;
		}
	}
	return (PVOID)pAddress;
}

PVOID Utils::ResolveRelativeAddress(PVOID Instruction, ULONG OffsetOffset, ULONG InstructionSize)
{
	ULONG_PTR Instr = (ULONG_PTR)Instruction;
	LONG RipOffset = *(PLONG)(Instr + OffsetOffset);
	PVOID ResolvedAddr = (PVOID)(Instr + InstructionSize + RipOffset);
	return ResolvedAddr;
}

UCHAR Utils::charToHex(UCHAR* ch)
{
	unsigned char temps[2] = { 0 };
	for (int i = 0; i < 2; i++)
	{
		if (ch[i] >= '0' && ch[i] <= '9')
		{
			temps[i] = (ch[i] - '0');
		}
		else if (ch[i] >= 'A' && ch[i] <= 'F')
		{
			temps[i] = (ch[i] - 'A') + 0xA;
		}
		else if (ch[i] >= 'a' && ch[i] <= 'f')
		{
			temps[i] = (ch[i] - 'a') + 0xA;
		}
	}
	return ((temps[0] << 4) & 0xf0) | (temps[1] & 0xf);
}

void Utils::initFindCodeStruct(PFindCode findCode, PCHAR code, ULONG_PTR offset, ULONG_PTR lastAddrOffset)
{
	memset(findCode, 0, sizeof(FindCode));
	findCode->lastAddressOffset = lastAddrOffset;
	findCode->offset = offset;
	PCHAR pTemp = code;
	ULONG_PTR i = 0;
	for (i = 0; *pTemp != '\0'; i++)
	{
		if (*pTemp == '*' || *pTemp == '?')
		{
			findCode->code[i] = *pTemp;
			pTemp++;
			continue;
		}
		findCode->code[i] = this->charToHex((UCHAR*)pTemp);
		pTemp += 2;
	}
	findCode->len = i;
}

ULONG_PTR Utils::findAddressByCode(ULONG_PTR beginAddr, ULONG_PTR endAddr, PFindCode  findCode, ULONG numbers)
{
	ULONG64 j = 0;
	LARGE_INTEGER rtna{};

	for (ULONG_PTR i = beginAddr; i <= endAddr; i++)
	{
		if (!this->IsVaildAddr((ULONG_PTR)i))
		{
			i = i & (~0xfff) + PAGE_SIZE - 1;
			continue;
		}
		for (j = 0; j < numbers; j++)
		{
			FindCode  fc = findCode[j];
			ULONG_PTR tempAddress = i;
			UCHAR* code = (UCHAR*)(tempAddress + fc.offset);
			BOOLEAN isFlags = FALSE;
			for (ULONG_PTR k = 0; k < fc.len; k++)
			{
				if (!this->IsVaildAddr((ULONG_PTR)(code + k)))
				{
					isFlags = TRUE;
					break;
				}
				if (fc.code[k] == '*' || fc.code[k] == '?') continue;
				if (code[k] != fc.code[k])
				{
					isFlags = TRUE;
					break;
				}
			}
			if (isFlags) break;
		}

		if (j == numbers)
		{
			rtna.QuadPart = i;
			rtna.LowPart += findCode[0].lastAddressOffset;
			break;
		}
	}
	return rtna.QuadPart;
}

char* Utils::CharToUper(const char* wstr, BOOLEAN isAllocateMemory)
{
	char* ret = NULL;
	if (isAllocateMemory)
	{
		SIZE_T len = strlen(wstr) + 2;
		ret = (char*)((pExAllocatePool)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePool, Gloable::get().Gloablepub))(PagedPool, len);
		memset(ret, 0, len);
		memcpy(ret, wstr, len - 2);
	}
	else
	{
		ret = (char*)wstr;
	}
	_strupr(ret);
	return ret;
}

ULONG_PTR Utils::QuerySysModule(const char* MoudleName, _Out_opt_ ULONG_PTR* module)
{
	RTL_PROCESS_MODULES info{};
	ULONG retPro = NULL;
	ULONG_PTR moduleSize = 0;

	NTSTATUS ststas = ((pZwQuerySystemInformation)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwQuerySystemInformation, Gloable::get().Gloablepub))(SystemModuleInformation, &info, sizeof(info), &retPro);
	char* moduleUper = this->CharToUper(MoudleName, TRUE);

	if (ststas == STATUS_INFO_LENGTH_MISMATCH)
	{
		ULONG len = retPro + sizeof(RTL_PROCESS_MODULES);
		PRTL_PROCESS_MODULES mem = (PRTL_PROCESS_MODULES)((pExAllocatePool)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePool, Gloable::get().Gloablepub))(PagedPool, len);
		memset(mem, 0, len);
		ststas = ((pZwQuerySystemInformation)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwQuerySystemInformation, Gloable::get().Gloablepub))(SystemModuleInformation, mem, len, &retPro);
		if (!NT_SUCCESS(ststas))
		{
			((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(moduleUper, 0);
			((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(mem, 0);
			return 0;
		}
		auto TargetModule_1 = Encrypt("ntkrnlpa.exe");
		auto TargetModule_2 = Encrypt("ntoskrnl.exe");
		if (strstr(MoudleName, TargetModule_1) || strstr(MoudleName, TargetModule_2))
		{
			PRTL_PROCESS_MODULE_INFORMATION ModuleInfo = &(mem->Modules[0]);
			*module = (ULONG_PTR)ModuleInfo->ImageBase;
			moduleSize = ModuleInfo->ImageSize;
		}
		else
		{
			for (ULONG i = 0; i < mem->NumberOfModules; i++)
			{
				PRTL_PROCESS_MODULE_INFORMATION processModule = &mem->Modules[i];
				this->CharToUper((char*)processModule->FullPathName, FALSE);
				if (strstr((const char*)processModule->FullPathName, moduleUper))
				{
					if (module) *module = (ULONG_PTR)processModule->ImageBase;
					moduleSize = processModule->ImageSize;
					break;
				}

			}
		}
		((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(mem, 0);
	}
	((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(moduleUper, 0);
	return moduleSize;
}

__int16 Utils::Kernel_GetAsyncKeyState(unsigned int a1)
{
	KAPC_STATE apc{};
	short state{};

	((pKeStackAttachProcess)RsaImport::get().Decrypt64(Gloable::get().enc_fn_KeStackAttachProcess, Gloable::get().Gloablepub))((PRKPROCESS)RW::get().GetwinlogonEP(), &apc);

	state = Gloable::get().fn_GetAsyncKeyState(a1);

	((pKeUnstackDetachProcess)RsaImport::get().Decrypt64(Gloable::get().enc_fn_KeUnstackDetachProcess, Gloable::get().Gloablepub))(&apc);

	return state;
}

ULONG_PTR Utils::searchOtherCode(ULONG_PTR startAdd, ULONG_PTR endAddr, const char* code, int offset)
{
	FindCode fs[1]{};
	this->initFindCodeStruct(&fs[0], (PCHAR)code, 0, offset);
	ULONG_PTR func = this->findAddressByCode(startAdd, endAddr, fs, 1);
	return func;
}

ULONG_PTR Utils::searchNtCode(const char* code, int offset)
{
	FindCode fs[1]{};
	this->initFindCodeStruct(&fs[0], (PCHAR)code, 0, offset);
	SIZE_T moduleBase = 0;
	auto TargetModule_2 = Encrypt("ntoskrnl.exe");
	ULONG_PTR size = this->QuerySysModule(TargetModule_2, &moduleBase);
	ULONG_PTR func = this->findAddressByCode(moduleBase, size + moduleBase, fs, 1);
	return func;
}

ULONG_PTR Utils::searchCode(const char* moduleName, const char* segmentName, const char* code, int offset)
{
	FindCode fs[1]{};
	this->initFindCodeStruct(&fs[0], (PCHAR)code, 0, offset);
	SIZE_T moduleBase = 0;
	ULONG_PTR size = this->QuerySysModule(moduleName, &moduleBase);
	if (!moduleBase)
	{
		return 0;
	}
	PIMAGE_DOS_HEADER pDos = (PIMAGE_DOS_HEADER)moduleBase;
	PIMAGE_NT_HEADERS pNts = (PIMAGE_NT_HEADERS)((PUCHAR)moduleBase + pDos->e_lfanew);
	PIMAGE_SECTION_HEADER pSection = IMAGE_FIRST_SECTION(pNts);
	PIMAGE_SECTION_HEADER pTemp = NULL;
	for (int i = 0; i < pNts->FileHeader.NumberOfSections; i++)
	{
		char bufName[9] = { 0 };
		memcpy(bufName, pSection->Name, 8);
		if (_stricmp(bufName, segmentName) == 0)
		{
			pTemp = pSection;
			break;
		}
		pSection++;
	}
	if (pTemp)
	{
		moduleBase = pSection->VirtualAddress + moduleBase;
		size = pSection->SizeOfRawData;
	}
	PVOID mem = ((pExAllocatePool)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePool, Gloable::get().Gloablepub))(NonPagedPool, size);
	SIZE_T retSize = 0;
	Gloable::get().fn_MmCopyVirtualMemory(IoGetCurrentProcess(), (const void*)moduleBase, IoGetCurrentProcess(), mem, size, KernelMode, &retSize);
	ULONG_PTR func = this->findAddressByCode(moduleBase, size + moduleBase, fs, 1);
	((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(mem, 0);
	return func;
}

ULONG_PTR Utils::searchCode(ULONG64 StartAddress, SIZE_T size, const char* segmentName, const char* code, int offset)
{
	FindCode fs[1]{};
	this->initFindCodeStruct(&fs[0], (PCHAR)code, 0, offset);
	SIZE_T moduleBase = StartAddress;
	if (!moduleBase) { return 0; }
	PIMAGE_DOS_HEADER pDos = (PIMAGE_DOS_HEADER)moduleBase;
	PIMAGE_NT_HEADERS pNts = (PIMAGE_NT_HEADERS)((PUCHAR)moduleBase + pDos->e_lfanew);
	PIMAGE_SECTION_HEADER pSection = IMAGE_FIRST_SECTION(pNts);
	PIMAGE_SECTION_HEADER pTemp = NULL;
	for (int i = 0; i < pNts->FileHeader.NumberOfSections; i++)
	{
		char bufName[9] = { 0 };
		memcpy(bufName, pSection->Name, 8);
		if (_stricmp(bufName, segmentName) == 0)
		{
			pTemp = pSection;
			break;
		}
		pSection++;
	}
	if (pTemp)
	{
		moduleBase = pSection->VirtualAddress + moduleBase;
		size = pSection->SizeOfRawData;
	}
	PVOID mem = ((pExAllocatePool)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePool, Gloable::get().Gloablepub))(NonPagedPool, size);
	SIZE_T retSize = 0;
	Gloable::get().fn_MmCopyVirtualMemory(IoGetCurrentProcess(), (const void*)moduleBase, IoGetCurrentProcess(), mem, size, KernelMode, &retSize);
	ULONG_PTR func = this->findAddressByCode(moduleBase, size + moduleBase, fs, 1);
	((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(mem, 0);
	return func;
}

wchar_t* Utils::random_wstring(wchar_t* str, size_t size)
{
	if (str)
	{
		ULONG64 time = 0;
		KeQuerySystemTime(&time);
		ULONG seed = (ULONG)time;
		auto str_random = Encrypt(L"123456789ZXCVBNMASDFGHJKLQWERTYUIOPzxcvbnmasdfghjklqwertyuiop");
		wchar_t maps[62]{};
		memcpy(maps, str_random, sizeof(str_random));

		if (size == 0) size = wcslen(str);
		for (size_t i = 0; i < size; i++) str[i] = maps[((pRtlRandomEx)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlRandomEx, Gloable::get().Gloablepub))(&seed) % 60];
	}

	return str;
}

PETHREAD Utils::GetMainThread(PEPROCESS Process)
{
	PETHREAD MainThread = NULL;
	LARGE_INTEGER EarliestCreateTime = { 0 };

	for (PETHREAD CurrentThread = ((pPsGetNextProcessThread)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsGetNextProcessThread, Gloable::get().Gloablepub))(Process, NULL);
		CurrentThread != NULL;
		CurrentThread = ((pPsGetNextProcessThread)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsGetNextProcessThread, Gloable::get().Gloablepub))(Process, CurrentThread))
	{
		if (MainThread == NULL || (*(PLARGE_INTEGER)((PUCHAR)CurrentThread + Gloable::get().Off_ETHREAD_CreateTime)).QuadPart < EarliestCreateTime.QuadPart)
		{
			MainThread = CurrentThread;
			EarliestCreateTime = (*(PLARGE_INTEGER)((PUCHAR)CurrentThread + Gloable::get().Off_ETHREAD_CreateTime));
		}
	}

	return MainThread;
}

NTSTATUS Utils::CharToWchar(
	_In_ const char* AnsiString,
	_Out_ wchar_t* WideString,
	_In_ size_t MaxWideCharLength
)
{
	size_t i{};

	if (!AnsiString || !WideString || MaxWideCharLength == 0)
		return STATUS_INVALID_PARAMETER;

	for (i = 0; i < MaxWideCharLength - 1 && AnsiString[i] != '\0'; ++i) {
		WideString[i] = (wchar_t)AnsiString[i];
	}

	WideString[i] = L'\0';

	return STATUS_SUCCESS;
}

void Utils::AnsiToUnicode(LPCSTR AnsiStr, LPWSTR UnicodeStrBuffer, ULONG MaxLenth)
{
	int len = strlen(AnsiStr);
	if (len > MaxLenth)len = MaxLenth;
	UnicodeStrBuffer[len] = 0;
	for (int i = 0; i < len; ++i) {
		UnicodeStrBuffer[i] = AnsiStr[i];
	}
	return;
}

void Utils::UnicodeToAnsi(LPCWSTR UnicodeStr, LPSTR AnsiStrBuffer, ULONG MaxLenth)
{
	int len = wcslen(UnicodeStr);
	if (len > MaxLenth)len = MaxLenth;

	AnsiStrBuffer[len] = 0;
	for (int i = 0; i < len; ++i) {
		AnsiStrBuffer[i] = UnicodeStr[i];
	}
	return;
}

NTSTATUS Utils::CharToWcharUsingRtl(
	_In_ const char* AnsiString,
	_Out_ wchar_t* WideString,
	_In_ size_t MaxWideCharLength
)
{
	ANSI_STRING ansiStr{};
	UNICODE_STRING unicodeStr{};
	NTSTATUS status{};

	((pRtlInitAnsiString)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlInitAnsiString, Gloable::get().Gloablepub))(&ansiStr, AnsiString);

	unicodeStr.Buffer = WideString;
	unicodeStr.Length = 0;
	unicodeStr.MaximumLength = (USHORT)(MaxWideCharLength * sizeof(wchar_t));


	status = ((pRtlAnsiStringToUnicodeString)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlAnsiStringToUnicodeString, Gloable::get().Gloablepub))(&unicodeStr, &ansiStr, FALSE);

	if (!NT_SUCCESS(status)) {
		return status;
	}

	if (unicodeStr.Length / sizeof(wchar_t) < MaxWideCharLength) {
		WideString[unicodeStr.Length / sizeof(wchar_t)] = L'\0';
	}

	return STATUS_SUCCESS;
}

void Utils::PhysicalReadInvaild(ULONG64 Cr3, ULONG64 BeginAddr, ULONG64 MemSize)
{
	ULONG64 MmPfnDataBase = *(ULONG64*)Gloable_1_GVar::get().GVar_pMmPfnDatabase;
	const auto num_pages = BYTES_TO_PAGES(MemSize);
	for (auto i = 0U; i < num_pages; ++i) {
		const auto current_page = PAGE_ALIGN(BeginAddr + (i * 0x1000));
		auto page_pde = RW::get().GetPde(Cr3, BeginAddr);
		page_pde &= ((~0xfull << 8) & 0xfffffffffull);
		if (!page_pde) { continue; }
		ULONG_PTR u4Flags = *(ULONG_PTR*)(MmPfnDataBase + ((ULONG64)page_pde >> 12) * 48 + Gloable::get().Off_pfn_u4);
		ULONG_PTR ClacNum = ~(1ull << 54);
		ULONG_PTR tempFlags = u4Flags & ClacNum;
		*(ULONG_PTR*)(MmPfnDataBase + ((ULONG64)page_pde >> 12) * 48 + Gloable::get().Off_pfn_u4) = tempFlags;
	}
}

NTSTATUS Utils::ConvertCharToWchar(const char* src, wchar_t* dest, size_t destSize)
{
	size_t charCount = strlen(src) + 1;
	if (charCount > destSize) {
		return STATUS_BUFFER_TOO_SMALL;
	}

	NTSTATUS status = ((pRtlMultiByteToUnicodeN)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlMultiByteToUnicodeN, Gloable::get().Gloablepub))(dest, destSize * sizeof(wchar_t), (PULONG) & charCount, src, charCount - 1);
	return status;
}

BOOLEAN Utils::ConvertAnsiToUnicode(IN CHAR* AnsiString, OUT UNICODE_STRING* UnicodeOutput)
{
	NTSTATUS status;
	ULONG unicodeLen = 0;


	status = ((pRtlMultiByteToUnicodeN)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlMultiByteToUnicodeN, Gloable::get().Gloablepub))(
		NULL,
		0,
		&unicodeLen,
		AnsiString,
		strlen(AnsiString)
	);
	if (!NT_SUCCESS(status) || unicodeLen == 0) {
		return FALSE;
	}

	WCHAR* buffer = (WCHAR*)((pExAllocatePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePoolWithTag, Gloable::get().Gloablepub))(NonPagedPool, unicodeLen + sizeof(WCHAR), 'Tag1');
	if (!buffer) {
		return FALSE;
	}

	ULONG bytesWritten;
	status = ((pRtlMultiByteToUnicodeN)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlMultiByteToUnicodeN, Gloable::get().Gloablepub))(
		buffer,
		unicodeLen,
		&bytesWritten,
		AnsiString,
		strlen(AnsiString)
	);
	if (!NT_SUCCESS(status)) {
		((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(buffer, 'Tag1');
		return FALSE;
	}

	buffer[bytesWritten / sizeof(WCHAR)] = L'\0';

	((pRtlInitUnicodeString)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlInitUnicodeString, Gloable::get().Gloablepub))(UnicodeOutput, buffer);
	return TRUE;
}

bool Utils::charCopytowchar(const char* ser, wchar_t* destbuffer, size_t Copysize)
{
	if (!Copysize) { Copysize = strlen(ser); }
	if (!Copysize) { return false; }

	if (!ser || !destbuffer) {
		return false;
	}

	for (size_t i = 0; i < Copysize; ++i) {
		destbuffer[i] = (wchar_t)ser[i];
	}

	return true;
}

NTSTATUS Utils::GetProcessImageDirectory(PEPROCESS Process, PUNICODE_STRING DirectoryPath)
{
	NTSTATUS status;
	PUNICODE_STRING fullPath = NULL;


	status = ((pPsGetAllocatedFullProcessImageName)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsGetAllocatedFullProcessImageName, Gloable::get().Gloablepub))((__int64)(Process), (__int64*)&fullPath);
	if (!NT_SUCCESS(status) || fullPath == NULL) {
		return status;
	}

	USHORT lastBackslashPos = 0;
	for (int i = fullPath->Length / sizeof(WCHAR) - 1; i >= 0; --i) {
		if (fullPath->Buffer[i] == L'\\') {
			lastBackslashPos = i;
			break;
		}
	}

	DirectoryPath->Length = DirectoryPath->MaximumLength = (lastBackslashPos + 1) * sizeof(WCHAR);
	DirectoryPath->Buffer = (PWCH)((pExAllocatePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePoolWithTag, Gloable::get().Gloablepub))(PagedPool, DirectoryPath->MaximumLength, 'DirT');
	if (!DirectoryPath->Buffer) {
		((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(fullPath->Buffer, 0);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	RtlCopyMemory(DirectoryPath->Buffer, fullPath->Buffer, DirectoryPath->Length);
	DirectoryPath->Buffer[lastBackslashPos + 1] = L'\0';

	((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(fullPath->Buffer, 0);
	return STATUS_SUCCESS;
}

NTSTATUS Utils::s_memcpy(void* destination, void* Source, int size)
{
	memcpy_safe destStr{};
	destStr.destination = destination;
	destStr.max_size = 0xFFFFFFFF;
	destStr.offset = 0;
	memset(destStr.pad, 0, sizeof(destStr.pad));
	destStr.seh_error_flag = 0;
	destStr.size_error_flag = 0;

	((pPiDqSerializationWrite)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PiDqSerializationWrite, Gloable::get().Gloablepub))(&destStr, Source, size);
	if (destStr.seh_error_flag || destStr.size_error_flag)
	{
		auto error_str = Encrypt("fn_PiDqSerializationWrite error");
		MYLOG(error_str, true);
		return STATUS_UNSUCCESSFUL;
	}

	return STATUS_SUCCESS;
}

ULONG Utils::dv_rand(ULONG min, ULONG max)
{
	ULONG t1 = __rdtsc();
	ULONG v = (((((t1 * (min ^ t1) + t1 * (max * min)) * 0x17) / 7) % (max - min + 1)) + min);
	return  v;
}

ULONG64 Utils::GetFuncLenth(PVOID FunctionAddress)
{
	ULONG64 CodeCount{};
	auto Print_str = Encrypt("CodeCount is to more");

	while (true)
	{
		if (*((UCHAR*)FunctionAddress + CodeCount) == 0xC3 && *((UCHAR*)FunctionAddress + CodeCount + 1) == 0xCC && *((UCHAR*)FunctionAddress + CodeCount + 2) == 0xCC) { break; }
		if (CodeCount > 0x10000) { MYLOG(Print_str, true); return 0; }
		CodeCount++;
	}

	return CodeCount + 1;
}

ULONG64 Utils::GetFuncLenthEx(PVOID FunctionAddress)
{
	ULONG64 CodeCount{};

	while (true)
	{
		if (*((UCHAR*)FunctionAddress + CodeCount) == 0xC3 && *((UCHAR*)FunctionAddress + CodeCount + 1) == 0xCC && *((UCHAR*)FunctionAddress + CodeCount + 2) == 0xCC)
		{
			while (true)
			{
				if (*((UCHAR*)FunctionAddress + CodeCount) != 0xC3 && *((UCHAR*)FunctionAddress + CodeCount) != 0xCC)
				{
					break;
				}
				CodeCount++;
			}
			break;
		}
		auto error_str = Encrypt("CodeCount is to more");
		if (CodeCount > 0x10000) { MYLOG(error_str, true); return 0; }
		CodeCount++;
	}

	return CodeCount;
}

VOID Utils::RandomText(char* text, const int length)
{
	if (!text){ return; }

	static const char alphanum[] =
		"0123456789"
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
		"abcdefghijklmnopqrstuvwxyz";

	auto seed = Gloable_HWID::get().fn_KeQueryTimeIncrement() * 0x975fff;

	for (auto n = 0; n < length; n++)
	{
		if ((n + 1) % 5 == 0)
		{
			text[n] = '_';
		}
		else
		{

			auto key = ((pRtlRandomEx)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlRandomEx, Gloable::get().Gloablepub))(&seed) % static_cast<int>(sizeof(alphanum) - 1);
			text[n] = alphanum[key];
		}
	}
}

bool Utils::charcpy(char* dest, char* source, const int len)
{
	if (!dest || !source || !len) { return false; }

	for (auto n = 0; n < len; n++)
	{
		dest[n] = source[n];
	}

	return true;
}

bool Utils::charcpy_Safe(char* dest, char* source, const int len)
{
	if (!dest || !source || !len) { return false; }

	if (!R0Mem::get().MiAddrIsValid((ULONG64)dest)) { return false; }
	if (!R0Mem::get().MiAddrIsValid((ULONG64)dest + len - 1)) { return false; }

	for (auto n = 0; n < len; n++)
	{
		dest[n] = source[n];
	}

	return true;
}

PVOID Utils::SafeCopy(PVOID src, ULONG size)
{
	PCHAR buffer = (PCHAR)((pExAllocatePool)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePool, Gloable::get().Gloablepub))(NonPagedPool, size);
	if (buffer) {
		MM_COPY_ADDRESS addr = { 0 };
		addr.VirtualAddress = src;

		SIZE_T read = 0;
		NTSTATUS status = ((pMmCopyMemory)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmCopyMemory, Gloable::get().Gloablepub))(buffer, addr, size, MM_COPY_MEMORY_VIRTUAL, &read);
		if (NT_SUCCESS(status) && read == size) {
			return buffer;
		}

		((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(buffer, 0);
	}
	else {
		auto error_str = Encrypt("! failed to allocate pool of size %d !");
		MYLOG(error_str, true, size);
	}

	return 0;
}

PWCHAR Utils::TrimGUID(PWCHAR guid, ULONG max)
{
	DWORD i = 0;
	PWCHAR start = guid;

	--max;
	for (; i < max && *start != L'{'; ++i, ++start);
	for (; i < max && guid[i++] != L'}';);

	guid[i] = 0;
	return start;
}

char* Utils::random_string(char* str, int size)
{
	if (size == 0) size = (int)strlen(str);
	if (size == 0) return 0;

	const int len = 63;
	const char char_maps[len] = "QWERTYUIOPASDFGHJKLZXCVBNMzxcvbnmasdfghjklqwertyuiop0123456789";

	unsigned long seed = Gloable_HWID::get().fn_KeQueryTimeIncrement();
	for (int i = 0; i < size; i++)
	{
		unsigned long index = ((pRtlRandomEx)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlRandomEx, Gloable::get().Gloablepub))(&seed) % len;
		str[i] = char_maps[index];
	}

	return str;
}

bool Utils::equal_Byte(char* Source, char* patten, int pattenLen)
{
	if (pattenLen == 0) { pattenLen = (int)strlen(patten); }
	if (pattenLen == 0) { return false; }

	for (size_t i = 0; i < pattenLen; i++)
	{
		if (Source[i] != patten[i]) { return false; }
	}
	return true;
}

NTSTATUS Utils::ReadKernelMemory(
	_In_ PVOID VirtualAddress,
	_Out_writes_bytes_(Size) PVOID Buffer,
	_In_ SIZE_T Size,
	_Out_opt_ PSIZE_T BytesRead
)
{
	NTSTATUS status = STATUS_SUCCESS;
	SIZE_T localBytesRead = 0;
	MM_COPY_ADDRESS sourceAddress = { 0 };

	if (!VirtualAddress || !Buffer || Size == 0){
		return STATUS_INVALID_PARAMETER;
	}

	sourceAddress.VirtualAddress = VirtualAddress;

	status = ((pMmCopyMemory)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmCopyMemory, Gloable::get().Gloablepub))(
		Buffer,
		sourceAddress,
		Size,
		MM_COPY_MEMORY_VIRTUAL,
		&localBytesRead
	);

	if (BytesRead){
		*BytesRead = localBytesRead;
	}

	if (NT_SUCCESS(status) && localBytesRead != Size){
		return STATUS_PARTIAL_COPY;
	}

	return status;
}

bool Utils::convertToEuiFormatCStr(const char* SerialNumber, int Len, char* Eui)
{
	if (!SerialNumber || !Eui || !Len) { return false; }
	Eui[0] = 0x65; Eui[1] = 0x75; Eui[2] = 0x69; Eui[3] = 0x2E;
	size_t j = 0;
	for (size_t i = 0; i < Len;)
	{
		if (j == Len) { break; }
		if (SerialNumber[j] == '_') {
			j += 1;
			continue;
		}
		Eui[0 + 4 + i] = SerialNumber[j];
		i += 1;
		j += 1;
	}
	return true;
}

ULONG64 Utils::ScanSection_Image(PVOID hImage, LPCSTR SectionName, LPCSTR Pattern)
{
	PIMAGE_NT_HEADERS pHdr{};
	PIMAGE_SECTION_HEADER pFirstSec{};
	PIMAGE_SECTION_HEADER pSec{};
	PUCHAR ntosBase{};
	PKSERVICE_TABLE_DESCRIPTOR SSDT{};

	ntosBase = (PUCHAR)hImage;

	if (!ntosBase) {
		return NULL;
	}

	IMAGE_DOS_HEADER* idh = (IMAGE_DOS_HEADER*)ntosBase;
	pHdr = (IMAGE_NT_HEADERS*)(ntosBase + idh->e_lfanew);
	pFirstSec = IMAGE_FIRST_SECTION(pHdr);
	for (pSec = pFirstSec; pSec < pFirstSec + pHdr->FileHeader.NumberOfSections; pSec++)
	{
		CHAR Name[9];
		RtlZeroMemory(&Name, 9);
		memcpy(Name, pSec->Name, 8);
		if (!strcmp(SectionName, Name))
		{
			PUCHAR pFound = NULL;
			INT64 pos = this->FindSignatureCode_nocheck(ntosBase + pSec->VirtualAddress, pSec->Misc.VirtualSize, Pattern, 0);
			if (pos != -1)
			{
				return (ULONG64)(pos + ntosBase + pSec->VirtualAddress);
			}

		}
	}
	return NULL;
}

PVOID Utils::KGetFunctionBegin(PVOID Module, PVOID pc)
{
	ULONG64 uPc = (ULONG64)pc;
	PUCHAR nt = (PUCHAR)Module;
	IMAGE_DOS_HEADER* idh = (IMAGE_DOS_HEADER*)nt;
	IMAGE_NT_HEADERS* inh = (IMAGE_NT_HEADERS*)(idh->e_lfanew + nt);
	if (inh->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress) {
		DWORD sz = inh->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
		IMAGE_RUNTIME_FUNCTION_ENTRY* pFun =
			(IMAGE_RUNTIME_FUNCTION_ENTRY*)(inh->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress + nt);
		for (int i = 0; i < sz / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY); i++) {
			ULONG64 Begin = pFun[i].BeginAddress + (ULONG64)nt;
			ULONG64 End = pFun[i].EndAddress + (ULONG64)nt;
			if (uPc >= Begin && uPc < End) {
				return (PVOID)Begin;
			}
		}
	}
}

PVOID Utils::KGetFunctionEnd(PVOID Module, PVOID pc)
{
	ULONG64 uPc = (ULONG64)pc;
	PUCHAR nt = (PUCHAR)Module;
	IMAGE_DOS_HEADER* idh = (IMAGE_DOS_HEADER*)nt;
	IMAGE_NT_HEADERS* inh = (IMAGE_NT_HEADERS*)(idh->e_lfanew + nt);
	if (inh->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress) {
		DWORD sz = inh->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
		IMAGE_RUNTIME_FUNCTION_ENTRY* pFun =
			(IMAGE_RUNTIME_FUNCTION_ENTRY*)(inh->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress + nt);
		for (int i = 0; i < sz / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY); i++) {
			ULONG64 Begin = pFun[i].BeginAddress + (ULONG64)nt;
			ULONG64 End = pFun[i].EndAddress + (ULONG64)nt;
			if (uPc >= Begin && uPc < End) {
				return (PVOID)End;
			}
		}
	}
}

PVOID Utils::KGetImportFunctionPtr(PVOID64 ModuleBase, LPCSTR ImportModule, LPCSTR ImportFunction)
{
	ULONG64 ModBase = (ULONG64)ModuleBase;
	IMAGE_DOS_HEADER* idh = (IMAGE_DOS_HEADER*)ModBase;
	IMAGE_NT_HEADERS* inh = (IMAGE_NT_HEADERS*)(idh->e_lfanew + ModBase);
	DWORD size = inh->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
	IMAGE_IMPORT_DESCRIPTOR* iid = (IMAGE_IMPORT_DESCRIPTOR*)(inh->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress + ModBase);

	for (DWORD i = 0; i < size / sizeof(IMAGE_IMPORT_DESCRIPTOR); i++) {
		if (iid[i].Name == NULL)break;
		PCSTR DName = (PCSTR)(iid[i].Name + ModBase);
		if (!_stricmp(DName, ImportModule)) {
			PDWORD64 FirstThunk = (PDWORD64)(iid[i].FirstThunk + ModBase);
			DWORD j = 0;
			DWORD64 Value;
			while (Value = FirstThunk[j]) {
				if (Value & 0x8000000000000000)continue;
				LPCSTR Name = (LPCSTR)((ULONG_PTR)ModuleBase + (ULONG_PTR)Value + 2);
				if (!_stricmp(Name, ImportFunction)) {
					return &FirstThunk[j];
				}
				++j;
			}
		}
	}
	return 0;
}

int Utils::HdeCalc(ULONG_PTR code_addr, int inst_sz)
{
	int result_len = 0;
	while (result_len < inst_sz) {
		hde64s hdes = { 0 };
		int len = hde64_disasm((const void*)code_addr, &hdes);
		result_len += len;
		code_addr += len;
	}
	return result_len;
}

void Utils::Sleep(LONG Millsecond)
{
	LARGE_INTEGER t{};
	t.QuadPart = Millsecond;
	t.QuadPart *= -10 * 1000;
	((pKeDelayExecutionThread)RsaImport::get().Decrypt64(Gloable::get().enc_fn_KeDelayExecutionThread, Gloable::get().Gloablepub))(KernelMode, FALSE, &t);
	return;
}

ULONG64 Utils::GetRealTime()
{
	return this->GetSystemTime() / (10 * 1000);
}

PVOID64 Utils::GetUserModeModuleBaseX64A(LPCSTR ModuleName)
{
	WCHAR wModuleName[100]{};
	RtlZeroMemory(wModuleName, sizeof(wModuleName));
	this->AnsiToUnicode(ModuleName, wModuleName, 99);
	return this->GetUserModeModuleBaseX64W(wModuleName);
}

PVOID64 Utils::GetUserModeModuleBaseX64W(LPCWSTR ModuleName)
{
	PVOID r = GetUserModeModuleBaseX64WImpl1(ModuleName);
	if (r == 0) {
		r = GetUserModeModuleBaseX64WImpl2(ModuleName);
	}
	return r;
}

bool Utils::equal_Byte_Safe(char* Source, char* patten, int pattenLen)
{
	if (pattenLen == 0) { pattenLen = (int)strlen(patten); }
	if (pattenLen == 0) { return false; }

	UCHAR buffer[16] = { 0 };
	SIZE_T bytesRead = 0;
	NTSTATUS status{};

	for (size_t i = 0; i < pattenLen; i++)
	{
		status = this->ReadKernelMemory(Source, buffer, 1, &bytesRead);
		if (status == STATUS_INVALID_PARAMETER || status == STATUS_INVALID_ADDRESS || status == STATUS_ACCESS_VIOLATION) { return false; }
		if (buffer[0] != patten[i]) { return false; }
	}
	return true;
}

bool Utils::equal_Byte_Safe2(char* Source, char* patten, int pattenLen)
{
	if (pattenLen == 0) { pattenLen = (int)strlen(patten); }
	if (pattenLen == 0) { return false; }

	for (size_t i = 0; i < pattenLen; i++)
	{
		if (!R0Mem::get().MiAddrIsValid((ULONG64)Source + i)) { return false; }
		if (Source[i] != patten[i]) { return false; }
	}
	return true;
}

bool Utils::equal_Byte_Safe3(char* Source, char* patten, int pattenLen)
{
	if (pattenLen == 0) { pattenLen = (int)strlen(patten); }
	if (pattenLen == 0) { return false; }

	if (!R0Mem::get().MiAddrIsValid((ULONG64)Source)) { return false; }
	if (!R0Mem::get().MiAddrIsValid((ULONG64)Source + pattenLen - 1)) { return false; }

	for (size_t i = 0; i < pattenLen; i++)
	{
		if (Source[i] != patten[i]) { return false; }
	}
	return true;
}

void Utils::PrintArray(uintptr_t* Array)
{
	for (size_t i = 0; ; i++)
	{
		if (Array[i] == 0) { break; }
		auto error_str = Encrypt("[%d]:%llX");
		MYLOG(error_str, false, i, Array[i]);
	}
}

void Utils::ConvertGuidToLowercaseCopy(char* srcGuid, char* dstGuid, size_t dstSize)
{
	if (!srcGuid || !dstGuid) {
		return;
	}

	if (!dstSize) {
		dstSize = (int)strlen(srcGuid);
	}

	size_t i;
	for (i = 0; srcGuid[i] != '\0' && i < dstSize - 1; i++) {
		char c = srcGuid[i];

		if (c >= 'A' && c <= 'Z') {
			dstGuid[i] = c + ('a' - 'A');
		}
		else {
			dstGuid[i] = c;
		}
	}

	dstGuid[i] = '\0';
}


ULONG64 g_CachedPageAddress = 0;
UCHAR g_CachedPage[0x1000];
static bool CachedReadByte(ULONG64 Address, unsigned char* result) {
	ULONG64 PageAddress = Address & 0xFFFFFFFFFFFFF000;
	if (!PageAddress) {
		return FALSE;
	}

	ULONG64 offset = Address & 0xFFF;
	if (g_CachedPageAddress != PageAddress) {
		if (R3Mem::get().R3Mem::get().MmiGetPhysicalAddress((PVOID)PageAddress) == 0) {
			return FALSE;
		}

		memcpy(g_CachedPage, (PVOID)PageAddress, 0x1000);
		g_CachedPageAddress = PageAddress;
	}
	*result = g_CachedPage[offset];
	return TRUE;
}

namespace sd {
#define sd_c2v(v)((v>='0'&&v<='9')?(v-'0'):(v-'A'+10))
	__forceinline int sd_toval(const char* vs) {
		int hi = sd_c2v(vs[0]);
		int lo = sd_c2v(vs[1]);

		return hi * 0x10 + lo;
	}
	__forceinline char sd_toupper(char v) {
		if (v >= 'a' && v <= 'z') {
			v -= 0x20;
		}
		return v;
	}
#define sd_setcmap(m,p)(m[p]=1)
#define sd_iscmap(m,p)(m[p]==1)
	__forceinline int sd_convert(const char* pattern, unsigned short* pat) {
		int len = strlen(pattern);

		char val[3];
		val[2] = 0;

		int val_idx = 0;

		bool flag_fuzzy = false;
		bool flag_char = false;
		int pat_idx = 0;

		bool flag_cvt = false;
		for (int i = 0; i < len + 1; i++) {
			if (i == len)
				flag_cvt = true;
			else {
				char v = sd_toupper(pattern[i]);
				if ((v >= '0' && v <= '9') || (v >= 'A' && v <= 'Z')) {
					if (flag_fuzzy)
						return 0;
					if (val_idx >= 2)
						return 0;
					val[val_idx++] = v;
					flag_char = true;
				}
				else if (v == '?') {
					if (flag_char)
						return 0;
					flag_fuzzy = true;
				}
				else if (v == ' ')
					flag_cvt = true;
				else
					return 0;
			}


			if (flag_cvt) {
				if (flag_fuzzy && flag_char)
					return 0;
				if (flag_fuzzy) {
					pat[pat_idx++] = 0x100;
					flag_fuzzy = false;
				}
				else if (flag_char) {
					if (val_idx != 2)
						return false;
					pat[pat_idx++] = sd_toval(val);
					flag_char = false;
				}

				val_idx = 0;

				flag_cvt = false;
			}
		}
		return pat_idx;
	}
	__forceinline int sd_praseskip(unsigned short* pat, int pat_len, sd_skip* skip) {
		int prev_v = 0;
		for (int i = 0; i < pat_len; i++) {
			if ((pat[i] == 0x100 && prev_v != 0x100)) {
				skip[0].offset = i;
				return 1;
			}
			else
				sd_setcmap(skip[0].cmap, pat[i]);
			prev_v = pat[i];
		}
		return 0;
	}
	__forceinline int sd_dosearch
	(
		const unsigned char* buf, size_t	buf_len,
		const unsigned short* pat, int		pat_len,
		sd_skip* skip, int		skip_cnt
	)
	{
		size_t i = 0;
		size_t match_size = 0;

		int pat_8b_idx = 0;
		int pat_idx = 0;
		bool flag_notmatch = false;

		while (i < buf_len) {
			if (pat[pat_idx] == 0x100 || buf[i] == pat[pat_idx]) {
				match_size++;
				i++;
				pat_idx++;
			}
			else {
				flag_notmatch = true;
			}
			if (flag_notmatch) {
				int skip_v = 1;

				for (int j = 0; j < skip_cnt; j++) {
					size_t next_idx = i - match_size + skip[j].offset;
					unsigned char next_v = buf[next_idx];
					if (!sd_iscmap(skip[j].cmap, next_v))
						skip_v = skip[j].offset;
					else
						break;
				}
				i = i - match_size + skip_v;

				match_size = 0;
				pat_8b_idx = 0;
				pat_idx = 0;
				flag_notmatch = false;
			}
			if (match_size == pat_len)
				return i - match_size;
		}

		return -1;
	}
	__forceinline int sd_dosearch_noskip
	(
		const unsigned char* buf, size_t		buf_len,
		const unsigned short* pat, int		pat_len
	)
	{
		bool cmap[256];
		memset(cmap, 0, sizeof(cmap));
		for (int i = 0; i < pat_len; i++) {
			cmap[pat[i]] = 1;
		}
		int prev_sz = pat_len;

		size_t i = 0;
		size_t match_size = 0;

		int pat_8b_idx = 0;
		int pat_idx = 0;
		bool flag_notmatch = false;

		while (i < buf_len) {
			if (pat[pat_idx] == 0x100 || buf[i] == pat[pat_idx]) {
				match_size++;
				i++;
				pat_idx++;
			}
			else {
				flag_notmatch = true;
			}
			if (flag_notmatch) {
				int skip_v = 1;
				size_t next_idx = i - match_size + prev_sz;
				if (cmap[buf[next_idx]] == 0) {
					skip_v = prev_sz + 1;
				}
				i = i - match_size + skip_v;

				match_size = 0;
				pat_8b_idx = 0;
				pat_idx = 0;
				flag_notmatch = false;
			}
			if (match_size == pat_len)
				return i - match_size;
		}

		return -1;
	}
	__forceinline int sd_lstrip(unsigned short* pat, int pat_len) {
		int start = 0;
		for (int i = 0; i < pat_len; i++) {
			if (pat[i] == 0x100)
				start++;
			else
				break;
		}
		return start;
	}
	__forceinline int sd_rstrip(unsigned short* pat, int pat_len) {
		int off = 0;
		for (int i = pat_len - 1; i >= 0; i--) {
			if (pat[i] == 0x100)
				off++;
			else
				break;
		}
		return off;
	}

	__forceinline int sd_search(const unsigned char* buf, size_t buf_len, const char* pattern) {
		unsigned short cmp_pat[100];
		int cmp_pat_len = sd_convert(pattern, cmp_pat);

		int left = sd_lstrip(cmp_pat, cmp_pat_len);
		int right = sd_rstrip(cmp_pat, cmp_pat_len);

		sd_skip skip[1];
		memset(skip, 0, sizeof(skip));
		int skip_cnt = sd_praseskip(cmp_pat + left, cmp_pat_len - left - right, skip);

		int result = 0;
		if (skip_cnt == 0)
			result = sd_dosearch_noskip(buf, buf_len, cmp_pat + left, cmp_pat_len - left - right);
		else
			result = sd_dosearch(buf, buf_len, cmp_pat + left, cmp_pat_len - left - right, skip, skip_cnt);
		return result != -1 ? (result - left) : -1;
	}

	__forceinline int sdsafe_dosearch
	(
		const unsigned char* buf, size_t	buf_len,
		const unsigned short* pat, int		pat_len,
		sd_skip* skip, int		skip_cnt
	)
	{
		size_t i = 0;
		size_t match_size = 0;

		int pat_8b_idx = 0;
		int pat_idx = 0;
		bool flag_notmatch = false;

		while (i < buf_len) {
			UCHAR bufv;
			if (!CachedReadByte((ULONG64)&buf[i], &bufv))
				return -1;
			if (pat[pat_idx] == 0x100 || bufv == pat[pat_idx]) {
				match_size++;
				i++;
				pat_idx++;
			}
			else {
				flag_notmatch = true;
			}
			if (flag_notmatch) {
				int skip_v = 1;

				for (int j = 0; j < skip_cnt; j++) {
					size_t next_idx = i - match_size + skip[j].offset;
					if (!CachedReadByte((ULONG64)&buf[next_idx], &bufv))
						return -1;
					unsigned char next_v = bufv;
					if (!sd_iscmap(skip[j].cmap, next_v))
						skip_v = skip[j].offset;
					else
						break;
				}
				i = i - match_size + skip_v;

				match_size = 0;
				pat_8b_idx = 0;
				pat_idx = 0;
				flag_notmatch = false;
			}
			if (match_size == pat_len)
				return i - match_size;
		}

		return -1;
	}
	__forceinline int sdsafe_dosearch_noskip
	(
		const unsigned char* buf, size_t		buf_len,
		const unsigned short* pat, int		pat_len
	)
	{
		bool cmap[256];
		memset(cmap, 0, sizeof(cmap));
		for (int i = 0; i < pat_len; i++) {
			cmap[pat[i]] = 1;
		}
		int prev_sz = pat_len;

		size_t i = 0;
		size_t match_size = 0;

		int pat_8b_idx = 0;
		int pat_idx = 0;
		bool flag_notmatch = false;

		while (i < buf_len) {
			UCHAR bufv = 0;
			if (!CachedReadByte((ULONG64)&buf[i], &bufv))
				return -1;
			if (pat[pat_idx] == 0x100 || bufv == pat[pat_idx]) {
				match_size++;
				i++;
				pat_idx++;
			}
			else {
				flag_notmatch = true;
			}
			if (flag_notmatch) {
				int skip_v = 1;
				size_t next_idx = i - match_size + prev_sz;
				if (!CachedReadByte((ULONG64)&buf[next_idx], &bufv))
					return -1;
				if (cmap[bufv] == 0) {
					skip_v = prev_sz + 1;
				}
				i = i - match_size + skip_v;

				match_size = 0;
				pat_8b_idx = 0;
				pat_idx = 0;
				flag_notmatch = false;
			}
			if (match_size == pat_len)
				return i - match_size;
		}

		return -1;
	}
	__forceinline int sdsafe_search(const unsigned char* buf, size_t buf_len, const char* pattern) {
		unsigned short cmp_pat[100];
		int cmp_pat_len = sd_convert(pattern, cmp_pat);

		int left = sd_lstrip(cmp_pat, cmp_pat_len);
		int right = sd_rstrip(cmp_pat, cmp_pat_len);

		sd_skip skip[1];
		memset(skip, 0, sizeof(skip));
		int skip_cnt = sd_praseskip(cmp_pat + left, cmp_pat_len - left - right, skip);
		int result = 0;
		if (skip_cnt == 0)
			result = sdsafe_dosearch_noskip(buf, buf_len, cmp_pat + left, cmp_pat_len - left - right);
		else
			result = sdsafe_dosearch(buf, buf_len, cmp_pat + left, cmp_pat_len - left - right, skip, skip_cnt);
		return result != -1 ? (result - left) : -1;
	}
}

bool mem::read(ULONG64 address, PVOID buffer, SIZE_T sz)
{
	return Utils::get().MmiReadVirtualAddressSafe(address, buffer, sz);
}

bool mem::w_t(ULONG64 address, PVOID buffer, SIZE_T sz)
{
	return Utils::get().MmiWriteVirtualAddressSafe(address, buffer, sz);
}
