#include "..\Crypt\Crypter.hpp"

#include "R3Mem.h"
#include "..\PDB Analyze\GloableInitialize.h"
#include "..\RW\RW.h"
#include <intrin.h>

VOID R3Mem::Initialize()
{
	this->m_History = this->NewHistory();
}

ULONG64 R3Mem::FnAllocR3Mem(ULONG Size, PVOID his)
{
	if (Size % 0x1000)
	{
		Size += 0x1000 - (Size % 0x1000);
	}

	ULONG64 start = 0x800000000000 - Size - (__rdtsc() % 0x3000) * 0x100000;



	BOOLEAN Rbool = this->MakeR3Memory(start, Size, his);

	if (Rbool)
	{
		return start;
	}
	else
	{
		auto err = Encrypt("this->MakeR3Memory is false");
		MYLOG(err, true);
		return 0;
	}
}

BOOLEAN R3Mem::MakeR3Memory(ULONG64 start, ULONG64 size, PVOID a_his)
{
	PageHistory* his = (PageHistory*)a_his;

	for (int i = 0; i < size / 0x1000; i++)
	{
		if (this->AllocAndOverWritePte(start + i * 0x1000, his) == FALSE)
		{
			auto err = Encrypt("AllocAndOverWritePte is error!");
			MYLOG(err, true);
		}
	}
	ULONG64 uVa = (ULONG64)start;
	for (int i = 0; i < size / 0x1000; i++) {
		this->MmiFlushTLB((PVOID)(uVa + i * 0x1000));
	}
	return TRUE;
}

BOOLEAN R3Mem::AllocAndOverWritePte(ULONG64 Address, PageHistory* a_his)
{
	auto his = (PageHistory*)a_his;

	DWORD64 pxe = RW::get().GetPml4e(Address);
	bool fsh = false;
	if (*(DWORD64*)pxe == 0)
	{
		return FALSE;
	}
	DWORD64 ppe = RW::get().GetPdpte(Address);
	if (fsh) {
		this->MmiFlushTLB((PVOID)ppe);
	}
	if (*(DWORD64*)ppe == 0) {
		PVOID pool = 0;
		HardwarePteX64 pte = this->AllocPageEntry(&pool);
		pte.software_ws_index = 8;
		*(DWORD64*)ppe = pte.all;

		this->AddHis(his, (HardwarePteX64*)ppe, pool, 3);
		fsh = true;
	}
	DWORD64 pde = RW::get().GetPde(Address);
	if (fsh) {
		this->MmiFlushTLB((PVOID)pde);
	}
	if (*(DWORD64*)pde == 0) {
		PVOID pool = 0;
		HardwarePteX64 pte = this->AllocPageEntry(&pool);
		pte.software_ws_index = 9;
		*(DWORD64*)pde = pte.all;

		this->AddHis(his, (HardwarePteX64*)pde, pool, 2);
		fsh = true;
	}
	DWORD64 pte = RW::get().GetPte(Address);
	if (fsh) {
		this->MmiFlushTLB((PVOID)pte);
	}
	if (*(DWORD64*)pte == 0) {
		PVOID pool = 0;
		HardwarePteX64 dpte = this->AllocPageEntry(&pool);
		*(DWORD64*)pte = dpte.all;

		this->AddHis(his, (HardwarePteX64*)pte, pool, 1);
	}
	return TRUE;
}

VOID R3Mem::MmiFlushTLB(PVOID LinearAddress)
{
	__invlpg(LinearAddress);
}

bool R3Mem::MmiCheckBigPage(PVOID64 Address)
{
	ULONG64 va = (ULONG64)Address;

	HardwarePteX64 PageEntry[3] = { 0 };
	HardwarePteX64 page{};

	PULONG64 p_pxe = (PULONG64)RW::get().GetPml4e(va);
	page.all = *p_pxe;
	if (page.valid == 0) return 0;
	if (page.large_page) {
		return false;
	}
	PULONG64 p_ppe = (PULONG64)RW::get().GetPdpte(va);
	page.all = *p_ppe;
	if (page.valid == 0) return 0;
	if (page.large_page) {
		return true;
	}
	PULONG64 p_pde = (PULONG64)RW::get().GetPde(va);
	page.all = *p_pde;
	if (page.valid == 0) return false;
	if (page.large_page) {
		return true;
	}
	return false;
}

VOID R3Mem::DeleteHistory(PVOID h)
{
	memset(h, 0, sizeof(PageHistory));
	((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(h, 0);
}

bool R3Mem::FreeHistory(PVOID a_his)
{
	auto his = (PageHistory*)a_his;
	if (his->cnt == 0)
		return false;
	for (int i = 0; i < his->cnt; i++) {
		if (his->his[i].type == 1) {
			his->his[i].pPageEntry->all = 0;
			his->his[i].type = 0;
			memset((PVOID)his->his[i].poolAddr, 0, 0x1000);
			((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(his->his[i].poolAddr, 0);
		}
	}
	for (int i = 0; i < his->cnt; i++) {
		if (his->his[i].type == 2) {
			his->his[i].pPageEntry->all = 0;
			his->his[i].type = 0;
			memset((PVOID)his->his[i].poolAddr, 0, 0x1000);
			((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(his->his[i].poolAddr, 0);
		}
	}
	for (int i = 0; i < his->cnt; i++) {
		if (his->his[i].type == 3) {
			his->his[i].pPageEntry->all = 0;
			his->his[i].type = 0;
			memset((PVOID)his->his[i].poolAddr, 0, 0x1000);
			((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(his->his[i].poolAddr, 0);
		}
	}
	his->cnt = 0;
	return true;
}

HardwarePteX64 R3Mem::AllocPageEntry(PVOID* ppool)
{
	PHYSICAL_ADDRESS HighestAcceptableAddress;
	HighestAcceptableAddress.QuadPart = 0xFFFFFFFF00000000;
	PVOID addr = ((pExAllocatePool)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePool, Gloable::get().Gloablepub))(NonPagedPoolNx, 0x1000);
	if ((ULONG64)addr & 0xFFF) {
		((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(addr, 0);
		while ((ULONG64)(addr = ((pExAllocatePool)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePool, Gloable::get().Gloablepub))(NonPagedPoolNx, 0x1000)) & 0xFFF) {
			((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(addr, 0);
		}
	}

	RtlZeroMemory(addr, 0x1000);
	PHYSICAL_ADDRESS phy{};
	phy.QuadPart = this->MmiGetPhysicalAddress(addr);
	ULONG64 pfn = phy.QuadPart >> 12;

	HardwarePteX64 pte = { 0 };
	pte.page_frame_number = pfn;
	pte.valid = 1;
	pte.write = 1;
	pte.owner = 1;
	*ppool = addr;
	return pte;
}

ULONG64 R3Mem::MmiGetPhysicalAddress(PVOID va)
{
	HardwarePteX64 page{};

	PULONG64 p_pxe = (PULONG64)RW::get().GetPml4e((ULONG64)va);
	page.all = *p_pxe;
	if (page.valid == 0)
		return 0;
	if (page.large_page) {
		return 0;
	}
	PULONG64 p_ppe = (PULONG64)RW::get().GetPdpte((ULONG64)va);
	page.all = *p_ppe;
	if (page.valid == 0)
		return 0;
	if (page.large_page) {
		ULONG64 off = (ULONG64)va & 0x3FFFFFFF;
		ULONG64 PhyAdd = page.page_frame_number << 12;
		PhyAdd += off;
		return PhyAdd;
	}
	PULONG64 p_pde = (PULONG64)RW::get().GetPde((ULONG64)va);
	page.all = *p_pde;
	if (page.valid == 0)
		return 0;
	if (page.large_page) {
		ULONG64 off = (ULONG64)va & 0x1FFFFF;
		ULONG64 PhyAdd = page.page_frame_number << 12;
		PhyAdd += off;
		return PhyAdd;
	}
	PULONG64 p_pte = (PULONG64)RW::get().GetPte((ULONG64)va);
	page.all = *p_pte;
	if (page.valid == 0)
		return 0;
	ULONG64 off = (ULONG64)va & 0xFFF;
	ULONG64 PhyAdd = page.page_frame_number << 12;
	PhyAdd += off;
	return PhyAdd;
}

ULONG64 R3Mem::MmiGetPhysicalAddress(ULONG64 Cr3, ULONG64 VirtualAddress)
{
	HardwarePteX64 pxe{}, pdpte{}, pde{}, pte{};
	pxe.all = RW::get().GetPml4e(Cr3, VirtualAddress);
	if (!pxe.all) { return 0; }
	if (pxe.large_page) {
		ULONG64 off = (ULONG64)VirtualAddress & 0x7FFFFFFFFF;
		ULONG64 PhyAdd = pxe.page_frame_number << 12;
		PhyAdd += off;
		return PhyAdd;
	}

	pdpte.all = RW::get().GetPdpte(Cr3, VirtualAddress);
	if(!pdpte.all) { return 0; }
	if (pdpte.large_page) {
		ULONG64 off = (ULONG64)VirtualAddress & 0x3FFFFFFF;
		ULONG64 PhyAdd = pdpte.page_frame_number << 12;
		PhyAdd += off;
		return PhyAdd;
	}

	pde.all = RW::get().GetPde(Cr3, VirtualAddress);
	if (!pde.all) { return 0; }
	if (pde.large_page) {
		ULONG64 off = (ULONG64)VirtualAddress & 0x1FFFFF;
		ULONG64 PhyAdd = pde.page_frame_number << 12;
		PhyAdd += off;
		return PhyAdd;
	}

	pte.all = RW::get().GetPte(Cr3, VirtualAddress);
	if (!pte.all) { return 0; }
	ULONG64 off = (ULONG64)VirtualAddress & 0x1FFFFF;
	ULONG64 PhyAdd = pte.page_frame_number << 12;
	PhyAdd += off;
	return PhyAdd;
}

VOID R3Mem::AddHis(PageHistory* his, HardwarePteX64* e, PVOID p, int t)
{
	his->his[his->cnt].pPageEntry = e;
	his->his[his->cnt].poolAddr = p;
	his->his[his->cnt].type = t;
	his->cnt++;
}

PVOID R3Mem::NewHistory()
{
	PVOID p = ((pExAllocatePool)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePool, Gloable::get().Gloablepub))(NonPagedPoolNx, sizeof(PageHistory));
	memset(p, 0, sizeof(PageHistory));
	return p;
}

ULONG_PTR R3Mem::AllocR3Mem(SIZE_T AddressSize)
{
	this->Initialize();
	for (int i = 0; i < 25; i++)
	{
		ULONG64 alloc_address = this->FnAllocR3Mem(AddressSize, this->m_History);
		if (alloc_address)
		{
			this->m_alloc_address = (PVOID)alloc_address;
			break;
		}
	}
	return (ULONG_PTR)this->m_alloc_address;
}

ULONG_PTR R3Mem::AllocR3Mem(SIZE_T AddressSize, PVOID his)
{
	for (int i = 0; i < 5; i++) {

		ULONG64 r = this->FnAllocR3Mem(AddressSize, his);

		if (r)
			return r;
	}
	return 0;
}

