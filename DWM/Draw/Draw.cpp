#include "..\..\Crypt\Crypter.hpp"

#include "..\..\PDB Analyze\GloableInitialize.h"
#include "..\..\RW\RW.h"
#include "..\..\Utils\Utils.h"
#include "..\..\R3Mem\R3Mem.h"
#include "..\khook\khook3.h"
#include "InjectDwm.h"
#include "kdxrender.h"
#include "Draw.h"
#include "KCall.h"

bool Draw::FeatureInit()
{
	KAPC_STATE apc_state = { 0 };
	auto ProcessName = Encrypt("d|m|e|e");
	auto ProcessPathName = Encrypt(L"System32");
	auto error_str = Encrypt("faild to find dwm");
	auto error_str2 = Encrypt("faild to find dwm process");
	if (!this->Mmi_Init()) {
		return false;
	}
	if (!KCall::get().InitializeKCall()) {
		return false;
	}
	if (!InjectDwm::get().initializeInjetDwm()) {
		return false;
	}
	if (!InjectDwm::get().initializeInjectDwm2()) {
		return false;
	}
	if (!kdxrender::get().initializeKdxRender()) {
		return false;
	}

	HANDLE dwm = RW::get().GetPid(ProcessName, ProcessPathName, 7, 0, nullptr);
	if (!dwm) {
		MYLOG(error_str, true);
		return false;
	}
	PEPROCESS Process = RW::get().LookupProcess(dwm);
	if (!Process)
	{
		MYLOG(error_str2, true);
		return false;
	}

	Gloable::get().oldProcess = PsGetCurrentProcess();

	((pKeStackAttachProcess)RsaImport::get().Decrypt64(Gloable::get().enc_fn_KeStackAttachProcess, Gloable::get().Gloablepub))(Process, &apc_state);
	khook3::get().InstallHook();
	((pKeUnstackDetachProcess)RsaImport::get().Decrypt64(Gloable::get().enc_fn_KeUnstackDetachProcess, Gloable::get().Gloablepub))(&apc_state);

	return TRUE;
}

bool Draw::UnHook()
{
	return khook3::get().UnInstallHook();
}

BOOLEAN Draw::Mmi_Init()
{
	if (this->g_PteBase != 0)
		return TRUE;
	this->g_PteBase = (DWORD64)RW::get().GetPTEBase();
	if (this->g_PteBase == 0) {
		auto error_str = Encrypt("faild to get pte base");
		MYLOG(error_str, true);
		return false;
	}

	g_PdeBase = RW::get().GetPde(this->g_PteBase);
	g_PpeBase = RW::get().GetPdpte(this->g_PteBase);
	g_PxeBase = RW::get().GetPml4e(this->g_PteBase);

	this->MmiInitReadWritePhysical();
	return TRUE;
}

MMI_PEND* Draw::AcquirePendingPte()
{
	for (int i = 0; i < MAX_PEND_SIZE; i++) {
		if (InterlockedCompareExchange16((volatile SHORT*)&g_pd[i].lock, 1, 0) == 0) {
			return &g_pd[i];
		}
	}
	return NULL;
}

void Draw::ReleasePendingPte(MMI_PEND* pd)
{
	pd->lock = 0;
}

void Draw::MmiInitReadWritePhysical()
{
	if (this->g_Physical_Inited == TRUE)
		return;
	PHYSICAL_ADDRESS pa{};
	pa.QuadPart = 0;
	for (int i = 0; i < MAX_PEND_SIZE; i++) {
		PHYSICAL_ADDRESS HighestAcceptableAddress{};
		HighestAcceptableAddress.QuadPart = 0xFFFFFFFF00000000;
		ULONG64 pool = (ULONG64)this->AllocateTinyPage();
		RtlZeroMemory((PVOID)pool, 0x1000);
		pool &= 0xFFFFFFFFFFFFF000;
		g_pd[i].Pending = (PVOID)(pool);
		g_pd[i].Pending_Pte = (PULONG64)RW::get().GetPte((ULONG64)g_pd[i].Pending);
		g_pd[i].OriginEntry = *g_pd[i].Pending_Pte;
		g_pd[i].lock = 0;
	}

	this->g_Physical_Inited = TRUE;
}

PVOID Draw::AllocateTinyPage()
{
	PULONG_PTR tempPool = (PULONG_PTR)((pExAllocatePool)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePool, Gloable::get().Gloablepub))(NonPagedPoolNx, 8 * 10000);
	int tempPoolCount = 0;

	PVOID result = 0;
	for (int i = 0; i < 10000; i++) {
		PVOID pool = KCall::get().KAllocateHeap(PAGE_SIZE * 5);
		PVOID po = pool;
		PVOID origin_po = po;
		po = (PVOID)(((ULONG64)po + 0x2000) & ((ULONG64)(~(ULONG64)0xFFF)));
		if (!R3Mem::get().MmiCheckBigPage(po)) {
			result = po;
			break;
		}
		tempPool[tempPoolCount++] = (ULONG_PTR)origin_po;
	}
	for (int i = 0; i < tempPoolCount; i++) {
		KCall::get().KFreePool((PVOID)tempPool[i], PAGE_SIZE * 5);
	}

	((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(tempPool, 0);
	if (result == 0){
		auto error_str = Encrypt("faild to AllocateTinyPage");
		MYLOG(error_str, true);
	}
	return result;
}
