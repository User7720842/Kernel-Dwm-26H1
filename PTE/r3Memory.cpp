#include <ntifs.h>
#include "..\PDB Analyze\GloableInitialize.h"
#include "..\RW\RW.h"
#include "r3Memory.h"
#include "..\R3Mem\R3Mem.h"
#include "../Utils/Utils.h"

PVOID R3MemWC::AllocateWCMemory(ULONG size)
{
    PHYSICAL_ADDRESS lowAddr = { 0 };
    PHYSICAL_ADDRESS highAddr = { MAXULONG64 };
    PHYSICAL_ADDRESS boundary = { 0 };

    PVOID pMemory =     ((pMmAllocateContiguousMemorySpecifyCache)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmAllocateContiguousMemorySpecifyCache, Gloable::get().Gloablepub))(
        size,
        lowAddr,
        highAddr,
        boundary,
        MmWriteCombined
    );

    return pMemory;
}

VOID R3MemWC::FreeWCMemory(PVOID pMemory)
{

    ((pMmFreeContiguousMemory)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmFreeContiguousMemory, Gloable::get().Gloablepub))(pMemory);
}

NTSTATUS R3MemWC::ShareWCWithUserMode(PVOID pKernelWC, ULONG size, PVOID* ppUserVA)
{
    PMDL pMdl = ((pIoAllocateMdl)RsaImport::get().Decrypt64(Gloable::get().enc_fn_IoAllocateMdl, Gloable::get().Gloablepub))(pKernelWC, size, FALSE, FALSE, NULL);
    if (!pMdl) return STATUS_INSUFFICIENT_RESOURCES;

    ((pMmBuildMdlForNonPagedPool)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmBuildMdlForNonPagedPool, Gloable::get().Gloablepub))(pMdl);

    *ppUserVA = ((pMmMapLockedPagesSpecifyCache)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmMapLockedPagesSpecifyCache, Gloable::get().Gloablepub))(
        pMdl,
        UserMode,
        MmWriteCombined,
        NULL,
        FALSE,
        NormalPagePriority
    );
    return STATUS_SUCCESS;
}
