#include "..\Crypt\Crypter.hpp"

#include "GloableInitialize.h"
#include "oxygenPdb.h"

#include "..\RW\RW.h"
#include "..\PTE\r0Memory.h"
#include "..\Utils\Utils.h"

NTSTATUS Gloable::BeginVTableFunction(ULONG64 arg1, ULONG64 arg2, ULONG64 arg3, ULONG64 arg4)
{
	return NTSTATUS();
}

bool Gloable::GloableInit()
{
	auto ntoskrnl			= Encrypt(L"ntoskrnl.exe");
	auto dxgkrnl			= Encrypt(L"dxgkrnl.sys");
	auto pci_str			= Encrypt(L"pci.sys");

	oxygenPdb::Pdber ntos(ntoskrnl, 0, 0);
	oxygenPdb::Pdber dxgk(dxgkrnl, 0, 0);
	oxygenPdb::Pdber pci(pci_str, 0, 0);

	bool IsBnt = ntos.init();
	bool IsBdxgk = dxgk.init();
	bool IsBpci = pci.init();
	if (!IsBnt || !IsBdxgk || !IsBpci) {
		auto print_str = Encrypt("GloableInit false\r\n");
		DbgPrintEx(77, 0, print_str);
		return false;
	}

	if (!RsaImport::get().GenerateKeyPair(&Gloablepri, &Gloablepub))
	{
		auto print_str = Encrypt("GenerateKeyPair failed\r\n");
		DbgPrintEx(77, 0, print_str);
		return false;
	}

	auto PsGetNextProcessThread_str					= Encrypt("PsGetNextProcessThread");
	auto PsQueryThreadStartAddress_str				= Encrypt("PsQueryThreadStartAddress");
	auto PsGetProcessSectionBaseAddress_str			= Encrypt("PsGetProcessSectionBaseAddress");
	auto DbgPrintEx_str								= Encrypt("DbgPrintEx");
	auto RtlGetVersion_str							= Encrypt("RtlGetVersion");
	auto MmGetPhysicalAddress_str					= Encrypt("MmGetPhysicalAddress");
	auto MmCopyMemory_str							= Encrypt("MmCopyMemory");
	auto MmMapIoSpaceEx_str							= Encrypt("MmMapIoSpaceEx");
	auto MmUnmapIoSpace_str							= Encrypt("MmUnmapIoSpace");
	auto PsLookupProcessByProcessId_str				= Encrypt("PsLookupProcessByProcessId");
	auto PsGetProcessExitStatus_str					= Encrypt("PsGetProcessExitStatus");
	auto ObfDereferenceObject_str					= Encrypt("ObfDereferenceObject");
	auto MmGetVirtualForPhysical_str				= Encrypt("MmGetVirtualForPhysical");
	auto ZwQuerySystemInformation_str				= Encrypt("ZwQuerySystemInformation");
	auto ExAllocatePool_str							= Encrypt("ExAllocatePool");
	auto ExFreePoolWithTag_str						= Encrypt("ExFreePoolWithTag");
	auto PsGetProcessImageFileName_str				= Encrypt("PsGetProcessImageFileName");
	auto RtlCompareUnicodeString_str				= Encrypt("RtlCompareUnicodeString");
	auto SeLocateProcessImageName_str				= Encrypt("SeLocateProcessImageName");
	auto RtlInitUnicodeString_str					= Encrypt("RtlInitUnicodeString");
	auto PsGetProcessId_str							= Encrypt("PsGetProcessId");
	auto ExpLookupHandleTableEntry_str				= Encrypt("ExpLookupHandleTableEntry");
	auto ZwCreateFile_str							= Encrypt("ZwCreateFile");
	auto ZwQueryInformationFile_str					= Encrypt("ZwQueryInformationFile");
	auto ZwClose_str								= Encrypt("ZwClose");
	auto ExAllocatePoolWithTag_str					= Encrypt("ExAllocatePoolWithTag");
	auto ZwReadFile_str								= Encrypt("ZwReadFile");
	auto ZwFlushBuffersFile_str						= Encrypt("ZwFlushBuffersFile");
	auto ZwAllocateVirtualMemory_str				= Encrypt("ZwAllocateVirtualMemory");
	auto KeInitializeApc_str						= Encrypt("KeInitializeApc");
	auto KeInsertQueueApc_str						= Encrypt("KeInsertQueueApc");
	auto KeWaitForSingleObject_str					= Encrypt("KeWaitForSingleObject");
	auto KeSetEvent_str								= Encrypt("KeSetEvent");
	auto KeInitializeEvent_str						= Encrypt("KeInitializeEvent");
	auto KeInitializeDpc_str						= Encrypt("KeInitializeDpc");
	auto KeInitializeTimer_str						= Encrypt("KeInitializeTimer");
	auto KeSetTimer_str								= Encrypt("KeSetTimer");
	auto ExAcquireResourceExclusiveLite_str			= Encrypt("ExAcquireResourceExclusiveLite");
	auto RtlRandomEx_str							= Encrypt("RtlRandomEx");
	auto ExReleaseResourceLite_str					= Encrypt("ExReleaseResourceLite");
	auto ExDeleteLookasideListEx_str				= Encrypt("ExDeleteLookasideListEx");
	auto ExInitializeLookasideListEx_str			= Encrypt("ExInitializeLookasideListEx");
	auto MmIsAddressValid_str						= Encrypt("MmIsAddressValid");
	auto RtlLookupElementGenericTableAvl_str		= Encrypt("RtlLookupElementGenericTableAvl");
	auto RtlDeleteElementGenericTableAvl_str		= Encrypt("RtlDeleteElementGenericTableAvl");
	auto KeGenericCallDpc_str						= Encrypt("KeGenericCallDpc");
	auto KeSignalCallDpcDone_str					= Encrypt("KeSignalCallDpcDone");
	auto KeSignalCallDpcSynchronize_str				= Encrypt("KeSignalCallDpcSynchronize");
	auto KeGetCurrentProcessorNumberEx_str			= Encrypt("KeGetCurrentProcessorNumberEx");
	auto MmAllocateContiguousMemorySpecifyCache_str = Encrypt("MmAllocateContiguousMemorySpecifyCache");
	auto MmFreeContiguousMemorySpecifyCache_str		= Encrypt("MmFreeContiguousMemorySpecifyCache");
	auto IoGetCurrentProcess_str					= Encrypt("IoGetCurrentProcess");
	auto KeQueryActiveProcessorCountEx_str			= Encrypt("KeQueryActiveProcessorCountEx");
	auto KeGetProcessorNumberFromIndex_str			= Encrypt("KeGetProcessorNumberFromIndex");
	auto KeSetSystemGroupAffinityThread_str			= Encrypt("KeSetSystemGroupAffinityThread");
	auto KeRevertToUserGroupAffinityThread_str		= Encrypt("KeRevertToUserGroupAffinityThread");
	auto MmFreeContiguousMemory_str					= Encrypt("MmFreeContiguousMemory");
	auto ZwFreeVirtualMemory_str					= Encrypt("ZwFreeVirtualMemory");
	auto ZwProtectVirtualMemory_str					= Encrypt("ZwProtectVirtualMemory");
	auto KeStackAttachProcess_str					= Encrypt("KeStackAttachProcess");
	auto KeUnstackDetachProcess_str					= Encrypt("KeUnstackDetachProcess");
	auto MmAllocatePagesForMdlEx_str				= Encrypt("MmAllocatePagesForMdlEx");
	auto MmProtectMdlSystemAddress_str				= Encrypt("MmProtectMdlSystemAddress");
	auto IoAllocateMdl_str							= Encrypt("IoAllocateMdl");
	auto MmBuildMdlForNonPagedPool_str				= Encrypt("MmBuildMdlForNonPagedPool");
	auto MmMapLockedPagesSpecifyCache_str			= Encrypt("MmMapLockedPagesSpecifyCache");
	auto RtlInitAnsiString_str						= Encrypt("RtlInitAnsiString");
	auto RtlAnsiStringToUnicodeString_str			= Encrypt("RtlAnsiStringToUnicodeString");
	auto RtlMultiByteToUnicodeN_str					= Encrypt("RtlMultiByteToUnicodeN");
	auto ExGetHeapFromVA_str						= Encrypt("ExGetHeapFromVA");
	auto MiDeterminePoolType_str					= Encrypt("MiDeterminePoolType");
	auto ZwOpenSymbolicLinkObject_str				= Encrypt("ZwOpenSymbolicLinkObject");
	auto ZwQuerySymbolicLinkObject_str				= Encrypt("ZwQuerySymbolicLinkObject");
	auto IoQueryFileDosDeviceName_str				= Encrypt("IoQueryFileDosDeviceName");
	auto PsGetAllocatedFullProcessImageName_str		= Encrypt("PsGetAllocatedFullProcessImageName");
	auto RtlTimeToTimeFields_str					= Encrypt("RtlTimeToTimeFields");
	auto MmAllocateContiguousMemory_str				= Encrypt("MmAllocateContiguousMemory");
	auto ZwOpenDirectoryObject_str					= Encrypt("ZwOpenDirectoryObject");
	auto ZwQueryDirectoryFile_str					= Encrypt("ZwQueryDirectoryFile");
	auto ZwWaitForSingleObject_str					= Encrypt("ZwWaitForSingleObject");
	auto ObReferenceObjectByName_str				= Encrypt("ObReferenceObjectByName");
	auto FwpsCalloutRegister3_str					= Encrypt("FwpsCalloutRegister3");
	auto FwpmEngineOpen0_str						= Encrypt("FwpmEngineOpen0");
	auto FwpmTransactionBegin0_str					= Encrypt("FwpmTransactionBegin0");
	auto FwpmCalloutAdd0_str						= Encrypt("FwpmCalloutAdd0");
	auto FwpmFilterAdd0_str							= Encrypt("FwpmFilterAdd0");
	auto FwpmTransactionCommit0_str					= Encrypt("FwpmTransactionCommit0");
	auto FwpmFilterDeleteById0_str					= Encrypt("FwpmFilterDeleteById0");
	auto FwpmCalloutDeleteById0_str					= Encrypt("FwpmCalloutDeleteById0");
	auto FwpsCalloutUnregisterById0_str				= Encrypt("FwpsCalloutUnregisterById0");
	auto FwpmEngineClose0_str						= Encrypt("FwpmEngineClose0");
	auto KeAcquireSpinLockAtDpcLevel_str			= Encrypt("KxAcquireSpinLock");
	auto KeReleaseSpinLockFromDpcLevel_str			= Encrypt("KeReleaseSpinLockFromDpcLevel");
	auto IofCompleteRequest_str						= Encrypt("IofCompleteRequest");
	auto IoReleaseRemoveLockEx_str					= Encrypt("IoReleaseRemoveLockEx");
	auto KzRaiseIrql_str							= Encrypt("KzRaiseIrql");
	auto KzLowerIrql_str							= Encrypt("KzLowerIrql");
	auto ObReferenceObjectByHandle_str				= Encrypt("ObReferenceObjectByHandle");
	auto PsSuspendThread_str						= Encrypt("PsSuspendThread");
	auto PspGetContextThreadInternal_str			= Encrypt("PspGetContextThreadInternal");
	auto PspSetContextThreadInternal_str			= Encrypt("PspSetContextThreadInternal");
	auto PsMultiResumeThread_str					= Encrypt("PsMultiResumeThread");
	auto RtlCreateUserThread_str					= Encrypt("RtlCreateUserThread");
	auto PiDqSerializationWrite_str					= Encrypt("PiDqSerializationWrite");
	auto ZwQueryVirtualMemory_str					= Encrypt("ZwQueryVirtualMemory");
	auto RtlLookupElementGenericTable_str			= Encrypt("RtlLookupElementGenericTable");
	auto RtlDeleteElementGenericTable_str			= Encrypt("RtlDeleteElementGenericTable");
	auto KeLeaveCriticalRegion_str					= Encrypt("KeLeaveCriticalRegion");
	auto MmCreateKernelStack_str					= Encrypt("MmCreateKernelStack");
	auto MmDeleteKernelStack_str					= Encrypt("MmDeleteKernelStack");
	auto IoCreateFile_str							= Encrypt("IoCreateFile");
	auto ZwSetInformationFile_str					= Encrypt("ZwSetInformationFile");
	auto MmAllocateIndependentPages_str				= Encrypt("MmAllocateIndependentPages");
	auto MmFreeIndependentPages_str					= Encrypt("MmFreeIndependentPages");
	auto MmSetPageProtection_str					= Encrypt("MmSetPageProtection");
	auto KeDelayExecutionThread_str					= Encrypt("KeDelayExecutionThread");
	auto DxgkGetDeviceState_str						= Encrypt("DxgkGetDeviceState");
	auto NtGdiDdDDIGetDeviceState_str				= Encrypt("NtGdiDdDDIGetDeviceState");
	auto KeUpdateTotalCyclesCurrentThread_str		= Encrypt("KeUpdateTotalCyclesCurrentThread");
	auto PsGetCurrentThreadProcess_str				= Encrypt("PsGetCurrentThreadProcess");
	auto PsGetProcessPeb_str						= Encrypt("PsGetProcessPeb");
	auto KeRegisterBoundCallback_str				= Encrypt("KeRegisterBoundCallback");
	auto KeDeregisterBoundCallback_str				= Encrypt("KeDeregisterBoundCallback");
	auto ExAllocatePool2_str						= Encrypt("ExAllocatePool2");
	auto IoAllocateIrp_str							= Encrypt("IoAllocateIrp");
	auto ZwWriteFile_str							= Encrypt("ZwWriteFile");
	auto MmProbeAndLockPages_str					= Encrypt("MmProbeAndLockPages");
	auto MmUnlockPages_str							= Encrypt("MmUnlockPages");
	auto IoFreeMdl_str								= Encrypt("IoFreeMdl");
	auto IoFreeIrp_str								= Encrypt("IoFreeIrp");
	auto PsReferenceProcessFilePointer_str			= Encrypt("PsReferenceProcessFilePointer");
	auto PsGetProcessWow64Process_str				= Encrypt("PsGetProcessWow64Process");
	auto SiGetBiosSystemDisk_str					= Encrypt("SiGetBiosSystemDisk");
	auto IoGetDeviceObjectPointer_str				= Encrypt("IoGetDeviceObjectPointer");
	auto IoGetLowerDeviceObject_str					= Encrypt("IoGetLowerDeviceObject");
	auto IoGetDevicePropertyData_str				= Encrypt("IoGetDevicePropertyData");

	auto dt_MMPFN													= Encrypt("_MMPFN");
	auto dt_MMPFN_ListEntry											= Encrypt("ListEntry");
	auto dt_MMPFN_PteAddress										= Encrypt("PteAddress");
	auto dt_MMPFN_u4												= Encrypt("u4");
	auto dt_MMPFN_OriginalPte										= Encrypt("OriginalPte");
	auto dt_KPROCESS												= Encrypt("_KPROCESS");
	auto dt_KPROCESS_SecureState									= Encrypt("SecureState");
	auto dt_KPROCESS_DirectoryTableBase								= Encrypt("DirectoryTableBase");
	auto dt_EPROCESS												= Encrypt("_EPROCESS");
	auto dt_EPROCESS_UniqueProcessId								= Encrypt("UniqueProcessId");
	auto dt_EPROCESS_VadRoot										= Encrypt("VadRoot");
	auto dt_EPROCESS_VadHint										= Encrypt("VadHint");
	auto dt_EPROCESS_VadCount										= Encrypt("VadCount");
	auto dt_EPROCESS_ImageFileName									= Encrypt("ImageFileName");
	auto dt_EPROCESS_SeAuditProcessCreationInfo						= Encrypt("SeAuditProcessCreationInfo");
	auto dt_EPROCESS_Protection										= Encrypt("Protection");
	auto dt_EPROCESS_InheritedFromUniqueProcessId					= Encrypt("InheritedFromUniqueProcessId");
	auto dt_EPROCESS_DxgProcess										= Encrypt("DxgProcess");
	auto dt_EPROCESS_ImagePathHash									= Encrypt("ImagePathHash");
	auto dt_EPROCESS_SectionBaseAddress								= Encrypt("SectionBaseAddress");
	auto dt_EPROCESS_SectionObject									= Encrypt("SectionObject");
	auto dt_EPROCESS_WoW64Process									= Encrypt("WoW64Process");
	auto dt_KTHREAD													= Encrypt("_KTHREAD");
	auto dt_KTHREAD_TrapFrame										= Encrypt("TrapFrame");
	auto dt_KTHREAD_ApcState										= Encrypt("ApcState");
	auto dt_KTHREAD_InitialStack									= Encrypt("InitialStack");
	auto dt_KTHREAD_Process											= Encrypt("Process");
	auto dt_KTHREAD_TEB												= Encrypt("Teb");
	auto dt_TEB														= Encrypt("_TEB");
	auto dt_TEB_ThreadLocalStoragePointer							= Encrypt("ThreadLocalStoragePointer");
	auto dt_ETHREAD													= Encrypt("_ETHREAD");
	auto dt_ETHREAD_Cid												= Encrypt("Cid");
	auto dt_ETHREAD_CreateTime										= Encrypt("CreateTime");
	auto dt_ETHREAD_Win32StartAddress								= Encrypt("Win32StartAddress");
	auto dt_RTL_AVL_TREE											= Encrypt("_RTL_AVL_TREE");
	auto dt_RTL_AVL_TREE_Root										= Encrypt("Root");
	auto dt_MMVAD_SHORT												= Encrypt("_MMVAD_SHORT");
	auto dt_MMVAD_SHORT_StartingVpn									= Encrypt("StartingVpn");
	auto dt_MMVAD_SHORT_EndingVpn									= Encrypt("EndingVpn");
	auto dt_MMVAD_SHORT_StartingVpnHigh								= Encrypt("StartingVpnHigh");
	auto dt_MMVAD_SHORT_EndingVpnHigh								= Encrypt("EndingVpnHigh");
	auto dt_MMVAD_SHORT_u											= Encrypt("u");
	auto dt_MI_SYSTEM_INFORMATION									= Encrypt("_MI_SYSTEM_INFORMATION");
	auto dt_MI_SYSTEM_INFORMATION_Vs								= Encrypt("Vs");
	auto dt_MI_VISIBLE_STATE										= Encrypt("_MI_VISIBLE_STATE");
	auto dt_MI_VISIBLE_STATE_PagingLevels							= Encrypt("PagingLevels");
	auto dt_MI_VISIBLE_STATE_SystemVaType							= Encrypt("SystemVaType");
	auto dt_MI_VISIBLE_STATE_SystemPteInfo							= Encrypt("SystemPteInfo");
	auto dt_MI_SYSTEM_PTE_TYPE										= Encrypt("_MI_SYSTEM_PTE_TYPE");
	auto dt_MI_SYSTEM_PTE_TYPE_TotalSystemPtes						= Encrypt("TotalSystemPtes");
	auto dt_MI_ASSIGNED_REGION_TYPES								= Encrypt("_MI_ASSIGNED_REGION_TYPES");
	auto dt_MI_ASSIGNED_REGION_TYPES_AssignedRegionMaximum			= Encrypt("AssignedRegionMaximum");
	auto dt_KAPC_STATE												= Encrypt("_KAPC_STATE");
	auto dt_KAPC_STATE_Process										= Encrypt("Process");

	auto ExRegisterAttributeInformationCallback_str						= Encrypt("ExRegisterAttributeInformationCallback");
	auto NtConvertBetweenAuxiliaryCounterAndPerformanceCounter_str		= Encrypt("NtConvertBetweenAuxiliaryCounterAndPerformanceCounter");
	auto NtSetCachedSigningLevel2_str									= Encrypt("NtSetCachedSigningLevel2");

	NtBase = ntos.GetModuleHandle();
	NtSize = ntos.GetModuleSize();
	dxgkrnlBase = dxgk.GetModuleHandle();
	dxgkrnlSize = dxgk.GetModuleSize();
	pciBase = pci.GetModuleHandle();
	pciSize = pci.GetModuleSize();

	enc_fn_PsGetNextProcessThread				= RsaImport::get().Encrypt64(ntos.GetPointer(PsGetNextProcessThread_str), this->Gloablepri);
	fn_PsGetNextProcessThread					= (pPsGetNextProcessThread)enc_fn_PsGetNextProcessThread.lo;
	enc_fn_PsQueryThreadStartAddress			= RsaImport::get().Encrypt64(ntos.GetPointer(PsQueryThreadStartAddress_str), this->Gloablepri);
	fn_PsQueryThreadStartAddress				= (pPsQueryThreadStartAddress)enc_fn_PsQueryThreadStartAddress.hi;
	enc_fn_PsGetProcessSectionBaseAddress		= RsaImport::get().Encrypt64(ntos.GetPointer(PsGetProcessSectionBaseAddress_str), this->Gloablepri);
	fn_PsGetProcessSectionBaseAddress			= (pPsGetProcessSectionBaseAddress)enc_fn_PsGetProcessSectionBaseAddress.lo;
	enc_fn_DbgPrintEx							= RsaImport::get().Encrypt64(ntos.GetPointer(DbgPrintEx_str), this->Gloablepri);
	fn_DbgPrintEx								= (pDbgPrintEx)enc_fn_DbgPrintEx.hi;
	enc_fn_RtlGetVersion						= RsaImport::get().Encrypt64(ntos.GetPointer(RtlGetVersion_str), this->Gloablepri);
	fn_RtlGetVersion							= (pRtlGetVersion)enc_fn_RtlGetVersion.lo;
	enc_fn_MmGetPhysicalAddress					= RsaImport::get().Encrypt64(ntos.GetPointer(MmGetPhysicalAddress_str), this->Gloablepri);
	fn_MmGetPhysicalAddress						= (pMmGetPhysicalAddress)enc_fn_MmGetPhysicalAddress.hi;
	enc_fn_MmCopyMemory							= RsaImport::get().Encrypt64(ntos.GetPointer(MmCopyMemory_str), this->Gloablepri);
	fn_MmCopyMemory								= (pMmCopyMemory)enc_fn_MmCopyMemory.lo;
	enc_fn_MmUnmapIoSpace						= RsaImport::get().Encrypt64(ntos.GetPointer(MmUnmapIoSpace_str), this->Gloablepri);
	fn_MmUnmapIoSpace							= (pMmUnmapIoSpace)enc_fn_MmUnmapIoSpace.hi;
	enc_fn_PsLookupProcessByProcessId			= RsaImport::get().Encrypt64(ntos.GetPointer(PsLookupProcessByProcessId_str), this->Gloablepri);
	fn_PsLookupProcessByProcessId				= (pPsLookupProcessByProcessId)enc_fn_PsLookupProcessByProcessId.lo;
	enc_fn_PsGetProcessExitStatus				= RsaImport::get().Encrypt64(ntos.GetPointer(PsGetProcessExitStatus_str), this->Gloablepri);
	fn_PsGetProcessExitStatus					= (pPsGetProcessExitStatus)enc_fn_PsGetProcessExitStatus.hi;
	enc_fn_ObfDereferenceObject					= RsaImport::get().Encrypt64(ntos.GetPointer(ObfDereferenceObject_str), this->Gloablepri);
	fn_ObfDereferenceObject						= (pObfDereferenceObject)enc_fn_ObfDereferenceObject.lo;
	enc_pMmGetVirtualForPhysical				= RsaImport::get().Encrypt64(ntos.GetPointer(MmGetVirtualForPhysical_str), this->Gloablepri);
	pMmGetVirtualForPhysical					= (PUCHAR)enc_pMmGetVirtualForPhysical.hi;
	enc_fn_MmGetVirtualForPhysical2				= RsaImport::get().Encrypt64(ntos.GetPointer(MmGetVirtualForPhysical_str), this->Gloablepri);
	fn_MmGetVirtualForPhysical					= (pMmGetVirtualForPhysical2)enc_fn_MmGetVirtualForPhysical2.lo;
	enc_fn_ZwQuerySystemInformation				= RsaImport::get().Encrypt64(ntos.GetPointer(ZwQuerySystemInformation_str), this->Gloablepri);
	fn_ZwQuerySystemInformation					= (pZwQuerySystemInformation)enc_fn_ZwQuerySystemInformation.hi;
	enc_fn_ExAllocatePool						= RsaImport::get().Encrypt64(ntos.GetPointer(ExAllocatePool_str), this->Gloablepri);
	fn_ExAllocatePool							= (pExAllocatePool)enc_fn_ExAllocatePool.lo;
	enc_fn_ExFreePoolWithTag					= RsaImport::get().Encrypt64(ntos.GetPointer(ExFreePoolWithTag_str), this->Gloablepri);
	fn_ExFreePoolWithTag						= (pExFreePoolWithTag)enc_fn_ExFreePoolWithTag.hi;
	enc_fn_PsGetProcessImageFileName = RsaImport::get().Encrypt64(ntos.GetPointer(PsGetProcessImageFileName_str), this->Gloablepri);
	fn_PsGetProcessImageFileName = (pPsGetProcessImageFileName)enc_fn_PsGetProcessImageFileName.lo;
	enc_fn_RtlCompareUnicodeString = RsaImport::get().Encrypt64(ntos.GetPointer(RtlCompareUnicodeString_str), this->Gloablepri);
	fn_RtlCompareUnicodeString = (pRtlCompareUnicodeString)enc_fn_RtlCompareUnicodeString.hi;
	enc_fn_SeLocateProcessImageName = RsaImport::get().Encrypt64(ntos.GetPointer(SeLocateProcessImageName_str), this->Gloablepri);
	fn_SeLocateProcessImageName = (pSeLocateProcessImageName)enc_fn_SeLocateProcessImageName.lo;
	enc_fn_RtlInitUnicodeString = RsaImport::get().Encrypt64(ntos.GetPointer(RtlInitUnicodeString_str), this->Gloablepri);
	fn_RtlInitUnicodeString = (pRtlInitUnicodeString)enc_fn_RtlInitUnicodeString.hi;
	enc_fn_PsGetProcessId = RsaImport::get().Encrypt64(ntos.GetPointer(PsGetProcessId_str), this->Gloablepri);
	fn_PsGetProcessId = (pPsGetProcessId)enc_fn_PsGetProcessId.lo;
	enc_fn_ExpLookupHandleTableEntry = RsaImport::get().Encrypt64(ntos.GetPointer(ExpLookupHandleTableEntry_str), this->Gloablepri);
	fn_ExpLookupHandleTableEntry = (pExpLookupHandleTableEntry)enc_fn_ExpLookupHandleTableEntry.hi;
	enc_fn_ZwCreateFile = RsaImport::get().Encrypt64(ntos.GetPointer(ZwCreateFile_str), this->Gloablepri);
	fn_ZwCreateFile = (pZwCreateFile)enc_fn_ZwCreateFile.lo;
	enc_fn_ZwQueryInformationFile = RsaImport::get().Encrypt64(ntos.GetPointer(ZwQueryInformationFile_str), this->Gloablepri);
	fn_ZwQueryInformationFile = (pZwQueryInformationFile)enc_fn_ZwQueryInformationFile.hi;
	enc_fn_ZwClose = RsaImport::get().Encrypt64(ntos.GetPointer(ZwClose_str), this->Gloablepri);
	fn_ZwClose = (pZwClose)enc_fn_ZwClose.lo;
	enc_fn_ExAllocatePoolWithTag = RsaImport::get().Encrypt64(ntos.GetPointer(ExAllocatePoolWithTag_str), this->Gloablepri);
	fn_ExAllocatePoolWithTag = (pExAllocatePoolWithTag)enc_fn_ExAllocatePoolWithTag.hi;
	enc_fn_ZwReadFile = RsaImport::get().Encrypt64(ntos.GetPointer(ZwReadFile_str), this->Gloablepri);
	fn_ZwReadFile = (pZwReadFile)enc_fn_ZwReadFile.hi;
	enc_fn_ZwFlushBuffersFile = RsaImport::get().Encrypt64(ntos.GetPointer(ZwFlushBuffersFile_str), this->Gloablepri);
	fn_ZwFlushBuffersFile = (pZwFlushBuffersFile)enc_fn_ZwFlushBuffersFile.lo;
	enc_fn_ZwAllocateVirtualMemory = RsaImport::get().Encrypt64(ntos.GetPointer(ZwAllocateVirtualMemory_str), this->Gloablepri);
	fn_ZwAllocateVirtualMemory = (pZwAllocateVirtualMemory)enc_fn_ZwAllocateVirtualMemory.hi;
	enc_fn_KeInitializeApc = RsaImport::get().Encrypt64(ntos.GetPointer(KeInitializeApc_str), this->Gloablepri);
	fn_KeInitializeApc = (pKeInitializeApc)enc_fn_KeInitializeApc.lo;
	enc_fn_KeInsertQueueApc = RsaImport::get().Encrypt64(ntos.GetPointer(KeInsertQueueApc_str), this->Gloablepri);
	fn_KeInsertQueueApc = (pKeInsertQueueApc)enc_fn_KeInsertQueueApc.hi;
	enc_fn_KeWaitForSingleObject = RsaImport::get().Encrypt64(ntos.GetPointer(KeWaitForSingleObject_str), this->Gloablepri);
	fn_KeWaitForSingleObject = (pKeWaitForSingleObject)enc_fn_KeWaitForSingleObject.lo;
	enc_fn_KeSetEvent = RsaImport::get().Encrypt64(ntos.GetPointer(KeSetEvent_str), this->Gloablepri);
	fn_KeSetEvent = (pKeSetEvent)enc_fn_KeSetEvent.hi;
	enc_fn_KeInitializeEvent = RsaImport::get().Encrypt64(ntos.GetPointer(KeInitializeEvent_str), this->Gloablepri);
	fn_KeInitializeEvent = (pKeInitializeEvent)enc_fn_KeInitializeEvent.lo;
	enc_fn_KeInitializeDpc = RsaImport::get().Encrypt64(ntos.GetPointer(KeInitializeDpc_str), this->Gloablepri);
	fn_KeInitializeDpc = (pKeInitializeDpc)enc_fn_KeInitializeDpc.hi;
	enc_fn_KeInitializeTimer = RsaImport::get().Encrypt64(ntos.GetPointer(KeInitializeTimer_str), this->Gloablepri);
	fn_KeInitializeTimer = (pKeInitializeTimer)enc_fn_KeInitializeTimer.lo;
	enc_fn_KeSetTimer = RsaImport::get().Encrypt64(ntos.GetPointer(KeSetTimer_str), this->Gloablepri);
	fn_KeSetTimer = (pKeSetTimer)enc_fn_KeSetTimer.hi;
	enc_fn_ExAcquireResourceExclusiveLite = RsaImport::get().Encrypt64(ntos.GetPointer(ExAcquireResourceExclusiveLite_str), this->Gloablepri);
	fn_ExAcquireResourceExclusiveLite = (pExAcquireResourceExclusiveLite)enc_fn_ExAcquireResourceExclusiveLite.lo;
	enc_fn_RtlRandomEx = RsaImport::get().Encrypt64(ntos.GetPointer(RtlRandomEx_str), this->Gloablepri);
	fn_RtlRandomEx = (pRtlRandomEx)enc_fn_RtlRandomEx.hi;
	enc_fn_ExReleaseResourceLite = RsaImport::get().Encrypt64(ntos.GetPointer(ExReleaseResourceLite_str), this->Gloablepri);
	fn_ExReleaseResourceLite = (pExReleaseResourceLite)enc_fn_ExReleaseResourceLite.lo;
	enc_fn_ExDeleteLookasideListEx = RsaImport::get().Encrypt64(ntos.GetPointer(ExDeleteLookasideListEx_str), this->Gloablepri);
	fn_ExDeleteLookasideListEx = (pExDeleteLookasideListEx)enc_fn_ExDeleteLookasideListEx.hi;
	enc_fn_ExInitializeLookasideListEx = RsaImport::get().Encrypt64(ntos.GetPointer(ExInitializeLookasideListEx_str), this->Gloablepri);
	fn_ExInitializeLookasideListEx = (pExInitializeLookasideListEx)enc_fn_ExInitializeLookasideListEx.lo;
	enc_fn_MmIsAddressValid = RsaImport::get().Encrypt64(ntos.GetPointer(MmIsAddressValid_str), this->Gloablepri);
	fn_MmIsAddressValid = (pMmIsAddressValid)enc_fn_MmIsAddressValid.hi;
	enc_fn_RtlLookupElementGenericTableAvl = RsaImport::get().Encrypt64(ntos.GetPointer(RtlLookupElementGenericTableAvl_str), this->Gloablepri);
	fn_RtlLookupElementGenericTableAvl = (pRtlLookupElementGenericTableAvl)enc_fn_RtlLookupElementGenericTableAvl.lo;
	enc_fn_RtlDeleteElementGenericTableAvl = RsaImport::get().Encrypt64(ntos.GetPointer(RtlDeleteElementGenericTableAvl_str), this->Gloablepri);
	fn_RtlDeleteElementGenericTableAvl = (pRtlDeleteElementGenericTableAvl)enc_fn_RtlDeleteElementGenericTableAvl.hi;
	enc_fn_KeGenericCallDpc = RsaImport::get().Encrypt64(ntos.GetPointer(KeGenericCallDpc_str), this->Gloablepri);
	fn_KeGenericCallDpc = (pKeGenericCallDpc)enc_fn_KeGenericCallDpc.lo;
	enc_fn_KeSignalCallDpcDone = RsaImport::get().Encrypt64(ntos.GetPointer(KeSignalCallDpcDone_str), this->Gloablepri);
	fn_KeSignalCallDpcDone = (pKeSignalCallDpcDone)enc_fn_KeSignalCallDpcDone.hi;
	enc_fn_KeSignalCallDpcSynchronize = RsaImport::get().Encrypt64(ntos.GetPointer(KeSignalCallDpcSynchronize_str), this->Gloablepri);
	fn_KeSignalCallDpcSynchronize = (pKeSignalCallDpcSynchronize)enc_fn_KeSignalCallDpcSynchronize.lo;
	enc_fn_KeGetCurrentProcessorNumberEx = RsaImport::get().Encrypt64(ntos.GetPointer(KeGetCurrentProcessorNumberEx_str), this->Gloablepri);
	fn_KeGetCurrentProcessorNumberEx = (pKeGetCurrentProcessorNumberEx)enc_fn_KeGetCurrentProcessorNumberEx.hi;
	enc_fn_MmAllocateContiguousMemorySpecifyCache = RsaImport::get().Encrypt64(ntos.GetPointer(MmAllocateContiguousMemorySpecifyCache_str), this->Gloablepri);
	fn_MmAllocateContiguousMemorySpecifyCache = (pMmAllocateContiguousMemorySpecifyCache)enc_fn_MmAllocateContiguousMemorySpecifyCache.lo;
	enc_fn_MmFreeContiguousMemorySpecifyCache = RsaImport::get().Encrypt64(ntos.GetPointer(MmFreeContiguousMemorySpecifyCache_str), this->Gloablepri);
	fn_MmFreeContiguousMemorySpecifyCache = (pMmFreeContiguousMemorySpecifyCache)enc_fn_MmFreeContiguousMemorySpecifyCache.hi;
	enc_fn_IoGetCurrentProcess = RsaImport::get().Encrypt64(ntos.GetPointer(IoGetCurrentProcess_str), this->Gloablepri);
	fn_IoGetCurrentProcess = (pIoGetCurrentProcess)enc_fn_IoGetCurrentProcess.lo;
	enc_fn_KeQueryActiveProcessorCountEx = RsaImport::get().Encrypt64(ntos.GetPointer(KeQueryActiveProcessorCountEx_str), this->Gloablepri);
	fn_KeQueryActiveProcessorCountEx = (pKeQueryActiveProcessorCountEx)enc_fn_KeQueryActiveProcessorCountEx.hi;
	enc_fn_KeGetProcessorNumberFromIndex = RsaImport::get().Encrypt64(ntos.GetPointer(KeGetProcessorNumberFromIndex_str), this->Gloablepri);
	fn_KeGetProcessorNumberFromIndex = (pKeGetProcessorNumberFromIndex)enc_fn_KeGetProcessorNumberFromIndex.lo;
	enc_fn_KeSetSystemGroupAffinityThread = RsaImport::get().Encrypt64(ntos.GetPointer(KeSetSystemGroupAffinityThread_str), this->Gloablepri);
	fn_KeSetSystemGroupAffinityThread = (pKeSetSystemGroupAffinityThread)enc_fn_KeSetSystemGroupAffinityThread.hi;
	enc_fn_KeRevertToUserGroupAffinityThread = RsaImport::get().Encrypt64(ntos.GetPointer(KeRevertToUserGroupAffinityThread_str), this->Gloablepri);
	fn_KeRevertToUserGroupAffinityThread = (pKeRevertToUserGroupAffinityThread)enc_fn_KeRevertToUserGroupAffinityThread.lo;
	enc_fn_MmFreeContiguousMemory = RsaImport::get().Encrypt64(ntos.GetPointer(MmFreeContiguousMemory_str), this->Gloablepri);
	fn_MmFreeContiguousMemory = (pMmFreeContiguousMemory)enc_fn_MmFreeContiguousMemory.hi;
	enc_fn_ZwFreeVirtualMemory = RsaImport::get().Encrypt64(ntos.GetPointer(ZwFreeVirtualMemory_str), this->Gloablepri);
	fn_ZwFreeVirtualMemory = (pZwFreeVirtualMemory)enc_fn_ZwFreeVirtualMemory.lo;
	enc_fn_ZwProtectVirtualMemory = RsaImport::get().Encrypt64(ntos.GetPointer(ZwProtectVirtualMemory_str), this->Gloablepri);
	fn_ZwProtectVirtualMemory = (pZwProtectVirtualMemory)enc_fn_ZwProtectVirtualMemory.hi;
	enc_fn_KeStackAttachProcess = RsaImport::get().Encrypt64(ntos.GetPointer(KeStackAttachProcess_str), this->Gloablepri);
	fn_KeStackAttachProcess = (pKeStackAttachProcess)enc_fn_KeStackAttachProcess.lo;
	enc_fn_KeUnstackDetachProcess = RsaImport::get().Encrypt64(ntos.GetPointer(KeUnstackDetachProcess_str), this->Gloablepri);
	fn_KeUnstackDetachProcess = (pKeUnstackDetachProcess)enc_fn_KeUnstackDetachProcess.hi;
	enc_fn_MmAllocatePagesForMdlEx = RsaImport::get().Encrypt64(ntos.GetPointer(MmAllocatePagesForMdlEx_str), this->Gloablepri);
	fn_MmAllocatePagesForMdlEx = (pMmAllocatePagesForMdlEx)enc_fn_MmAllocatePagesForMdlEx.lo;
	enc_fn_MmProtectMdlSystemAddress = RsaImport::get().Encrypt64(ntos.GetPointer(MmProtectMdlSystemAddress_str), this->Gloablepri);
	fn_MmProtectMdlSystemAddress = (pMmProtectMdlSystemAddress)enc_fn_MmProtectMdlSystemAddress.hi;
	enc_fn_IoAllocateMdl = RsaImport::get().Encrypt64(ntos.GetPointer(IoAllocateMdl_str), this->Gloablepri);
	fn_IoAllocateMdl = (pIoAllocateMdl)enc_fn_IoAllocateMdl.lo;
	enc_fn_MmBuildMdlForNonPagedPool = RsaImport::get().Encrypt64(ntos.GetPointer(MmBuildMdlForNonPagedPool_str), this->Gloablepri);
	fn_MmBuildMdlForNonPagedPool = (pMmBuildMdlForNonPagedPool)enc_fn_MmBuildMdlForNonPagedPool.hi;
	enc_fn_MmMapLockedPagesSpecifyCache = RsaImport::get().Encrypt64(ntos.GetPointer(MmMapLockedPagesSpecifyCache_str), this->Gloablepri);
	fn_MmMapLockedPagesSpecifyCache = (pMmMapLockedPagesSpecifyCache)enc_fn_MmMapLockedPagesSpecifyCache.lo;
	enc_fn_RtlInitAnsiString = RsaImport::get().Encrypt64(ntos.GetPointer(RtlInitAnsiString_str), this->Gloablepri);
	fn_RtlInitAnsiString = (pRtlInitAnsiString)enc_fn_RtlInitAnsiString.hi;
	enc_fn_RtlAnsiStringToUnicodeString = RsaImport::get().Encrypt64(ntos.GetPointer(RtlAnsiStringToUnicodeString_str), this->Gloablepri);
	fn_RtlAnsiStringToUnicodeString = (pRtlAnsiStringToUnicodeString)enc_fn_RtlAnsiStringToUnicodeString.lo;
	enc_fn_RtlMultiByteToUnicodeN = RsaImport::get().Encrypt64(ntos.GetPointer(RtlMultiByteToUnicodeN_str), this->Gloablepri);
	fn_RtlMultiByteToUnicodeN = (pRtlMultiByteToUnicodeN)enc_fn_RtlMultiByteToUnicodeN.hi;
	enc_fn_ExGetHeapFromVA = RsaImport::get().Encrypt64(ntos.GetPointer(ExGetHeapFromVA_str) , this->Gloablepri);
	fn_ExGetHeapFromVA = (pExGetHeapFromVA)enc_fn_ExGetHeapFromVA.lo;
	enc_fn_MiDeterminePoolType = RsaImport::get().Encrypt64(ntos.GetPointer(MiDeterminePoolType_str), this->Gloablepri);
	fn_MiDeterminePoolType = (pMiDeterminePoolType)enc_fn_MiDeterminePoolType.hi;
	enc_fn_ZwOpenSymbolicLinkObject = RsaImport::get().Encrypt64(ntos.GetPointer(ZwOpenSymbolicLinkObject_str), this->Gloablepri);
	fn_ZwOpenSymbolicLinkObject = (pZwOpenSymbolicLinkObject)enc_fn_ZwOpenSymbolicLinkObject.lo;
	enc_fn_ZwQuerySymbolicLinkObject = RsaImport::get().Encrypt64(ntos.GetPointer(ZwQuerySymbolicLinkObject_str), this->Gloablepri);
	fn_ZwQuerySymbolicLinkObject = (pZwQuerySymbolicLinkObject)enc_fn_ZwQuerySymbolicLinkObject.hi;
	enc_fn_IoQueryFileDosDeviceName = RsaImport::get().Encrypt64(ntos.GetPointer(IoQueryFileDosDeviceName_str), this->Gloablepri);
	fn_IoQueryFileDosDeviceName = (pIoQueryFileDosDeviceName)enc_fn_IoQueryFileDosDeviceName.lo;
	enc_fn_PsGetAllocatedFullProcessImageName = RsaImport::get().Encrypt64(ntos.GetPointer(PsGetAllocatedFullProcessImageName_str), this->Gloablepri);
	fn_PsGetAllocatedFullProcessImageName = (pPsGetAllocatedFullProcessImageName)enc_fn_PsGetAllocatedFullProcessImageName.hi;
	enc_fn_RtlTimeToTimeFields = RsaImport::get().Encrypt64(ntos.GetPointer(RtlTimeToTimeFields_str), this->Gloablepri);
	fn_RtlTimeToTimeFields = (pRtlTimeToTimeFields)enc_fn_RtlTimeToTimeFields.lo;
	enc_fn_MmAllocateContiguousMemory = RsaImport::get().Encrypt64(ntos.GetPointer(MmAllocateContiguousMemory_str), this->Gloablepri);
	fn_MmAllocateContiguousMemory = (pMmAllocateContiguousMemory)enc_fn_MmAllocateContiguousMemory.hi;
	enc_fn_ZwOpenDirectoryObject = RsaImport::get().Encrypt64(ntos.GetPointer(ZwOpenDirectoryObject_str), this->Gloablepri);
	fn_ZwOpenDirectoryObject = (pZwOpenDirectoryObject)enc_fn_ZwOpenDirectoryObject.lo;
	enc_fn_ZwQueryDirectoryFile = RsaImport::get().Encrypt64(ntos.GetPointer(ZwQueryDirectoryFile_str), this->Gloablepri);
	fn_ZwQueryDirectoryFile = (pZwQueryDirectoryFile)enc_fn_ZwQueryDirectoryFile.hi;
	enc_fn_ZwWaitForSingleObject = RsaImport::get().Encrypt64(ntos.GetPointer(ZwWaitForSingleObject_str), this->Gloablepri);
	fn_ZwWaitForSingleObject = (pZwWaitForSingleObject)enc_fn_ZwWaitForSingleObject.lo;
	enc_fn_ObReferenceObjectByName = RsaImport::get().Encrypt64(ntos.GetPointer(ObReferenceObjectByName_str), this->Gloablepri);
	fn_ObReferenceObjectByName = (pObReferenceObjectByName)enc_fn_ObReferenceObjectByName.hi;
	enc_fn_KeAcquireSpinLockAtDpcLevel = RsaImport::get().Encrypt64(ntos.GetPointer(KeAcquireSpinLockAtDpcLevel_str), this->Gloablepri);
	fn_KeAcquireSpinLockAtDpcLevel = (pKeAcquireSpinLockAtDpcLevel)enc_fn_KeAcquireSpinLockAtDpcLevel.lo;
	enc_fn_KeReleaseSpinLockFromDpcLevel = RsaImport::get().Encrypt64(ntos.GetPointer(KeReleaseSpinLockFromDpcLevel_str), this->Gloablepri);
	fn_KeReleaseSpinLockFromDpcLevel = (pKeReleaseSpinLockFromDpcLevel)enc_fn_KeReleaseSpinLockFromDpcLevel.hi;
	enc_fn_IofCompleteRequest = RsaImport::get().Encrypt64(ntos.GetPointer(IofCompleteRequest_str), this->Gloablepri);
	fn_IofCompleteRequest = (pIofCompleteRequest)enc_fn_IofCompleteRequest.lo;
	enc_fn_IoReleaseRemoveLockEx = RsaImport::get().Encrypt64(ntos.GetPointer(IoReleaseRemoveLockEx_str), this->Gloablepri);
	fn_IoReleaseRemoveLockEx = (pIoReleaseRemoveLockEx)enc_fn_IoReleaseRemoveLockEx.hi;
	enc_fn_KfRaiseIrql = RsaImport::get().Encrypt64(ntos.GetPointer(KzRaiseIrql_str), this->Gloablepri);
	fn_KfRaiseIrql = (pKfRaiseIrql)enc_fn_KfRaiseIrql.lo;
	enc_fn_KeLowerIrql = RsaImport::get().Encrypt64(ntos.GetPointer(KzLowerIrql_str), this->Gloablepri);
	fn_KeLowerIrql = (pKeLowerIrql)enc_fn_KeLowerIrql.hi;
	enc_fn_ObReferenceObjectByHandle = RsaImport::get().Encrypt64(ntos.GetPointer(ObReferenceObjectByHandle_str), this->Gloablepri);
	fn_ObReferenceObjectByHandle = (pObReferenceObjectByHandle)enc_fn_ObReferenceObjectByHandle.lo;
	enc_fn_PsSuspendThread = RsaImport::get().Encrypt64(ntos.GetPointer(PsSuspendThread_str), this->Gloablepri);
	fn_PsSuspendThread = (pPsSuspendThread)enc_fn_PsSuspendThread.hi;
	enc_fn_PspGetContextThreadInternal = RsaImport::get().Encrypt64(ntos.GetPointer(PspGetContextThreadInternal_str), this->Gloablepri);
	fn_PspGetContextThreadInternal = (pPspGetContextThreadInternal)enc_fn_PspGetContextThreadInternal.lo;
	enc_fn_PspSetContextThreadInternal = RsaImport::get().Encrypt64(ntos.GetPointer(PspSetContextThreadInternal_str), this->Gloablepri);
	fn_PspSetContextThreadInternal = (pPspSetContextThreadInternal)enc_fn_PspSetContextThreadInternal.hi;
	enc_fn_PsMultiResumeThread = RsaImport::get().Encrypt64(ntos.GetPointer(PsMultiResumeThread_str), this->Gloablepri);
	fn_PsMultiResumeThread = (pPsMultiResumeThread)enc_fn_PsMultiResumeThread.lo;
	enc_fn_RtlCreateUserThread = RsaImport::get().Encrypt64(ntos.GetPointer(RtlCreateUserThread_str), this->Gloablepri);
	fn_RtlCreateUserThread = (pRtlCreateUserThread)enc_fn_RtlCreateUserThread.hi;
	enc_fn_PiDqSerializationWrite = RsaImport::get().Encrypt64(ntos.GetPointer(PiDqSerializationWrite_str), this->Gloablepri);
	fn_PiDqSerializationWrite = (pPiDqSerializationWrite)enc_fn_PiDqSerializationWrite.lo;
	enc_fn_ZwQueryVirtualMemory = RsaImport::get().Encrypt64(ntos.GetPointer(ZwQueryVirtualMemory_str), this->Gloablepri);
	fn_ZwQueryVirtualMemory = (pZwQueryVirtualMemory)enc_fn_ZwQueryVirtualMemory.hi;
	enc_fn_RtlLookupElementGenericTable = RsaImport::get().Encrypt64(ntos.GetPointer(RtlLookupElementGenericTable_str), this->Gloablepri);
	fn_RtlLookupElementGenericTable = (pRtlLookupElementGenericTable)enc_fn_RtlLookupElementGenericTable.lo;
	enc_fn_RtlDeleteElementGenericTable = RsaImport::get().Encrypt64(ntos.GetPointer(RtlDeleteElementGenericTable_str), this->Gloablepri);
	fn_RtlDeleteElementGenericTable = (pRtlDeleteElementGenericTable)enc_fn_RtlDeleteElementGenericTable.hi;
	enc_fn_KeLeaveCriticalRegion = RsaImport::get().Encrypt64(ntos.GetPointer(KeLeaveCriticalRegion_str), this->Gloablepri);
	fn_KeLeaveCriticalRegion = (pKeLeaveCriticalRegion)enc_fn_KeLeaveCriticalRegion.lo;
	enc_fn_MmCreateKernelStack = RsaImport::get().Encrypt64(ntos.GetPointer(MmCreateKernelStack_str), this->Gloablepri);
	fn_MmCreateKernelStack = (pMmCreateKernelStack)enc_fn_MmCreateKernelStack.hi;
	enc_fn_MmDeleteKernelStack = RsaImport::get().Encrypt64(ntos.GetPointer(MmDeleteKernelStack_str), this->Gloablepri);
	fn_MmDeleteKernelStack = (pMmDeleteKernelStack)enc_fn_MmDeleteKernelStack.lo;
	enc_fn_IoCreateFile = RsaImport::get().Encrypt64(ntos.GetPointer(IoCreateFile_str), this->Gloablepri);
	fn_IoCreateFile = (pIoCreateFile)enc_fn_IoCreateFile.hi;
	enc_fn_ZwSetInformationFile = RsaImport::get().Encrypt64(ntos.GetPointer(ZwSetInformationFile_str), this->Gloablepri);
	fn_ZwSetInformationFile = (pZwSetInformationFile)enc_fn_ZwSetInformationFile.lo;
	enc_fn_MmAllocateIndependentPages = RsaImport::get().Encrypt64(ntos.GetPointer(MmAllocateIndependentPages_str), this->Gloablepri);
	fn_MmAllocateIndependentPages = (pMmAllocateIndependentPages)enc_fn_MmAllocateIndependentPages.hi;
	enc_fn_MmFreeIndependentPages = RsaImport::get().Encrypt64(ntos.GetPointer(MmFreeIndependentPages_str), this->Gloablepri);
	fn_MmFreeIndependentPages = (pMmFreeIndependentPages)enc_fn_MmFreeIndependentPages.lo;
	enc_fn_MmSetPageProtection = RsaImport::get().Encrypt64(ntos.GetPointer(MmSetPageProtection_str), this->Gloablepri);
	fn_MmSetPageProtection = (pMmSetPageProtection)enc_fn_MmSetPageProtection.hi;
	enc_fn_KeDelayExecutionThread = RsaImport::get().Encrypt64(ntos.GetPointer(KeDelayExecutionThread_str), this->Gloablepri);
	fn_KeDelayExecutionThread = (pKeDelayExecutionThread)enc_fn_KeDelayExecutionThread.lo;
	enc_fn_PsGetCurrentThreadProcess = RsaImport::get().Encrypt64(ntos.GetPointer(PsGetCurrentThreadProcess_str), this->Gloablepri);
	fn_PsGetCurrentThreadProcess = (pPsGetCurrentThreadProcess)enc_fn_PsGetCurrentThreadProcess.hi;
	enc_fn_PsGetProcessPeb = RsaImport::get().Encrypt64(ntos.GetPointer(PsGetProcessPeb_str), this->Gloablepri);
	fn_PsGetProcessPeb = (pPsGetProcessPeb)enc_fn_PsGetProcessPeb.lo;
	enc_fn_KeRegisterBoundCallback = RsaImport::get().Encrypt64(ntos.GetPointer(KeRegisterBoundCallback_str), this->Gloablepri);
	fn_KeRegisterBoundCallback = (pKeRegisterBoundCallback)enc_fn_KeRegisterBoundCallback.hi;
	enc_fn_KeDeregisterBoundCallback = RsaImport::get().Encrypt64(ntos.GetPointer(KeDeregisterBoundCallback_str), this->Gloablepri);
	fn_KeDeregisterBoundCallback = (pKeDeregisterBoundCallback)enc_fn_KeDeregisterBoundCallback.lo;
	enc_fn_ExAllocatePool2						= RsaImport::get().Encrypt64(ntos.GetPointer(ExAllocatePool2_str), this->Gloablepri);
	fn_ExAllocatePool2							= (pExAllocatePool2)enc_fn_ExAllocatePool2.hi;

	enc_fn_IoAllocateIrp = RsaImport::get().Encrypt64(ntos.GetPointer(IoAllocateIrp_str), this->Gloablepri);
	fn_IoAllocateIrp = (pIoAllocateIrp)enc_fn_IoAllocateIrp.hi;
	enc_fn_ZwWriteFile = RsaImport::get().Encrypt64(ntos.GetPointer(ZwWriteFile_str), this->Gloablepri);
	fn_ZwWriteFile = (pZwWriteFile)enc_fn_ZwWriteFile.hi;
	enc_fn_MmProbeAndLockPages = RsaImport::get().Encrypt64(ntos.GetPointer(MmProbeAndLockPages_str), this->Gloablepri);
	fn_MmProbeAndLockPages = (pMmProbeAndLockPages)enc_fn_MmProbeAndLockPages.hi;
	enc_fn_MmUnlockPages = RsaImport::get().Encrypt64(ntos.GetPointer(MmUnlockPages_str), this->Gloablepri);
	fn_MmUnlockPages = (pMmUnlockPages)enc_fn_MmUnlockPages.hi;
	enc_fn_IoFreeMdl = RsaImport::get().Encrypt64(ntos.GetPointer(IoFreeMdl_str), this->Gloablepri);
	fn_IoFreeMdl = (pIoFreeMdl)enc_fn_IoFreeMdl.hi;
	enc_fn_IoFreeIrp = RsaImport::get().Encrypt64(ntos.GetPointer(IoFreeIrp_str), this->Gloablepri);
	fn_IoFreeIrp = (pIoFreeIrp)enc_fn_IoFreeIrp.hi;
	enc_fn_PsReferenceProcessFilePointer = RsaImport::get().Encrypt64(ntos.GetPointer(PsReferenceProcessFilePointer_str), this->Gloablepri);
	fn_PsReferenceProcessFilePointer = (pPsReferenceProcessFilePointer)enc_fn_PsReferenceProcessFilePointer.hi;
	enc_fn_PsGetProcessWow64Process = RsaImport::get().Encrypt64(ntos.GetPointer(PsGetProcessWow64Process_str), this->Gloablepri);
	fn_PsGetProcessWow64Process = (pPsGetProcessWow64Process)enc_fn_PsGetProcessWow64Process.hi;
	enc_fn_IoGetDeviceObjectPointer = RsaImport::get().Encrypt64(ntos.GetPointer(IoGetDeviceObjectPointer_str), this->Gloablepri);
	fn_IoGetDeviceObjectPointer = (pIoGetDeviceObjectPointer)enc_fn_IoGetDeviceObjectPointer.hi;
	enc_fn_IoGetLowerDeviceObject = RsaImport::get().Encrypt64(ntos.GetPointer(IoGetLowerDeviceObject_str), this->Gloablepri);
	fn_IoGetLowerDeviceObject = (pIoGetLowerDeviceObject)enc_fn_IoGetLowerDeviceObject.hi;
	enc_fn_IoGetDevicePropertyData = RsaImport::get().Encrypt64(ntos.GetPointer(IoGetDevicePropertyData_str), this->Gloablepri);
	fn_IoGetDevicePropertyData = (pIoGetDevicePropertyData)enc_fn_IoGetDevicePropertyData.hi;
	enc_fn_NtSetCachedSigningLevel2 = RsaImport::get().Encrypt64(ntos.GetPointer(NtSetCachedSigningLevel2_str), this->Gloablepri);
	fn_NtSetCachedSigningLevel2 = (pNtSetCachedSigningLevel2)enc_fn_NtSetCachedSigningLevel2.hi;

	enc_fn_DxgkGetDeviceState = RsaImport::get().Encrypt64(dxgk.GetPointer(DxgkGetDeviceState_str), this->Gloablepri);
	fn_DxgkGetDeviceState = (pDxgkGetDeviceState)enc_fn_DxgkGetDeviceState.hi;

	enc_fn_NtGdiDdDDIGetDeviceState = RsaImport::get().Encrypt64(dxgk.GetPointer(NtGdiDdDDIGetDeviceState_str), this->Gloablepri);
	fn_NtGdiDdDDIGetDeviceState = (pNtGdiDdDDIGetDeviceState)enc_fn_NtGdiDdDDIGetDeviceState.lo;

	enc_fn_KeUpdateTotalCyclesCurrentThread = RsaImport::get().Encrypt64(ntos.GetPointer(KeUpdateTotalCyclesCurrentThread_str), this->Gloablepri);
	fn_KeUpdateTotalCyclesCurrentThread = (pKeUpdateTotalCyclesCurrentThread)enc_fn_KeUpdateTotalCyclesCurrentThread.hi;
	enc_fn_SiGetBiosSystemDisk = RsaImport::get().Encrypt64(ntos.GetPointer(SiGetBiosSystemDisk_str), this->Gloablepri);
	fn_SiGetBiosSystemDisk = (pSiGetBiosSystemDisk)enc_fn_SiGetBiosSystemDisk.hi;



	Off_pfn_ListEntry										= ntos.GetOffset(dt_MMPFN, dt_MMPFN_ListEntry);
	Off_pfn_PteAddress										= ntos.GetOffset(dt_MMPFN, dt_MMPFN_PteAddress);
	Off_pfn_u4												= ntos.GetOffset(dt_MMPFN, dt_MMPFN_u4);
	Off_MMPFN_OriginalPte									= ntos.GetOffset(dt_MMPFN, dt_MMPFN_OriginalPte);
	Off_KPROCESS_SecureState								= ntos.GetOffset(dt_KPROCESS, dt_KPROCESS_SecureState);
	Off_KPROCESS_DirectoryTableBase							= ntos.GetOffset(dt_KPROCESS, dt_KPROCESS_DirectoryTableBase);
	Off_Eprocess_UniqueProcessId							= ntos.GetOffset(dt_EPROCESS, dt_EPROCESS_UniqueProcessId);
	Off_EPROCESS_VadRoot									= ntos.GetOffset(dt_EPROCESS, dt_EPROCESS_VadRoot);
	Off_EPROCESS_VadHint									= ntos.GetOffset(dt_EPROCESS, dt_EPROCESS_VadHint);
	Off_EPROCESS_VadCount									= ntos.GetOffset(dt_EPROCESS, dt_EPROCESS_VadCount);
	Off_EPROCESS_ImageFileName								= ntos.GetOffset(dt_EPROCESS, dt_EPROCESS_ImageFileName);
	Off_EPROCESS_SeAuditProcessCreationInfo					= ntos.GetOffset(dt_EPROCESS, dt_EPROCESS_SeAuditProcessCreationInfo);
	Off_EPROCESS_Protection									= ntos.GetOffset(dt_EPROCESS, dt_EPROCESS_Protection);
	Off_EPROCESS_InheritedFromUniqueProcessId				= ntos.GetOffset(dt_EPROCESS, dt_EPROCESS_InheritedFromUniqueProcessId);
	Off_EPROCESS_DxgProcess									= ntos.GetOffset(dt_EPROCESS, dt_EPROCESS_DxgProcess);
	Off_EPROCESS_ImagePathHash								= ntos.GetOffset(dt_EPROCESS, dt_EPROCESS_ImagePathHash);
	Off_EPROCESS_SectionBaseAddress							= ntos.GetOffset(dt_EPROCESS, dt_EPROCESS_SectionBaseAddress);
	Off_EPROCESS_SectionObject								= ntos.GetOffset(dt_EPROCESS, dt_EPROCESS_SectionObject);
	Off_EPROCESS_WoW64Process								= ntos.GetOffset(dt_EPROCESS, dt_EPROCESS_WoW64Process);
	Off_KTHREAD_TrapFrame									= ntos.GetOffset(dt_KTHREAD, dt_KTHREAD_TrapFrame);
	Off_KTHREAD_InitialStack								= ntos.GetOffset(dt_KTHREAD, dt_KTHREAD_InitialStack);
	Off_KTHREAD_EPROCESS									= ntos.GetOffset(dt_KTHREAD, dt_KTHREAD_Process);
	Off_KTHREAD_ApcState									= ntos.GetOffset(dt_KTHREAD, dt_KTHREAD_ApcState);
	Off_KTHREAD_TEB											= ntos.GetOffset(dt_KTHREAD, dt_KTHREAD_TEB);
	Off_TEB_ThreadLocalStoragePointer						= ntos.GetOffset(dt_TEB, dt_TEB_ThreadLocalStoragePointer);
	Off_ETHREAD_Cid											= ntos.GetOffset(dt_ETHREAD, dt_ETHREAD_Cid);
	Off_ETHREAD_CreateTime									= ntos.GetOffset(dt_ETHREAD, dt_ETHREAD_CreateTime);
	Off_ETHREAD_Win32StartAddress							= ntos.GetOffset(dt_ETHREAD, dt_ETHREAD_Win32StartAddress);
	Off_RTL_AVL_TREE_ROOT									= ntos.GetOffset(dt_RTL_AVL_TREE, dt_RTL_AVL_TREE_Root);
	Off_MMVAD_SHORT_StartingVpn								= ntos.GetOffset(dt_MMVAD_SHORT, dt_MMVAD_SHORT_StartingVpn);
	Off_MMVAD_SHORT_EndingVpn								= ntos.GetOffset(dt_MMVAD_SHORT, dt_MMVAD_SHORT_EndingVpn);
	Off_MMVAD_SHORT_StartingVpnHigh							= ntos.GetOffset(dt_MMVAD_SHORT, dt_MMVAD_SHORT_StartingVpnHigh);
	Off_MMVAD_SHORT_EndingVpnHigh							= ntos.GetOffset(dt_MMVAD_SHORT, dt_MMVAD_SHORT_EndingVpnHigh);
	Off_MMVAD_SHORT_u										= ntos.GetOffset(dt_MMVAD_SHORT, dt_MMVAD_SHORT_u);
	Off_MI_SYSTEM_INFOMATION_Vs								= ntos.GetOffset(dt_MI_SYSTEM_INFORMATION, dt_MI_SYSTEM_INFORMATION_Vs);
	Off_MI_VISIBLE_STATE_PagingLevels						= ntos.GetOffset(dt_MI_VISIBLE_STATE, dt_MI_VISIBLE_STATE_PagingLevels);
	Off_MI_VISIBLE_STATE_SystemVaType						= ntos.GetOffset(dt_MI_VISIBLE_STATE, dt_MI_VISIBLE_STATE_SystemVaType);
	Off_MI_VISIBLE_STATE_SystemPteInfo						= ntos.GetOffset(dt_MI_VISIBLE_STATE, dt_MI_VISIBLE_STATE_SystemPteInfo);
	Off_MI_SYSTEM_PTE_TYPE_TotalSystemPtes					= ntos.GetOffset(dt_MI_SYSTEM_PTE_TYPE, dt_MI_SYSTEM_PTE_TYPE_TotalSystemPtes);
	Off_MI_ASSIGNED_REGION_TYPES_AssignedRegionMaximum		= ntos.GetOffset(dt_MI_ASSIGNED_REGION_TYPES, dt_MI_ASSIGNED_REGION_TYPES_AssignedRegionMaximum);
	Off_KAPC_STATE_EPROCESS									= ntos.GetOffset(dt_KAPC_STATE, dt_KAPC_STATE_Process);

	Common_ExRegisterAttributeInformationCallback						= (PUCHAR)ntos.GetPointer(ExRegisterAttributeInformationCallback_str);
	Common_NtConvertBetweenAuxiliaryCounterAndPerformanceCounter		= (PUCHAR)ntos.GetPointer(NtConvertBetweenAuxiliaryCounterAndPerformanceCounter_str);
	Common_NtSetCachedSigningLevel2										= (PUCHAR)ntos.GetPointer(NtSetCachedSigningLevel2_str);

	auto ver = Encrypt("version = %llX");
	((pRtlGetVersion)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlGetVersion, this->Gloablepub))((PRTL_OSVERSIONINFOW)&this->Gvar_version);
	MYLOG(ver, false, Gvar_version.dwBuildNumber);

	return true;
}

bool Gloable::PPLinitialize()
{
	PEPROCESS Process = NULL;

	auto rw3MFC_str = Encrypt("r|3|F|.|x|");
	auto ExternalRwTemplate_str = Encrypt("E|t|r|a|R|T|m");
	auto Desktop_str = Encrypt(L"Desktop");
	auto Users_str = Encrypt(L"Users");
	HANDLE rw3MFC = RW::get().GetPid(rw3MFC_str, Desktop_str, 10, 0, nullptr);
	if (!rw3MFC)
	{
		rw3MFC = RW::get().GetPid(ExternalRwTemplate_str, Users_str, 22, 0, nullptr);
		if (!rw3MFC)
		{
			auto error_out = Encrypt("rw3MFC is null!");
			MYLOG(error_out, true);
			return false;
		}
	}

	if (!((pPsLookupProcessByProcessId)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsLookupProcessByProcessId, Gloable::get().Gloablepub)))
	{
		auto error_out = Encrypt("fn_PsLookupProcessByProcessId is nullptr");
		MYLOG(error_out, true);
		return 0;
	}
	NTSTATUS status = ((pPsLookupProcessByProcessId)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsLookupProcessByProcessId, Gloable::get().Gloablepub))(rw3MFC, &Process);
	if (!NT_SUCCESS(status)) return FALSE;

	if (Gloable::get().Gvar_version.dwBuildNumber >= WIN10_1803)
	{
		if (!R0Mem::get().MiAddrIsValid((uintptr_t)Process) || !RW::get().IsVaildEprocess((uintptr_t)Process))
		{
			if (!((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub)))
			{
				auto error_out = Encrypt("fn_ObfDereferenceObject is nullptr");
				MYLOG(error_out, true);
				return 0;
			}
			((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub))(Process);
			return NULL;
		}
	}
	else
	{
		if (((pPsGetProcessExitStatus)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsGetProcessExitStatus, Gloable::get().Gloablepub))(Process) != 0x103)
		{
			((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub))(Process);
			return FALSE;
		}
	}

	if (!((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub)))
	{
		auto error_out = Encrypt("fn_ObfDereferenceObject is nullptr");
		MYLOG(error_out, true);
		return 0;
	}
	((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub))(Process);

	if (!Gloable::get().Off_EPROCESS_Protection)
	{
		auto error_ = Encrypt("Off_EPROCESS_Protection is null!");
		MYLOG(error_, true);
		return false;
	}

	*((PUCHAR)Process + Gloable::get().Off_EPROCESS_Protection) |= 0x61;
	return true;
}

bool Gloable::GloableInit2()
{
	return this->initDriverObject() && this->initializeSession();
}

bool Gloable::initializeSession()
{
	KAPC_STATE apc{};

	auto processName = Encrypt("w|n|o|o|.|x");
	auto pathName = Encrypt(L"System32");
	HANDLE winlogon = RW::get().GetPid(processName, pathName, 12, 0, nullptr);
	if (!winlogon) {
		auto error_ = Encrypt("faild to get winlonon.exe pid");
		MYLOG(error_, true);
		return false;
	}

	PEPROCESS ep = RW::get().LookupProcess(winlogon);
	if (!ep) {
		auto error_ = Encrypt("faild to get winlonon.exe ep");
		MYLOG(error_, true);
		return false;
	}

	RW::get().SetwinlogonEP((ULONG64)ep);
	RW::get().SetwinlogonCr3(RW::get().GetTarget_Cr3(winlogon));
	((pKeStackAttachProcess)RsaImport::get().Decrypt64(Gloable::get().enc_fn_KeStackAttachProcess, Gloable::get().Gloablepub))(ep, &apc);

	auto win32kbase = Encrypt(L"win32kbase.sys");
	auto win32kfull = Encrypt(L"win32kfull.sys");
	auto win32k = Encrypt(L"win32k.sys");

	oxygenPdb::Pdber wkbase(win32kbase, 0, 0);
	oxygenPdb::Pdber wkfull(win32kfull, 0, 0);
	oxygenPdb::Pdber wk(win32k, 0, 0);


	bool isBwkbase = wkbase.init();
	bool iswkfull = wkfull.init();
	bool isBwk = wk.init();
	auto error_213 = Encrypt("initializeSession false");
	if (!isBwkbase || !isBwk || !iswkfull) {
		MYLOG(error_213, true);
	}

	win32kbaseBase = wkbase.GetModuleHandle();
	win32kbaseSize = wkbase.GetModuleSize();
	win32kfullBase = wkfull.GetModuleHandle();
	win32kfullSize = wkfull.GetModuleSize();
	win32kBase = wk.GetModuleHandle();
	win32kSize = wk.GetModuleSize();

	((pKeUnstackDetachProcess)RsaImport::get().Decrypt64(Gloable::get().enc_fn_KeUnstackDetachProcess, Gloable::get().Gloablepub))(&apc);
	((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub))(ep);


	auto ApiSetEditionCreateDesktopEntryPoint_str = Encrypt("ApiSetEditionCreateDesktopEntryPoint");
	fn_ApiSetEditionCreateDesktopEntryPoint = (pApiSetEditionCreateDesktopEntryPoint)wkbase.GetPointer(ApiSetEditionCreateDesktopEntryPoint_str);
	if (this->Gvar_version.dwBuildNumber >= WIN11_23H2)
	{
		auto NtUserCreateDesktopEx_str = Encrypt("NtUserCreateDesktopEx");
		fn_NtUserCreateDesktopEx = (pNtUserCreateDesktopEx)wkbase.GetPointer(NtUserCreateDesktopEx_str);
		if (!fn_NtUserCreateDesktopEx)
		{
			auto error_str = Encrypt("fn_NtUserCreateDesktopEx is nullptr");
			MYLOG(error_str, true);
		}
	}
	else
	{
		auto error_str = Encrypt("ApiSetEditionCreateDesktopEntryPoint is nullptr");
		MYLOG(error_str, true);
	}

	auto GreProtectSpriteContent_str = Encrypt("GreProtectSpriteContent");
	fn_GreProtectSpriteContent = (pGreProtectSpriteContent)wkfull.GetPointer(GreProtectSpriteContent_str);
	if (!fn_GreProtectSpriteContent)
	{
		auto error_str567 = Encrypt("fn_GreProtectSpriteContent is nullptr");
		MYLOG(error_str567, true);
	}

	auto Gre_Base_Globals_str = Encrypt("Gre_Base_Globals");
	fn_Gre_Base_Globals = (pGre_Base_Globals)wkbase.GetPointer(Gre_Base_Globals_str);
	if (!fn_Gre_Base_Globals && this->Gvar_version.dwBuildNumber >= WIN11_24H2)
	{
		auto error_str5672 = Encrypt("fn_Gre_Base_Globals is nullptr");
		MYLOG(error_str5672, true);
	}

	auto DirectComposition_CCriticalSection_AcquireExclusive_str = Encrypt("?AcquireExclusive@CCriticalSection@DirectComposition@@QEAAXXZ");
	fn_DirectComposition_CCriticalSection_AcquireExclusive = (pDirectComposition_CCriticalSection_AcquireExclusive)wkbase.GetPointer(DirectComposition_CCriticalSection_AcquireExclusive_str);
	if (!fn_DirectComposition_CCriticalSection_AcquireExclusive && this->Gvar_version.dwBuildNumber >= WIN11_24H2)
	{
		auto error_str56w72 = Encrypt("fn_DirectComposition_CCriticalSection_AcquireExclusive is nullptr");
		MYLOG(error_str56w72, true);
	}

	auto DirectComposition_CCriticalSection_TryAcquireExclusive_str = Encrypt("?TryAcquireExclusive@CCriticalSection@DirectComposition@@QEAA_NXZ");
	fn_DirectComposition_CCriticalSection_TryAcquireExclusive = (pDirectComposition_CCriticalSection_TryAcquireExclusive)wkbase.GetPointer(DirectComposition_CCriticalSection_TryAcquireExclusive_str);
	if (!fn_DirectComposition_CCriticalSection_TryAcquireExclusive)
	{
		auto error_str156w72 = Encrypt("fn_DirectComposition_CCriticalSection_TryAcquireExclusive is nullptr");
		MYLOG(error_str156w72, true);
	}

	auto W32ReleasePushLockExclusive_str = Encrypt("?W32ReleasePushLockExclusive@@YAXPEAVW32_PUSH_LOCK@@@Z");
	fn_W32ReleasePushLockExclusive = (pW32ReleasePushLockExclusive)wkbase.GetPointer(W32ReleasePushLockExclusive_str);
	if (!fn_W32ReleasePushLockExclusive && this->Gvar_version.dwBuildNumber >= WIN11_24H2)
	{
		auto error_1 = Encrypt("fn_W32ReleasePushLockExclusive is nullptr");
		MYLOG(error_1, true);
	}


	auto DWMSPRITEREF_str = Encrypt("??0DWMSPRITEREF@@QEAA@PEAUHWND__@@@Z");
	fn_DWMSPRITEREF = (pDWMSPRITEREF)wkfull.GetPointer(DWMSPRITEREF_str);
	if (!fn_DWMSPRITEREF)
	{
		auto you123 = Encrypt("DWMSPRITEREF is nullptr");
		MYLOG(you123, true);
	}

	auto HmgLockEx_str = Encrypt("HmgLockEx");
	fn_HmgLockEx = (pHmgLockEx)wkbase.GetPointer(HmgLockEx_str);
	if (!fn_HmgLockEx)
	{
		auto HmgLockEx_str2 = Encrypt("?HmgLockEx2@@YAPEAU_BASEOBJECT@@AEAUSESSION_GLOBALS@Base@Gre@@PEAUHOBJ__@@EW4HandleLockOptions@@@Z");
		fn_HmgLockEx = (pHmgLockEx)wkbase.GetPointer(HmgLockEx_str2);
		if (!fn_HmgLockEx)
		{
			if (!Gloable::get().Gvar_version.dwBuildNumber == WIN11_26H1) {
				auto error_out98 = Encrypt("fn_HmgLockEx is nullptr");
				MYLOG(error_out98, true);
			}
		}
	}

	auto GetDisplayAffinity_str = Encrypt("GetDisplayAffinity");
	fn_GetDisplayAffinity = (pGetDisplayAffinity)wkfull.GetPointer(GetDisplayAffinity_str);
	if (!fn_GetDisplayAffinity) {
		auto error_out2 = Encrypt("fn_GetDisplayAffinity is nullptr");
		MYLOG(error_out2, true);
	}

	auto IsTopLevelWindow_str = Encrypt("_IsTopLevelWindow");
	fn_IsTopLevelWindow = (pIsTopLevelWindow)wkfull.GetPointer(IsTopLevelWindow_str);
	if (!fn_IsTopLevelWindow) {
		auto error_out1 = Encrypt("fn_IsTopLevelWindow is nullptr");
		MYLOG(error_out1, true);
	}

	auto GetSharedPropForFilteredProcesses_str = Encrypt("GetSharedPropForFilteredProcesses");
	fn_GetSharedPropForFilteredProcesses = (pGetSharedPropForFilteredProcesses)wkfull.GetPointer(GetSharedPropForFilteredProcesses_str);
	if (!fn_GetSharedPropForFilteredProcesses) {
		auto error_out3 = Encrypt("fn_GetSharedPropForFilteredProcesses is nullptr");
		MYLOG(error_out3, true);
	}

	if (Gloable::get().Gvar_version.dwBuildNumber != WIN11_26H1)
	{
		auto HmgUnlock_str = Encrypt("HmgUnlock");
		fn_HmgUnlock = (pHmgUnlock)wkbase.GetPointer(HmgUnlock_str);
		if (!fn_HmgUnlock)
		{
			auto error_out4 = Encrypt("fn_HmgUnlock is nullptr");
			MYLOG(error_out4, true);
		}
	}

	auto hspLookupWindow_str = Encrypt("?hspLookupWindow@DWMSPRITEREF@@SAPEAUHSPRITE__@@PEAUHWND__@@@Z");
	fn_hspLookupWindow = (phspLookupWindow)wkfull.GetPointer(hspLookupWindow_str);
	if (!fn_hspLookupWindow)
	{
		auto error_out5 = Encrypt("fn_hspLookupWindow is nullptr");
		MYLOG(error_out5, true);
	}

	auto HmgLock_str = Encrypt("HmgLock");
	auto HmgLock_26H1_str = Encrypt("?HmgLock@@YAPEAU_BASEOBJECT@@AEAUSESSION_GLOBALS@Base@Gre@@PEAUHOBJ__@@EW4HandleLockOptions@@@Z");
	if (Gloable::get().Gvar_version.dwBuildNumber == WIN11_26H1){
		fn_HmgLock_26h1 = (pHmgLock_26H1)wkbase.GetPointer(HmgLock_26H1_str);
		if (!fn_HmgLock_26h1)
		{
			auto error_out6 = Encrypt("fn_HmgLock_26h1 is nullptr");
			MYLOG(error_out6, true);
		}
	}
	else {
		fn_HmgLock = (pHmgLock)wkbase.GetPointer(HmgLock_str);
		if (!fn_HmgLock)
		{
			auto error_out6 = Encrypt("fn_HmgLock is nullptr");
			MYLOG(error_out6, true);
		}
	}



	auto GetAsyncKeyState_str = Encrypt("_GetAsyncKeyState");
	fn_GetAsyncKeyState = (pGetAsyncKeyState)wkbase.GetPointer(GetAsyncKeyState_str);
	if (!fn_GetAsyncKeyState)
	{
		auto error_out7 = Encrypt("fn_GetAsyncKeyState is nullptr");
		MYLOG(error_out7, true);
	}

	if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2)
	{
		auto W32GetWin32kBaseApiSetTable_str = Encrypt("W32GetWin32kBaseApiSetTable");
		fn_W32GetWin32kBaseApiSetTable = (pW32GetWin32kBaseApiSetTable)wk.GetPointer(W32GetWin32kBaseApiSetTable_str);
		if (!fn_W32GetWin32kBaseApiSetTable) {
			auto error_out7999 = Encrypt("fn_W32GetWin32kBaseApiSetTable is nullptr");
			MYLOG(error_out7999, true);
		}
	}

	if (this->Gvar_version.dwBuildNumber <= WIN11_23H2)
	{
		auto gSharedInfo_str = Encrypt("gSharedInfo");
		auto gpKernelHandleTable_str = Encrypt("gpKernelHandleTable");

		Gvar_pgSharedInfo = (uintptr_t*)wkbase.GetPointer(gSharedInfo_str);
		Gvar_pgpKernelHandleTable = (uintptr_t*)wkbase.GetPointer(gpKernelHandleTable_str);
	}
	else
	{
		auto W32GetUserSessionState_str = Encrypt("W32GetUserSessionState");
		auto ValidateHwnd_str = Encrypt("ValidateHwnd");

		auto gSessionGlobalSlots_str = Encrypt("?gSessionGlobalSlots@@3PEAPEAU_tagWIN32KSESSIONSTATE@@EA");

		fn_W32GetUserSessionState = (pW32GetUserSessionState)wk.GetPointer(W32GetUserSessionState_str);
		fn_ValidateHwnd = (pValidateHwnd)wkbase.GetPointer(ValidateHwnd_str);

		Gvar_pgSessionGlobalSlots = (uintptr_t*)wk.GetPointer(gSessionGlobalSlots_str);
	}
	return true;
}

bool Gloable::initDriverObject()
{
	auto DriverObjName = Encrypt(L"\\Driver\\WMIxWDM");

	UNICODE_STRING driverName = { 0 };

	((pRtlInitUnicodeString)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlInitUnicodeString, Gloable::get().Gloablepub))(&driverName, DriverObjName);

	PDRIVER_OBJECT Driver = NULL;

	NTSTATUS Driverstatus = ((pObReferenceObjectByName)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObReferenceObjectByName, Gloable::get().Gloablepub))(&driverName, OBJ_CASE_INSENSITIVE, NULL, 0, *IoDriverObjectType, KernelMode, NULL, (PVOID*)(&Driver));

	if (NT_SUCCESS(Driverstatus)){
		((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub))(Driver);
	}
	else {
		auto s_s = Encrypt("Driverstatus = %llX");
		MYLOG(s_s, true, Driverstatus);
	}

	if (!Driver){
		return false;
	}
	else {
		this->m_DriverObject = Driver;
		this->m_DeviceObject = Driver->DeviceObject;
		return true;
	}
}

NTSTATUS Gloable::EndVTableFunction(ULONG64 arg1, ULONG64 arg2, ULONG64 arg3, ULONG64 arg4)
{
	return NTSTATUS();
}

NTSTATUS Gloable_HWID::BeginVTableFunction(ULONG64 arg1, ULONG64 arg2, ULONG64 arg3, ULONG64 arg4)
{
	return NTSTATUS();
}

bool Gloable_HWID::GloableInit()
{
	auto ntoskrnl = Encrypt(L"ntoskrnl.exe");
	auto storport = Encrypt(L"storport.sys");
	auto diskstr = Encrypt(L"drivers\\disk.sys");
	auto ndisstr = Encrypt(L"ndis.sys");
	oxygenPdb::Pdber ntos(ntoskrnl, 0, 0);
	oxygenPdb::Pdber sport(storport, 0, 0);
	oxygenPdb::Pdber Disk(diskstr, 0, 0);
	oxygenPdb::Pdber ndis(ndisstr, 0, 0);
	bool Isntos = ntos.init();
	bool IsBSport = sport.init();
	bool IsBDisk = Disk.init();
	bool Isndis = ndis.init();
	if (!IsBSport){
		auto f1 = Encrypt("faild to Gloable_HWID IsBSport");
		MYLOG(f1, true);
	}
	if (!IsBDisk){
		auto f2 = Encrypt("faild to Gloable_HWID IsBDisk");
		MYLOG(f2, true);
	}
	if (!Isndis){
		auto f3 = Encrypt("faild to Gloable_HWID Isndis");
		MYLOG(f3, true);
	}

	auto dt_RAID_UNIT_EXTENSION = Encrypt("_RAID_UNIT_EXTENSION");
	auto dt_RAID_UNIT_EXTENSION_SerialNumber = Encrypt("SerialNumber");
	auto dt_RAID_UNIT_EXTENSION_Identity = Encrypt("Identity");
	auto dt_STOR_IDENTITY = Encrypt("_STOR_IDENTITY");
	auto dt_STOR_IDENTITY_SerialNumber = Encrypt("SerialNumber");
	auto dt_RAID_UNIT_EXTENSION_TelemetryExtension = Encrypt("TelemetryExtension");
	auto dt_TELEMETRY_UNIT_EXTENSION = Encrypt("_TELEMETRY_UNIT_EXTENSION");
	auto dt_TELEMETRY_UNIT_EXTENSION_Flags = Encrypt("Flags");
	auto dt_RAID_UNIT_EXTENSION_VendorId = Encrypt("VendorId");
	auto dt_RAID_UNIT_EXTENSION_ProductId = Encrypt("ProductId");

	auto dt_NDIS_FILTER_BLOCK = Encrypt("_NDIS_FILTER_BLOCK");
	auto dt_NDIS_FILTER_BLOCK_NextFilter = Encrypt("NextFilter");
	auto dt_NDIS_FILTER_BLOCK_FilterInstanceName = Encrypt("FilterInstanceName");
	auto dt_NDIS_FILTER_BLOCK_IfBlock = Encrypt("IfBlock");
	auto dt_NDIS_IF_BLOCK = Encrypt("_NDIS_IF_BLOCK");
	auto dt_NDIS_IF_BLOCK_Public_NDIS_NSI_INTERFACE_ENUM_ROD = Encrypt("_NDIS_NSI_INTERFACE_ENUM_ROD");
	auto dt_NDIS_IF_BLOCK_ifPhysAddress = Encrypt("ifPhysAddress");
	auto dt_NDIS_IF_BLOCK_PermanentPhysAddress = Encrypt("PermanentPhysAddress");
	auto dt_IF_PHYSICAL_ADDRESS_LH = Encrypt("_IF_PHYSICAL_ADDRESS_LH");
	auto dt_IF_PHYSICAL_ADDRESS_LH_Address = Encrypt("Address");
	auto dt_IF_PHYSICAL_ADDRESS_LH_Length = Encrypt("Length");

	auto RaidUnitRegisterInterfaces_str = Encrypt("RaidUnitRegisterInterfaces");
	auto DiskEnableDisableFailurePrediction_str = Encrypt("DiskEnableDisableFailurePrediction");
	auto IoEnumerateDeviceObjectList_str = Encrypt("IoEnumerateDeviceObjectList");
	auto RtlStringCbPrintfW_str = Encrypt("RtlStringCbPrintfW");
	auto IoGetDeviceObjectPointer_str = Encrypt("IoGetDeviceObjectPointer");
	auto ndisDummyIrpHandler_str = Encrypt("?ndisDummyIrpHandler@@YAJPEAU_DEVICE_OBJECT@@PEAU_IRP@@@Z");
	auto KeQueryTimeIncrement_str = Encrypt("KeQueryTimeIncrement");
	auto RtlInitString_str = Encrypt("RtlInitString");
	auto MmMapIoSpace_str = Encrypt("MmMapIoSpace");

	auto g_ndisGlobalFilterList_str = Encrypt("?ndisGlobalFilterList@@3PEAU_NDIS_FILTER_BLOCK@@EA");
	auto g_ndisMiniDriverList_str = Encrypt("?ndisMiniDriverList@@3PEAU_NDIS_M_DRIVER_BLOCK@@EA");
	auto g_WmipSMBiosTablePhysicalAddress_str = Encrypt("WmipSMBiosTablePhysicalAddress");
	auto g_WmipSMBiosTableLength_str = Encrypt("WmipSMBiosTableLength");
	auto g_ExpBootEnvironmentInformation_str = Encrypt("ExpBootEnvironmentInformation");
	GVar_ndisGlobalFilterList = (uintptr_t*)ndis.GetPointer(g_ndisGlobalFilterList_str);
	GVar_ndisMiniDriverList = (uintptr_t*)ndis.GetPointer(g_ndisMiniDriverList_str);
	GVar_WmipSMBiosTablePhysicalAddress = (uintptr_t*)ntos.GetPointer(g_WmipSMBiosTablePhysicalAddress_str);
	GVar_WmipSMBiosTableLength = (uintptr_t*)ntos.GetPointer(g_WmipSMBiosTableLength_str);
	GVar_ExpBootEnvironmentInformation = (uintptr_t*)ntos.GetPointer(g_ExpBootEnvironmentInformation_str);

	fn_RaidUnitRegisterInterfaces = (pRaidUnitRegisterInterfaces)sport.GetPointer(RaidUnitRegisterInterfaces_str);
	fn_DiskEnableDisableFailurePrediction = (pDiskEnableDisableFailurePrediction)Disk.GetPointer(DiskEnableDisableFailurePrediction_str);
	fn_IoEnumerateDeviceObjectList = (pIoEnumerateDeviceObjectList)ntos.GetPointer(IoEnumerateDeviceObjectList_str);
	fn_RtlStringCbPrintfW = (pRtlStringCbPrintfW)ntos.GetPointer(RtlStringCbPrintfW_str);
	fn_IoGetDeviceObjectPointer = (pIoGetDeviceObjectPointer)ntos.GetPointer(IoGetDeviceObjectPointer_str);
	fn_ndisDummyIrpHandler = (pndisDummyIrpHandler)ndis.GetPointer(ndisDummyIrpHandler_str);


	fn_KeQueryTimeIncrement = (pKeQueryTimeIncrement)ntos.GetPointer(KeQueryTimeIncrement_str);
	fn_RtlInitString = (pRtlInitString)ntos.GetPointer(RtlInitString_str);
	fn_MmMapIoSpace = (pMmMapIoSpace)ntos.GetPointer(MmMapIoSpace_str);

	Off_storport_RAID_UNIT_EXTENSION_SerialNumber = sport.GetOffset(dt_RAID_UNIT_EXTENSION, dt_RAID_UNIT_EXTENSION_SerialNumber);
	Off_storport_RAID_UNIT_EXTENSION_Identity = sport.GetOffset(dt_RAID_UNIT_EXTENSION, dt_RAID_UNIT_EXTENSION_Identity);
	Off_storport_STOR_IDENTITY_SerialNumber = sport.GetOffset(dt_STOR_IDENTITY, dt_STOR_IDENTITY_SerialNumber);
	Off_Storport_RAID_UNIT_EXTENSION_TelemetryExtension = sport.GetOffset(dt_RAID_UNIT_EXTENSION, dt_RAID_UNIT_EXTENSION_TelemetryExtension);
	Off_Storport_TELEMETRY_UNIT_EXTENSION_Flags = sport.GetOffset(dt_TELEMETRY_UNIT_EXTENSION, dt_TELEMETRY_UNIT_EXTENSION_Flags);
	Off_storport_RAID_UNIT_EXTENSION_VendorId = sport.GetOffset(dt_RAID_UNIT_EXTENSION, dt_RAID_UNIT_EXTENSION_VendorId);
	Off_storport_RAID_UNIT_EXTENSION_ProductId = sport.GetOffset(dt_RAID_UNIT_EXTENSION, dt_RAID_UNIT_EXTENSION_ProductId);

	Off_NDIS_FILTER_BLOCK_NextFilter = ndis.GetOffset(dt_NDIS_FILTER_BLOCK, dt_NDIS_FILTER_BLOCK_NextFilter);
	Off_NDIS_FILTER_BLOCK_FilterInstanceName = ndis.GetOffset(dt_NDIS_FILTER_BLOCK, dt_NDIS_FILTER_BLOCK_FilterInstanceName);
	Off_NDIS_FILTER_BLOCK_IfBlock = ndis.GetOffset(dt_NDIS_FILTER_BLOCK, dt_NDIS_FILTER_BLOCK_IfBlock);
	this->Off_NDIS_IF_BLOCK_ifPhysAddress = ndis.GetOffset(dt_NDIS_IF_BLOCK_Public_NDIS_NSI_INTERFACE_ENUM_ROD, dt_NDIS_IF_BLOCK_ifPhysAddress);
	Off_NDIS_IF_BLOCK_PermanentPhysAddress = ndis.GetOffset(dt_NDIS_IF_BLOCK_Public_NDIS_NSI_INTERFACE_ENUM_ROD, dt_NDIS_IF_BLOCK_PermanentPhysAddress);
	Off_IF_PHYSICAL_ADDRESS_LH_Address = ndis.GetOffset(dt_IF_PHYSICAL_ADDRESS_LH, dt_IF_PHYSICAL_ADDRESS_LH_Address);
	Off_IF_PHYSICAL_ADDRESS_LH_Length = ndis.GetOffset(dt_IF_PHYSICAL_ADDRESS_LH, dt_IF_PHYSICAL_ADDRESS_LH_Length);


	return true;
}

NTSTATUS Gloable_HWID::EndVTableFunction(ULONG64 arg1, ULONG64 arg2, ULONG64 arg3, ULONG64 arg4)
{
	return NTSTATUS();
}

NTSTATUS Gloable_KM::BeginVTableFunction(ULONG64 arg1, ULONG64 arg2, ULONG64 arg3, ULONG64 arg4)
{
	return NTSTATUS();
}

bool Gloable_KM::GloableInit()
{
	auto mouclass = Encrypt(L"mouclass.sys");
	auto kbdclass = Encrypt(L"kbdclass.sys");
	oxygenPdb::Pdber MC(mouclass, 0, 0);
	oxygenPdb::Pdber KC(kbdclass, 0, 0);
	bool IsBMC = MC.init();
	bool IsBKC = KC.init();
	if (!IsBMC || !IsBKC)
	{
		auto e = Encrypt("faild to Gloable_KM init");
		MYLOG(e, true);
		return false;
	}

	auto MouseClassServiceCallback_str = Encrypt("MouseClassServiceCallback");
	auto KeyboardClassServiceCallback_str = Encrypt("KeyboardClassServiceCallback");

	auto WPP_RECORDER_INITIALIZED_Str = Encrypt("WPP_RECORDER_INITIALIZED");
	auto WPP_GLOBAL_Control_Str = Encrypt("WPP_GLOBAL_Control");
	auto WPP_RECORDER_SF__str = Encrypt("WPP_RECORDER_SF_");
	auto MouseClassDequeueRead_str = Encrypt("MouseClassDequeueRead");
	auto WPP_RECORDER_SF_qqLLqq_str = Encrypt("WPP_RECORDER_SF_qqLLqq");
	auto WPP_RECORDER_SF_qqiL_str = Encrypt("WPP_RECORDER_SF_qqiL");
	auto WPP_RECORDER_SF_qL_str = Encrypt("WPP_RECORDER_SF_qL");
	auto WPP_RECORDER_SF_qLL_str = Encrypt("WPP_RECORDER_SF_qLL");
	auto WPP_RECORDER_SF_qLqq_str = Encrypt("WPP_RECORDER_SF_qLqq");
	auto WPP_RECORDER_SF_qlqqd_str = Encrypt("WPP_RECORDER_SF_qlqqd");
	auto MouseClassReadCopyData_str = Encrypt("MouseClassReadCopyData");

	auto KeyboardClassDequeueRead_str = Encrypt("KeyboardClassDequeueRead");
	auto KeyboardClassReadCopyData_str = Encrypt("KeyboardClassReadCopyData");

	fn_MouseClassServiceCallback = (pMouseClassServiceCallback)MC.GetPointer(MouseClassServiceCallback_str);
	fn_KeyboardClassServiceCallback = (pKeyboardClassServiceCallback)KC.GetPointer(KeyboardClassServiceCallback_str);

	fn_MouseClassDequeueRead = (pMouseClassDequeueRead)MC.GetPointer(MouseClassDequeueRead_str);
	fn_MouseClassReadCopyData = (pMouseClassReadCopyData)MC.GetPointer(MouseClassReadCopyData_str);

	fn_WPP_RECORDER_SF_qqLLqq = (pWPP_RECORDER_SF_qqLLqq)MC.GetPointer(WPP_RECORDER_SF_qqLLqq_str);
	fn_WPP_RECORDER_SF_qqiL = (pWPP_RECORDER_SF_qqiL)MC.GetPointer(WPP_RECORDER_SF_qqiL_str);
	fn_WPP_RECORDER_SF_qL = (pWPP_RECORDER_SF_qL)MC.GetPointer(WPP_RECORDER_SF_qL_str);
	fn_WPP_RECORDER_SF_qLL = (pWPP_RECORDER_SF_qLL)MC.GetPointer(WPP_RECORDER_SF_qLL_str);
	fn_WPP_RECORDER_SF_qLqq = (pWPP_RECORDER_SF_qLqq)MC.GetPointer(WPP_RECORDER_SF_qLqq_str);
	fn_WPP_RECORDER_SF_qlqqd = (pWPP_RECORDER_SF_qlqqd)MC.GetPointer(WPP_RECORDER_SF_qlqqd_str);
	fn_WPP_RECORDER_SF_ = (pWPP_RECORDER_SF_)MC.GetPointer(WPP_RECORDER_SF__str);

	Gvar_WPP_RECORDER_INITIALIZED = (uintptr_t*)MC.GetPointer(WPP_RECORDER_INITIALIZED_Str);
	Gvar_WPP_GLOBAL_Control = (uintptr_t*)MC.GetPointer(WPP_GLOBAL_Control_Str);

	fn_KeyboardClassDequeueRead = (pKeyboardClassDequeueRead)KC.GetPointer(KeyboardClassDequeueRead_str);
	fn_KeyboardClassReadCopyData = (pKeyboardClassReadCopyData)KC.GetPointer(KeyboardClassReadCopyData_str);


	kfn_WPP_RECORDER_SF_qqLLqq = (pWPP_RECORDER_SF_qqLLqq)KC.GetPointer(WPP_RECORDER_SF_qqLLqq_str);
	kfn_WPP_RECORDER_SF_qqiL = (pWPP_RECORDER_SF_qqiL)KC.GetPointer(WPP_RECORDER_SF_qqiL_str);
	kfn_WPP_RECORDER_SF_qL = (pWPP_RECORDER_SF_qL)KC.GetPointer(WPP_RECORDER_SF_qL_str);
	kfn_WPP_RECORDER_SF_qLL = (pWPP_RECORDER_SF_qLL)KC.GetPointer(WPP_RECORDER_SF_qLL_str);
	kfn_WPP_RECORDER_SF_qLqq = (pWPP_RECORDER_SF_qLqq)KC.GetPointer(WPP_RECORDER_SF_qLqq_str);
	kfn_WPP_RECORDER_SF_qlqqd = (pWPP_RECORDER_SF_qlqqd)KC.GetPointer(WPP_RECORDER_SF_qlqqd_str);
	kfn_WPP_RECORDER_SF_ = (pWPP_RECORDER_SF_)KC.GetPointer(WPP_RECORDER_SF__str);

	Gvar_kWPP_RECORDER_INITIALIZED = (uintptr_t*)KC.GetPointer(WPP_RECORDER_INITIALIZED_Str);
	Gvar_kWPP_GLOBAL_Control = (uintptr_t*)KC.GetPointer(WPP_GLOBAL_Control_Str);

	return true;
}

NTSTATUS Gloable_KM::EndVTableFunction(ULONG64 arg1, ULONG64 arg2, ULONG64 arg3, ULONG64 arg4)
{
	return NTSTATUS();
}

NTSTATUS Gloable_1_GVar::BeginVTableFunction(ULONG64 arg1, ULONG64 arg2, ULONG64 arg3, ULONG64 arg4)
{
	return NTSTATUS();
}

bool Gloable_1_GVar::GloableInit()
{
	auto ntoskrnl = Encrypt(L"ntoskrnl.exe");
	auto CI = Encrypt(L"CI.dll");

	oxygenPdb::Pdber ntos(ntoskrnl, 0, 0);
	oxygenPdb::Pdber CIDLL(CI, 0, 0);

	bool IsBnt = ntos.init();
	bool IsBCI = CIDLL.init();
	auto Glo = Encrypt("GloableInit false\r\n");
	if (!IsBnt || !IsBCI) { DbgPrintEx(77, 0, Glo); return false; }

	CIBase = CIDLL.GetModuleHandle();
	CISize = CIDLL.GetModuleSize();

	auto PspNotifyEnableMask_str					= Encrypt("PspNotifyEnableMask");
	auto MmPfnDatabase_str							= Encrypt("MmPfnDatabase");
	auto PspCidTable_str							= Encrypt("PspCidTable");
	auto MmUnloadedDrivers_str						= Encrypt("MmUnloadedDrivers");
	auto MmLastUnloadedDriver_str					= Encrypt("MmLastUnloadedDriver");
	auto PiDDBLock_str								= Encrypt("PiDDBLock");
	auto PiDDBCacheTable_str						= Encrypt("PiDDBCacheTable");
	auto MmSystemRangeStart_str						= Encrypt("MmSystemRangeStart");
	auto MiState_str								= Encrypt("MiState");
	auto MmSizeOfPagedPoolInBytes_str				= Encrypt("MmSizeOfPagedPoolInBytes");
	auto PoolBigPageTable_str						= Encrypt("PoolBigPageTable");
	auto PoolBigPageTableSize_str					= Encrypt("PoolBigPageTableSize");
	auto ExPoolState_str							= Encrypt("ExPoolState");
	auto PsInitialSystemProcess_str					= Encrypt("PsInitialSystemProcess");
	auto KdPitchDebugger_str						= Encrypt("KdPitchDebugger");
	auto KdDebuggerEnabled_str						= Encrypt("KdDebuggerEnabled");
	auto KdpDebugRoutineSelect_str					= Encrypt("KdpDebugRoutineSelect");
	auto KdpBreakpointTable_str						= Encrypt("KdpBreakpointTable");
	auto KdAutoEnableOnEvent_str					= Encrypt("KdAutoEnableOnEvent");
	auto KdPreviouslyEnabled_str					= Encrypt("KdPreviouslyEnabled");
	auto KdDebuggerNotPresent_str					= Encrypt("KdDebuggerNotPresent");
	auto KdBlockEnable_str							= Encrypt("KdBlockEnable");
	auto PsLoadedModuleList_str						= Encrypt("PsLoadedModuleList");
	auto RtlpDebugPrintCallbackList_str				= Encrypt("RtlpDebugPrintCallbackList");

	auto g_KernelHashBucketList_str					= Encrypt("g_KernelHashBucketList");
	auto g_HashCacheLock_str						= Encrypt("g_HashCacheLock");
	auto g_CiEaCacheLookasideList_str				= Encrypt("g_CiEaCacheLookasideList");
	auto g_NtBuildNumber_str						= Encrypt("NtBuildNumber");


	GVar_pPspNotifyEnableMask			= (uintptr_t*)ntos.GetPointer(PspNotifyEnableMask_str);
	GVar_pMmPfnDatabase					= (uintptr_t*)ntos.GetPointer(MmPfnDatabase_str);
	GVar_pPspCidTable					= (uintptr_t*)ntos.GetPointer(PspCidTable_str);
	GVar_pMmUnloadedDrivers				= (uintptr_t*)ntos.GetPointer(MmUnloadedDrivers_str);
	GVar_pMmLastUnloadedDriver			= (uintptr_t*)ntos.GetPointer(MmLastUnloadedDriver_str);
	GVar_pPiDDBLock						= (uintptr_t*)ntos.GetPointer(PiDDBLock_str);
	GVat_pPiDDBCacheTable				= (uintptr_t*)ntos.GetPointer(PiDDBCacheTable_str);
	GVat_pNtBuildNumber					= (uintptr_t*)ntos.GetPointer(g_NtBuildNumber_str);
	Gvar_pMmSystemRangeStart			= (uintptr_t*)ntos.GetPointer(MmSystemRangeStart_str);
	Gvar_pMiState						= (uintptr_t*)ntos.GetPointer(MiState_str);
	Gvar_pMmSizeOfPagedPoolInBytes		= (uintptr_t*)ntos.GetPointer(MmSizeOfPagedPoolInBytes_str);
	Gvar_pPoolBigPageTable				= (uintptr_t*)ntos.GetPointer(PoolBigPageTable_str);
	Gvar_pPoolBigPageTableSize			= (uintptr_t*)ntos.GetPointer(PoolBigPageTableSize_str);
	Gvar_pExPoolState					= (uintptr_t*)ntos.GetPointer(ExPoolState_str);
	Gvar_pPsInitialSystemProcess		= (uintptr_t*)ntos.GetPointer(PsInitialSystemProcess_str);
	Gvar_pKdPitchDebugger				= (uintptr_t*)ntos.GetPointer(KdPitchDebugger_str);
	Gvar_pKdDebuggerEnabled				= (uintptr_t*)ntos.GetPointer(KdDebuggerEnabled_str);
	Gvar_pKdpDebugRoutineSelect			= (uintptr_t*)ntos.GetPointer(KdpDebugRoutineSelect_str);
	Gvar_pKdpBreakpointTable			= (uintptr_t*)ntos.GetPointer(KdpBreakpointTable_str);
	Gvar_pKdAutoEnableOnEvent			= (uintptr_t*)ntos.GetPointer(KdAutoEnableOnEvent_str);
	Gvar_pKdPreviouslyEnabled			= (uintptr_t*)ntos.GetPointer(KdPreviouslyEnabled_str);
	Gvar_pKdBlockEnable					= (uintptr_t*)ntos.GetPointer(KdBlockEnable_str);
	Gvar_pKdDebuggerNotPresent			= (uintptr_t*)ntos.GetPointer(KdDebuggerNotPresent_str);
	Gvar_pPsLoadedModuleList			= (uintptr_t*)ntos.GetPointer(PsLoadedModuleList_str);
	Gvar_pRtlpDebugPrintCallbackList	= (uintptr_t*)ntos.GetPointer(RtlpDebugPrintCallbackList_str);

	GVar_pKernelHashBucketList			= (uintptr_t*)CIDLL.GetPointer(g_KernelHashBucketList_str);
	GVar_pHashCacheLock					= (uintptr_t*)CIDLL.GetPointer(g_HashCacheLock_str);
	GVar_CiEaCacheLookasideList			= (uintptr_t*)CIDLL.GetPointer(g_CiEaCacheLookasideList_str);

	return true;
}

NTSTATUS Gloable_1_GVar::EndVTableFunction(ULONG64 arg1, ULONG64 arg2, ULONG64 arg3, ULONG64 arg4)
{
	return NTSTATUS();
}
