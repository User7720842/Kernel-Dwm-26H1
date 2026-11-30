#pragma once
#include <ntifs.h>
#include <ntstrsafe.h>
#include <ntddmou.h>
#include "..\Crypt\RSA.h"

#define make_ptr(ptr, offset) ((uintptr_t)(ptr) + (uintptr_t)(offset))


#define MYLOG(text,is_err,...) if (is_err) ((pDbgPrintEx)RsaImport::get().Decrypt64(Gloable::get().enc_fn_DbgPrintEx,Gloable::get().Gloablepub))(77,0,("err,func_name:%s,line:%d    "),__FUNCTION__,__LINE__);\
	((pDbgPrintEx)RsaImport::get().Decrypt64(Gloable::get().enc_fn_DbgPrintEx,Gloable::get().Gloablepub))(77,0,text,__VA_ARGS__);\
	((pDbgPrintEx)RsaImport::get().Decrypt64(Gloable::get().enc_fn_DbgPrintEx,Gloable::get().Gloablepub))(77,0,("\r\n"));

#pragma warning(disable : 4201)

typedef struct _memcpy_safe
{
	void* destination;
	unsigned int max_size;
	unsigned int offset;
	unsigned char pad[0x0D];
	unsigned char seh_error_flag;
	unsigned char size_error_flag;
}memcpy_safe,*Pmemcpy_safe;


#define MOUSE_LEFT_BUTTON        0x0001
#define MOUSE_RIGHT_BUTTON       0x0002
#define MOUSE_LEFT_BUTTON_DOWN   0x0001
#define MOUSE_LEFT_BUTTON_UP     0x0002
#define MOUSE_RIGHT_BUTTON_DOWN  0x0004
#define MOUSE_RIGHT_BUTTON_UP    0x0008
#define MOUSE_MIDDLE_BUTTON_DOWN 0x0010
#define MOUSE_MIDDLE_BUTTON_UP   0x0020

#define MOUSE_BUTTON_1_DOWN     MOUSE_LEFT_BUTTON_DOWN
#define MOUSE_BUTTON_1_UP       MOUSE_LEFT_BUTTON_UP
#define MOUSE_BUTTON_2_DOWN     MOUSE_RIGHT_BUTTON_DOWN
#define MOUSE_BUTTON_2_UP       MOUSE_RIGHT_BUTTON_UP
#define MOUSE_BUTTON_3_DOWN     MOUSE_MIDDLE_BUTTON_DOWN
#define MOUSE_BUTTON_3_UP       MOUSE_MIDDLE_BUTTON_UP

#define MOUSE_BUTTON_4_DOWN     0x0040
#define MOUSE_BUTTON_4_UP       0x0080
#define MOUSE_BUTTON_5_DOWN     0x0100
#define MOUSE_BUTTON_5_UP       0x0200

#define MOUSE_WHEEL             0x0400


#define MOUSE_MOVE_RELATIVE         0
#define MOUSE_MOVE_ABSOLUTE         1
#define MOUSE_VIRTUAL_DESKTOP    0x02
#define MOUSE_ATTRIBUTES_CHANGED 0x04


typedef struct _KEYBOARD_INPUT_DATA
{

	USHORT UnitId;

	USHORT MakeCode;

	USHORT Flags;

	USHORT Reserved;

	ULONG ExtraInformation;

} KEYBOARD_INPUT_DATA, * PKEYBOARD_INPUT_DATA;


#define KEY_MAKE  0
#define KEY_BREAK 1
#define KEY_E0    2
#define KEY_E1    4
#define KEY_TERMSRV_SET_LED 8
#define KEY_TERMSRV_SHADOW  0x10
#define KEY_TERMSRV_VKPACKET 0x20

#define KEY_DOWN                KEY_MAKE
#define KEY_UP                  KEY_BREAK
#define KEY_BLANK                -1

using pPsGetNextProcessThread						= PETHREAD			(__fastcall*)	(PEPROCESS, PETHREAD);
using pPsQueryThreadStartAddress					= __int64			(__fastcall*)	(PETHREAD, int);
using pPsGetProcessSectionBaseAddress				= __int64			(__fastcall*)	(PEPROCESS);
using pDbgPrintEx									= ULONG				(__fastcall*)	(ULONG, ULONG, PCSTR, ...);
using pRtlGetVersion								= NTSTATUS			(__fastcall*)	(PRTL_OSVERSIONINFOW);
using pMmGetPhysicalAddress							= PHYSICAL_ADDRESS	(__fastcall*)	(PVOID);
using pMmCopyMemory									= NTSTATUS			(__fastcall*)	(PVOID, MM_COPY_ADDRESS, SIZE_T, ULONG, PSIZE_T);
using pMmMapIoSpaceEx								= PVOID				(__fastcall*)	(PHYSICAL_ADDRESS, SIZE_T, ULONG);
using pMmUnmapIoSpace								= void				(__fastcall*)	(PVOID, SIZE_T);
using pPsLookupProcessByProcessId					= NTSTATUS			(__fastcall*)	(HANDLE, PEPROCESS*);
using pPsGetProcessExitStatus						= NTSTATUS			(__fastcall*)	(PEPROCESS);
using pObfDereferenceObject							= LONG_PTR			(__fastcall*)	(PVOID);
using pZwQuerySystemInformation						= NTSTATUS			(__fastcall*)	(ULONG, PVOID, ULONG, PULONG);
using pExAllocatePool								= PVOID				(__fastcall*)	(POOL_TYPE, SIZE_T);
using pExAllocatePoolWithTag						= PVOID				(__fastcall*)	(POOL_TYPE, SIZE_T, ULONG);
using pExFreePoolWithTag							= void				(__fastcall*)	(PVOID, ULONG);
using pMmCopyVirtualMemory							= NTSTATUS			(__fastcall*)	(PEPROCESS, CONST VOID*, PEPROCESS, PVOID, SIZE_T, KPROCESSOR_MODE, PSIZE_T);
using pPsGetProcessImageFileName					= PUCHAR			(__fastcall*)	(PEPROCESS);
using pRtlCompareUnicodeString						= LONG				(__fastcall*)	(PCUNICODE_STRING, PCUNICODE_STRING, BOOLEAN);
using pSeLocateProcessImageName						= NTSTATUS			(__fastcall*)	(PEPROCESS, PUNICODE_STRING*);
using pRtlInitUnicodeString							= void				(__fastcall*)	(PUNICODE_STRING, PCWSTR);
using pPsGetProcessId								= HANDLE			(__fastcall*)	(PEPROCESS);
using pExpLookupHandleTableEntry					= PVOID				(__fastcall*)	(PVOID, HANDLE);
using pZwCreateFile									= NTSTATUS			(__fastcall*)	(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
using pZwQueryInformationFile						= NTSTATUS			(__fastcall*)	(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, FILE_INFORMATION_CLASS);
using pZwClose										= NTSTATUS			(__fastcall*)	(HANDLE);
using pZwReadFile									= NTSTATUS			(__fastcall*)	(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG, PLARGE_INTEGER, PULONG);
using pZwFlushBuffersFile							= NTSTATUS			(__fastcall*)	(HANDLE, PIO_STATUS_BLOCK);
using pZwAllocateVirtualMemory						= NTSTATUS			(__fastcall*)	(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG);
using pKeInitializeApc								= void				(__fastcall*)	(PKAPC, PKTHREAD, CCHAR, PVOID, PVOID, PVOID, KPROCESSOR_MODE, PVOID);
using pKeInsertQueueApc								= BOOLEAN			(__fastcall*)	(PKAPC, PVOID, PVOID, UCHAR);
using pKeWaitForSingleObject						= NTSTATUS			(__fastcall*)	(PVOID, KWAIT_REASON, KPROCESSOR_MODE, BOOLEAN, PLARGE_INTEGER);
using pKeSetEvent									= LONG				(__fastcall*)	(PRKEVENT, KPRIORITY, BOOLEAN);
using pKeInitializeEvent							= void				(__fastcall*)	(PRKEVENT, EVENT_TYPE, BOOLEAN);
using pKeInitializeDpc								= void				(__fastcall*)	(PRKDPC, PKDEFERRED_ROUTINE, PVOID);
using pKeInitializeTimer							= void				(__fastcall*)	(PKTIMER);
using pKeSetTimer									= BOOLEAN			(__fastcall*)	(PKTIMER, LARGE_INTEGER, PKDPC);
using pExAcquireResourceExclusiveLite				= BOOLEAN			(__fastcall*)	(_Inout_ _Requires_lock_not_held_(*_Curr_)	_When_(return != 0, _Acquires_exclusive_lock_(*_Curr_))	PERESOURCE Resource, _In_ _Literal_ BOOLEAN Wait);
using pRtlRandomEx									= ULONG				(__fastcall*)	(PULONG Seed);
using pExReleaseResourceLite						= void				(__fastcall*)	(_Inout_ PERESOURCE Resource);
using pExDeleteLookasideListEx						= void				(__fastcall*)	(_Inout_ PLOOKASIDE_LIST_EX Lookaside);
using pExInitializeLookasideListEx					= NTSTATUS			(__fastcall*)	(PLOOKASIDE_LIST_EX, PALLOCATE_FUNCTION_EX, PFREE_FUNCTION_EX, POOL_TYPE, ULONG, SIZE_T, ULONG, USHORT);
using pMmIsAddressValid								= BOOLEAN			(__fastcall*)	(_In_ PVOID VirtualAddress);
using pRtlLookupElementGenericTableAvl				= PVOID				(__fastcall*)	(PRTL_AVL_TABLE, PVOID);
using pRtlDeleteElementGenericTableAvl				= BOOLEAN			(__fastcall*)	(PRTL_AVL_TABLE, PVOID);
using pKeGenericCallDpc								= void				(__fastcall*)	(PKDEFERRED_ROUTINE, PVOID);
using pKeSignalCallDpcDone							= void				(__fastcall*)	(PVOID);
using pKeSignalCallDpcSynchronize					= LOGICAL			(__fastcall*)	(PVOID);
using pKeGetCurrentProcessorNumberEx				= ULONG				(__fastcall*)	(PPROCESSOR_NUMBER);
using pMmAllocateContiguousMemorySpecifyCache		= PVOID				(__fastcall*)	(SIZE_T, PHYSICAL_ADDRESS, PHYSICAL_ADDRESS, PHYSICAL_ADDRESS, MEMORY_CACHING_TYPE);
using pMmFreeContiguousMemorySpecifyCache			= void				(__fastcall*)	(PVOID, SIZE_T, MEMORY_CACHING_TYPE);
using pIoGetCurrentProcess							= PEPROCESS			(__fastcall*)	(VOID);
using pMmGetVirtualForPhysical2						= PVOID				(__fastcall*)	(PHYSICAL_ADDRESS);
using pKeQueryActiveProcessorCountEx				= ULONG				(__fastcall*)	(USHORT);
using pKeGetProcessorNumberFromIndex				= NTSTATUS			(__fastcall*)	(ULONG, PPROCESSOR_NUMBER);
using pKeSetSystemGroupAffinityThread				= VOID				(__fastcall*)	(PGROUP_AFFINITY, PGROUP_AFFINITY);
using pKeRevertToUserGroupAffinityThread			= VOID				(__fastcall*)	(PGROUP_AFFINITY);
using pMmFreeContiguousMemory						= VOID				(__fastcall*)   (PVOID);
using pZwFreeVirtualMemory							= NTSTATUS			(__fastcall*)	(HANDLE, PVOID*, PSIZE_T, ULONG);
using pZwProtectVirtualMemory						= NTSTATUS			(__fastcall*)	(HANDLE, PVOID* ,PSIZE_T, ULONG, PULONG);
using pKeStackAttachProcess							= VOID				(__fastcall*)	(PRKPROCESS, PRKAPC_STATE);
using pKeUnstackDetachProcess						= VOID				(__fastcall*)	(PRKAPC_STATE);
using pMmAllocatePagesForMdlEx						= PMDL				(__fastcall*)	(PHYSICAL_ADDRESS, PHYSICAL_ADDRESS, PHYSICAL_ADDRESS, SIZE_T, MEMORY_CACHING_TYPE, ULONG);
using pMmProtectMdlSystemAddress					= NTSTATUS			(__fastcall*)	(PMDL, ULONG);
using pIoAllocateMdl								= PMDL				(__fastcall*)	(PVOID, ULONG, BOOLEAN, BOOLEAN, PIRP);
using pMmBuildMdlForNonPagedPool					= VOID				(__fastcall*)	(PMDL);
using pMmMapLockedPagesSpecifyCache					= PVOID				(__fastcall*)	(PMDL, _In_ __drv_strictType(KPROCESSOR_MODE / enum _MODE, __drv_typeConst)	KPROCESSOR_MODE, MEMORY_CACHING_TYPE, PVOID, ULONG, ULONG);
using pRtlInitAnsiString							= VOID				(__fastcall*)	(PANSI_STRING, PCSZ);
using pRtlAnsiStringToUnicodeString					= NTSTATUS			(__fastcall*)	(_When_(AllocateDestinationString, _Out_ _At_(DestinationString->Buffer, __drv_allocatesMem(Mem)))	_When_(!AllocateDestinationString, _Inout_)	PUNICODE_STRING DestinationString, _In_ PCANSI_STRING SourceString, _In_ BOOLEAN AllocateDestinationString);
using pRtlMultiByteToUnicodeN                       = NTSTATUS          (__fastcall*)   (_Out_writes_bytes_to_(MaxBytesInUnicodeString, *BytesInUnicodeString) PWCH UnicodeString, _In_ ULONG MaxBytesInUnicodeString, _Out_opt_ PULONG BytesInUnicodeString, _In_reads_bytes_(BytesInMultiByteString) const CHAR* MultiByteString, _In_ ULONG BytesInMultiByteString);
using pExGetHeapFromVA								= ULONG_PTR			(__fastcall*)	(ULONG_PTR VirtualAddrss);
using pMiDeterminePoolType							= __int64			(__fastcall*)	(unsigned __int64 a1);
using pZwOpenSymbolicLinkObject						= NTSTATUS			(__fastcall*)	(_Out_ PHANDLE LinkHandle, _In_ ACCESS_MASK DesiredAccess, _In_ POBJECT_ATTRIBUTES ObjectAttributes);
using pZwQuerySymbolicLinkObject					= NTSTATUS			(__fastcall*)	(_In_ HANDLE LinkHandle, _Inout_ PUNICODE_STRING LinkTarget, _Out_opt_ PULONG ReturnedLength);
using pIoQueryFileDosDeviceName						= NTSTATUS			(__fastcall*)	(_In_  PFILE_OBJECT FileObject, _Out_ POBJECT_NAME_INFORMATION* ObjectNameInformation);
using pPsGetAllocatedFullProcessImageName			= __int64			(__fastcall*)	(__int64 EPROCESS, __int64* PUNCODESTRING);
using pRtlTimeToTimeFields							= VOID				(__fastcall*)	(_In_ PLARGE_INTEGER Time, _Out_ PTIME_FIELDS TimeFields);
using pMmAllocateContiguousMemory					= PVOID				(__fastcall*)	(_In_ SIZE_T NumberOfBytes, _In_ PHYSICAL_ADDRESS HighestAcceptableAddress);
using pW32GetUserSessionState						= __int64			(__fastcall*)	();
using pValidateHwnd									= __int64			(__fastcall*)	(__int64 hWnd);
using pGetDisplayAffinity							= __int64			(__fastcall*)	(__int64 tagWND, DWORD* a2);
using pGetSharedPropForFilteredProcesses			= __int64			(__fastcall*)	(__int64 tagWND, __int16 a2);
using pIsTopLevelWindow								= bool				(__fastcall*)	(__int64 tagWND);
using pZwOpenDirectoryObject						= NTSTATUS			(__fastcall*)	(_Out_ PHANDLE DirectoryHandle, _In_ ACCESS_MASK DesiredAccess, _In_ POBJECT_ATTRIBUTES ObjectAttributes);
using pZwQueryDirectoryFile							= NTSTATUS			(__fastcall*)	(_In_ HANDLE FileHandle, _In_opt_ HANDLE Event, _In_opt_ PIO_APC_ROUTINE ApcRoutine, _In_opt_ PVOID ApcContext, _Out_ PIO_STATUS_BLOCK IoStatusBlock, _Out_writes_bytes_(Length) PVOID FileInformation, _In_ ULONG Length, _In_ FILE_INFORMATION_CLASS FileInformationClass, _In_ BOOLEAN ReturnSingleEntry, _In_opt_ PUNICODE_STRING FileName, _In_ BOOLEAN RestartScan);
using pZwWaitForSingleObject						= NTSTATUS			(__fastcall*)	(_In_ HANDLE Handle, _In_ BOOLEAN Alertable, _In_opt_ PLARGE_INTEGER Timeout);
using pObReferenceObjectByName						= NTSTATUS			(__fastcall*)	(__in PUNICODE_STRING ObjectName, __in ULONG Attributes, __in_opt PACCESS_STATE AccessState, __in_opt ACCESS_MASK DesiredAccess, __in POBJECT_TYPE ObjectType, __in KPROCESSOR_MODE AccessMode, __inout_opt PVOID ParseContext, __out PVOID* Object);
using pFwpsCalloutRegister3							= NTSTATUS			(__fastcall*)	(_Inout_ void* deviceObject, _In_ PVOID callout, _Out_opt_ UINT32* calloutId);
using pFwpmEngineOpen0								= NTSTATUS			(__fastcall*)	(_In_opt_ const wchar_t* serverName, _In_ UINT32 authnService, _In_opt_ SEC_WINNT_AUTH_IDENTITY_W* authIdentity, PVOID session, _Out_ HANDLE* engineHandle);
using pFwpmTransactionBegin0						= NTSTATUS			(__fastcall*)	(_In_ _Acquires_lock_(_Curr_)HANDLE engineHandle, _In_ UINT32 flags);
using pFwpmCalloutAdd0								= NTSTATUS			(__fastcall*)	(_In_ HANDLE engineHandle, PVOID callout, _In_opt_ PSECURITY_DESCRIPTOR sd, _Out_opt_ UINT32* id);
using pFwpmFilterAdd0								= NTSTATUS			(__fastcall*)	(_In_ HANDLE engineHandle, PVOID filter, _In_opt_ PSECURITY_DESCRIPTOR sd, _Out_opt_ UINT64* id);
using pFwpmTransactionCommit0						= NTSTATUS			(__fastcall*)	(_In_ _Releases_lock_(_Curr_)HANDLE engineHandle);
using pFwpmFilterDeleteById0						= NTSTATUS			(__fastcall*)	(_In_ HANDLE engineHandle, _In_ UINT64 id);
using pFwpmCalloutDeleteById0						= NTSTATUS			(__fastcall*)	(_In_ HANDLE engineHandle, _In_ UINT32 id);
using pFwpsCalloutUnregisterById0					= NTSTATUS			(__fastcall*)	(_In_ const UINT32 calloutId);
using pFwpmEngineClose0								= NTSTATUS			(__fastcall*)	(_Inout_ HANDLE engineHandle);
using pGreProtectSpriteContent						= __int64			(__fastcall*)	(__int64 EquleZero, __int64 hWnd, int EquleOne, char Equle0x11);
using pGre_Base_Globals								= __int64			(__fastcall*)	();
using pRtlLookupElementGenericTable					= PVOID				(__fastcall*)	(PRTL_GENERIC_TABLE Table, PVOID Buffer);
using pRtlDeleteElementGenericTable					= BOOLEAN			(__fastcall*)	(PRTL_GENERIC_TABLE Table, PVOID Buffer);
using pDirectComposition_CCriticalSection_AcquireExclusive = void		(__fastcall*)	(PERESOURCE Resource);
using pW32ReleasePushLockExclusive					= void				(__fastcall*)	(struct W32_PUSH_LOCK*);
using pDirectComposition_CCriticalSection_TryAcquireExclusive =	bool	(__fastcall*)	(PERESOURCE Resource);
using pDWMSPRITEREF									= ULONG64 *			(__fastcall*)	(ULONG64* a1, ULONG64 a2);
using phspLookupWindow								= __int64			(__fastcall*)	(VOID* a1);
using pHmgLock										= __int64			(__fastcall*)	(unsigned int a1, char a2);
using pHmgLock_26H1		 							= __int64			(__fastcall*)	(__int64 a1, unsigned int a2, char a3, int a4);
using pHmgUnlock									= bool				(__fastcall*)	(unsigned int a1);
using pHmgLockEx									= __int64			(__fastcall*)	(unsigned int a1, char a2, int a3);
using pSGDGetSessionState							= __int64			(__fastcall*)	();
using pMouseClassServiceCallback					= __int64**			(__fastcall*)	(PDEVICE_OBJECT DeviceObject, PMOUSE_INPUT_DATA InputDataStart, PMOUSE_INPUT_DATA InputDataEnd, PULONG InputDataConsumed);
using pKeyboardClassServiceCallback					= __int64**			(__fastcall*)	(PDEVICE_OBJECT DeviceObject, PKEYBOARD_INPUT_DATA InputDataStart, PKEYBOARD_INPUT_DATA InputDataEnd, PULONG InputDataConsumed);
using pWPP_RECORDER_SF_								= __int64			(__fastcall*)	(__int64 a1, unsigned __int8 a2, unsigned int a3, unsigned __int16 a4);
using pKeAcquireSpinLockAtDpcLevel					= void				(__fastcall*)	(PKSPIN_LOCK SpinLock);
using pMouseClassDequeueRead						= ULONG64*			(__fastcall*)	(__int64 a1);
using pWPP_RECORDER_SF_qqLLqq						= __int64			(__fastcall*)	(__int64 a1, ULONG a2, ULONG a3, ULONG a4, __int64 a5, ...);
using pWPP_RECORDER_SF_qqiL							= __int64			(__fastcall*)	(__int64 a1, ULONG a2, ULONG a3, ULONG a4, __int64 a5, ...);
using pWPP_RECORDER_SF_qL							= __int64			(__fastcall*)	(__int64 a1, ULONG a2, ULONG a3, ULONG a4, __int64 a5, ...);
using pWPP_RECORDER_SF_qLL							= __int64			(__fastcall*)	(__int64 a1, ULONG a2, ULONG a3, unsigned __int16 a4, __int64 a5, ...);
using pWPP_RECORDER_SF_qLqq							= __int64			(__fastcall*)	(__int64 a1, int a2, int a3, unsigned __int16 a4, __int64 a5, ...);
using pWPP_RECORDER_SF_qlqqd						= __int64			(__fastcall*)	(__int64 a1, ULONG a2, ULONG a3, ULONG a4, __int64 a5, ...);
using pMouseClassReadCopyData						= __int64			(__fastcall*)	(__int64 a1, ULONG64* a2);
using pKeReleaseSpinLockFromDpcLevel				= void				(__fastcall*)	(PKSPIN_LOCK SpinLock);
using pIofCompleteRequest							= void				(__fastcall*)	(PIRP Irp, CCHAR PriorityBoost);
using pIoReleaseRemoveLockEx						= void				(__fastcall*)	(PIO_REMOVE_LOCK RemoveLock, PVOID Tag, ULONG RemlockSize);
using pKfRaiseIrql									= KIRQL				(__fastcall*)	(KIRQL NewIrql);
using pKeLowerIrql									= KIRQL				(__fastcall*)	(KIRQL NewIrql);
using pKeyboardClassDequeueRead						= ULONG64*			(__fastcall*)	(__int64 a1);
using pKeyboardClassReadCopyData					= __int64			(__fastcall*)	(__int64 a1, ULONG64* a2);
using pObReferenceObjectByHandle					= NTSTATUS			(__fastcall*)	(_In_ HANDLE Handle, _In_ ACCESS_MASK DesiredAccess, _In_opt_ POBJECT_TYPE ObjectType, _In_ KPROCESSOR_MODE AccessMode, _Out_ PVOID* Object, _Out_opt_ POBJECT_HANDLE_INFORMATION HandleInformation);
using pPsSuspendThread								= __int64			(__fastcall*)	(PETHREAD ETHREAD, ULONG* a2);
using pPspGetContextThreadInternal					= __int64			(__fastcall*)	(PETHREAD a1, __int64 a2, char a3, char a4, char a5);
using pPspSetContextThreadInternal					= __int64			(__fastcall*)	(PETHREAD Thread, __int64 a2, char a3, char a4, char a5);
using pPsMultiResumeThread							= __int64			(__fastcall*)	(PETHREAD a1, ULONG* a2, unsigned int a3);
using pRtlCreateUserThread							= __int64			(__fastcall*)	(IN HANDLE ProcessHandle, IN PSECURITY_DESCRIPTOR SecurityDescriptor, IN bool CreateSuspended, IN ULONG StackZeroBits, IN OUT PULONG StackReserved, IN OUT PULONG StackCommit, IN PVOID StartAddress, IN PVOID StartParameter, OUT HANDLE ThreadHandle, OUT PVOID ClientID);
using pPiDqSerializationWrite						= NTSTATUS			(__fastcall*)	(memcpy_safe* a1, void* Source, unsigned int size);
using pZwQueryVirtualMemory							= NTSTATUS			(__fastcall*)	(_In_ HANDLE ProcessHandle, _In_opt_ PVOID BaseAddress, _In_ MEMORY_INFORMATION_CLASS MemoryInformationClass, _Out_writes_bytes_(MemoryInformationLength) PVOID MemoryInformation, _In_ SIZE_T MemoryInformationLength, _Out_opt_ PSIZE_T ReturnLength);
using pKeLeaveCriticalRegion						= void				(__fastcall*)	(void);
using pMmCreateKernelStack							= __int64			(__fastcall*)	(unsigned int a1, unsigned int a2, __int64 a3);
using pMmCreateKernelStack_WIN1124H2				= __int64			(__fastcall*)	(int* a1);
using pMmDeleteKernelStack							= __int64			(__fastcall*)	(__int64 a1, __int64 a2);
using pIoCreateFile									= NTSTATUS			(__fastcall*)	(_Out_ PHANDLE FileHandle, _In_  ACCESS_MASK DesiredAccess, _In_  POBJECT_ATTRIBUTES ObjectAttributes, _Out_ PIO_STATUS_BLOCK IoStatusBlock, _In_opt_ PLARGE_INTEGER AllocationSize, _In_  ULONG FileAttributes, _In_  ULONG ShareAccess, _In_  ULONG Disposition, _In_  ULONG CreateOptions, _In_opt_ PVOID EaBuffer, _In_  ULONG EaLength, _In_  CREATE_FILE_TYPE CreateFileType, _In_opt_ PVOID InternalParameters, _In_  ULONG Options);
using pZwSetInformationFile							= NTSTATUS			(__fastcall*)	(_In_ HANDLE FileHandle, _Out_ PIO_STATUS_BLOCK IoStatusBlock, _In_reads_bytes_(Length) PVOID FileInformation, _In_ ULONG Length, _In_ FILE_INFORMATION_CLASS FileInformationClass);
using pMmAllocateIndependentPages					= __int64			(__fastcall*)	(unsigned __int64 a1, int a2);
using pMmFreeIndependentPages						= __int64			(__fastcall*)	(unsigned __int64 a1, unsigned __int64 a2);
using pMmSetPageProtection							= char				(__fastcall*)	(unsigned __int64 a1, unsigned __int64 a2, unsigned int a3);
using pKeDelayExecutionThread						= NTSTATUS			(__fastcall*)	(_In_ KPROCESSOR_MODE WaitMode, _In_ BOOLEAN Alertable, _In_ PLARGE_INTEGER Interval);
using pDxgkGetDeviceState							= __int64			(__fastcall*)	(__int64 a1);
using pNtGdiDdDDIGetDeviceState						= __int64			(__fastcall*)	(__int64 a1);
using pKeUpdateTotalCyclesCurrentThread				= __int64			(__fastcall*)	(__int64 a1, __int64 a2);
using pPsGetCurrentThreadProcess					= _KPROCESS *		(__fastcall*)	(void);
using pPsGetProcessPeb								= __int64			(__fastcall*)	(__int64 a1);
using pKeRegisterBoundCallback						= PVOID				(__fastcall*)	(_In_ PBOUND_CALLBACK CallbackRoutine);
using pKeDeregisterBoundCallback					= NTSTATUS			(__fastcall*)	(	_In_ PVOID Handle);
using pGetAsyncKeyState								= __int16			(__fastcall*)	(unsigned int a1);
using pExAllocatePool2								= PVOID				(__fastcall*)	(_In_ POOL_FLAGS Flags, _In_ SIZE_T NumberOfBytes, _In_ ULONG Tag);
using pIoAllocateIrp								= PIRP				(__fastcall*)	(_In_ CCHAR StackSize, _In_ BOOLEAN ChargeQuota);
using pZwWriteFile									= NTSTATUS			(__fastcall*)	(_In_ HANDLE FileHandle, _In_opt_ HANDLE Event, _In_opt_ PIO_APC_ROUTINE ApcRoutine, _In_opt_ PVOID ApcContext, _Out_ PIO_STATUS_BLOCK IoStatusBlock, _In_reads_bytes_(Length) PVOID Buffer, _In_ ULONG Length, _In_opt_ PLARGE_INTEGER ByteOffset, _In_opt_ PULONG Key);
using pMmProbeAndLockPages							= VOID				(__fastcall*)	(_Inout_ PMDL MemoryDescriptorList, _In_ KPROCESSOR_MODE AccessMode, _In_ LOCK_OPERATION Operation);
using pMmUnlockPages								= VOID				(__fastcall*)	(_Inout_ PMDL MemoryDescriptorList);
using pIoFreeMdl									= VOID				(__fastcall*)	(PMDL Mdl);
using pIoFreeIrp									= VOID				(__fastcall*)	(PIRP Irp);
using pPsReferenceProcessFilePointer				= NTSTATUS			(__fastcall*)	(IN PEPROCESS Process, OUT PVOID* pFilePointer);
using pPsGetProcessWow64Process						= __int64			(__fastcall*)	(__int64 a1);
using pIoGetDeviceObjectPointer						= NTSTATUS			(__fastcall*)	(PUNICODE_STRING ObjectName, ACCESS_MASK DesiredAccess, PFILE_OBJECT* FileObject, PDEVICE_OBJECT* DeviceObject);
using pIoGetLowerDeviceObject						= PDEVICE_OBJECT	(__fastcall*)	(PDEVICE_OBJECT  DeviceObject);
using pIoGetDevicePropertyData						= NTSTATUS			(__fastcall*)	(	_In_ PDEVICE_OBJECT     Pdo,	_In_ CONST DEVPROPKEY* PropertyKey,	_In_ LCID               Lcid,	_Reserved_ ULONG        Flags,	_In_ ULONG              Size,	_Out_writes_bytes_to_(Size, *RequiredSize)	PVOID             Data,	_Out_ PULONG            RequiredSize,	_Out_ PDEVPROPTYPE      Type);

using pRaidUnitRegisterInterfaces					= __int64			(__fastcall*)	(__int64);
using pDiskEnableDisableFailurePrediction			= __int64			(__fastcall*)	(__int64, char);
using pIoEnumerateDeviceObjectList					= NTSTATUS			(__fastcall*)	(PDRIVER_OBJECT DriverObject, PDEVICE_OBJECT* DeviceObjectList, ULONG DeviceObjectListSize, PULONG ActualNumberDeviceObjects);
using pRtlStringCbPrintfW							= NTSTATUS			(__fastcall*)	(NTSTRSAFE_PWSTR  pszDest, size_t cbDest, NTSTRSAFE_PCWSTR pszFormat, ...);
using pIoGetDeviceObjectPointer						= NTSTATUS			(__fastcall*)	(_In_  PUNICODE_STRING ObjectName, _In_  ACCESS_MASK DesiredAccess, _Out_ PFILE_OBJECT* FileObject, _Out_ PDEVICE_OBJECT* DeviceObject);
using pndisDummyIrpHandler							= __int64			(__fastcall*)	(struct _DEVICE_OBJECT*, struct _IRP*);


using pKeQueryTimeIncrement							= ULONG				(__fastcall*)	(VOID);
using pRtlInitString								= VOID				(__fastcall*)	(_Out_ PSTRING DestinationString, _In_opt_z_ __drv_aliasesMem PCSZ SourceString);
using pMmMapIoSpace									= PVOID				(__fastcall*)	(PHYSICAL_ADDRESS PhysicalAddress, SIZE_T NumberOfBytes, MEMORY_CACHING_TYPE CacheType);

using pApiSetEditionCreateDesktopEntryPoint = __int64(__fastcall*) (__int64 a1, __int64 a2, __int64 a3, unsigned int a4, int a5, int a6);
using pW32GetWin32kBaseApiSetTable = __int64(__fastcall*)(void);
using pNtUserCreateDesktopEx = __int64(__fastcall*) (__int64, __int64, __int64, unsigned int, int, int);

using pSiGetBiosSystemDisk = __int64(__fastcall*) (wchar_t** a1);


typedef struct _SE_FILE_CACHE_CLAIM_INFORMATION
{
	ULONG Size;
	PVOID Claim;
} SE_FILE_CACHE_CLAIM_INFORMATION, * PSE_FILE_CACHE_CLAIM_INFORMATION;

typedef struct _SE_SET_FILE_CACHE_INFORMATION
{
	ULONG Size;
	UNICODE_STRING CatalogDirectoryPath;
	SE_FILE_CACHE_CLAIM_INFORMATION OriginClaimInfo;
} SE_SET_FILE_CACHE_INFORMATION, * PSE_SET_FILE_CACHE_INFORMATION;

typedef enum _SE_SIGNING_LEVEL_R3 {
	SeSigningLevelUntrusted = 0,
	SeSigningLevelUnsigned = 1,
	SeSigningLevelEnterprise = 2,
	SeSigningLevelDeveloper = 3,
	SeSigningLevelAuthenticode = 4,
	SeSigningLevelStore = 5,
	SeSigningLevelAntimalware = 6,
	SeSigningLevelMicrosoft = 7,
	SeSigningLevelDynamicCode = 8,
	SeSigningLevelWindows = 9,
	SeSigningLevelProtectedProcess = 10,
	SeSigningLevelProtectedLight = 11,
	SeSigningLevelWindowsTcb = 12,
	SeSigningLevelMax = 13
} SE_SIGNING_LEVEL_R3;
using pNtSetCachedSigningLevel2						= NTSTATUS			(__fastcall*)	(ULONG Flags,SE_SIGNING_LEVEL InputSigningLevel,PHANDLE SourceFiles,ULONG SourceFileCount,HANDLE TargetFile,SE_SET_FILE_CACHE_INFORMATION* CacheInformation);

class Gloable_HWID
{
public:
	static Gloable_HWID& get()
	{
		static Gloable_HWID Temp;
		return Temp;
	}

	virtual NTSTATUS BeginVTableFunction(ULONG64 arg1, ULONG64 arg2, ULONG64 arg3, ULONG64 arg4);

	virtual bool GloableInit();

	virtual NTSTATUS EndVTableFunction(ULONG64 arg1, ULONG64 arg2, ULONG64 arg3, ULONG64 arg4);

	pRaidUnitRegisterInterfaces				fn_RaidUnitRegisterInterfaces				= nullptr;
	pDiskEnableDisableFailurePrediction		fn_DiskEnableDisableFailurePrediction		= nullptr;
	pIoEnumerateDeviceObjectList			fn_IoEnumerateDeviceObjectList				= nullptr;
	pRtlStringCbPrintfW						fn_RtlStringCbPrintfW						= nullptr;
	pIoGetDeviceObjectPointer				fn_IoGetDeviceObjectPointer					= nullptr;
	pndisDummyIrpHandler					fn_ndisDummyIrpHandler						= nullptr;
	pKeQueryTimeIncrement					fn_KeQueryTimeIncrement						= nullptr;
	pRtlInitString							fn_RtlInitString							= nullptr;
	pMmMapIoSpace							fn_MmMapIoSpace								= nullptr;

	uintptr_t* GVar_ndisGlobalFilterList = nullptr;
	uintptr_t* GVar_ndisMiniDriverList = nullptr;
	uintptr_t* GVar_WmipSMBiosTablePhysicalAddress = nullptr;
	uintptr_t* GVar_WmipSMBiosTableLength = nullptr;
	uintptr_t* GVar_ExpBootEnvironmentInformation = nullptr;

	SIZE_T Off_storport_RAID_UNIT_EXTENSION_SerialNumber		= NULL;
	SIZE_T Off_storport_RAID_UNIT_EXTENSION_Identity			= NULL;
	SIZE_T Off_storport_STOR_IDENTITY_SerialNumber				= NULL;
	SIZE_T Off_Storport_RAID_UNIT_EXTENSION_TelemetryExtension	= NULL;
	SIZE_T Off_Storport_TELEMETRY_UNIT_EXTENSION_Flags			= NULL;
	SIZE_T Off_storport_RAID_UNIT_EXTENSION_VendorId			= NULL;
	SIZE_T Off_storport_RAID_UNIT_EXTENSION_ProductId			= NULL;

	SIZE_T Off_NDIS_FILTER_BLOCK_NextFilter						= NULL;
	SIZE_T Off_NDIS_FILTER_BLOCK_FilterInstanceName				= NULL;
	SIZE_T Off_NDIS_FILTER_BLOCK_IfBlock						= NULL;
	SIZE_T Off_NDIS_IF_BLOCK_ifPhysAddress						= NULL;
	SIZE_T Off_IF_PHYSICAL_ADDRESS_LH_Address					= NULL;
	SIZE_T Off_IF_PHYSICAL_ADDRESS_LH_Length					= NULL;
	SIZE_T Off_NDIS_IF_BLOCK_PermanentPhysAddress				= NULL;

private:

};

class Gloable_KM
{
public:
	static Gloable_KM& get()
	{
		static Gloable_KM Temp;
		return Temp;
	}

	virtual NTSTATUS BeginVTableFunction(ULONG64 arg1, ULONG64 arg2, ULONG64 arg3, ULONG64 arg4);

	virtual bool GloableInit();

	virtual NTSTATUS EndVTableFunction(ULONG64 arg1, ULONG64 arg2, ULONG64 arg3, ULONG64 arg4);


	pMouseClassServiceCallback				fn_MouseClassServiceCallback = nullptr;
	pKeyboardClassServiceCallback			fn_KeyboardClassServiceCallback = nullptr;

	pMouseClassDequeueRead fn_MouseClassDequeueRead = nullptr;
	pMouseClassReadCopyData fn_MouseClassReadCopyData = nullptr;

	pWPP_RECORDER_SF_ fn_WPP_RECORDER_SF_ = nullptr;
	pWPP_RECORDER_SF_qqLLqq fn_WPP_RECORDER_SF_qqLLqq = nullptr;
	pWPP_RECORDER_SF_qqiL fn_WPP_RECORDER_SF_qqiL = nullptr;
	pWPP_RECORDER_SF_qL fn_WPP_RECORDER_SF_qL = nullptr;
	pWPP_RECORDER_SF_qLL fn_WPP_RECORDER_SF_qLL = nullptr;
	pWPP_RECORDER_SF_qLqq fn_WPP_RECORDER_SF_qLqq = nullptr;
	pWPP_RECORDER_SF_qlqqd fn_WPP_RECORDER_SF_qlqqd = nullptr;

	uintptr_t* Gvar_WPP_RECORDER_INITIALIZED = nullptr;
	uintptr_t* Gvar_WPP_GLOBAL_Control = nullptr;

	pKeyboardClassDequeueRead				fn_KeyboardClassDequeueRead = nullptr;
	pKeyboardClassReadCopyData				fn_KeyboardClassReadCopyData = nullptr;

	pWPP_RECORDER_SF_ kfn_WPP_RECORDER_SF_ = nullptr;
	pWPP_RECORDER_SF_qqLLqq kfn_WPP_RECORDER_SF_qqLLqq = nullptr;
	pWPP_RECORDER_SF_qqiL kfn_WPP_RECORDER_SF_qqiL = nullptr;
	pWPP_RECORDER_SF_qL kfn_WPP_RECORDER_SF_qL = nullptr;
	pWPP_RECORDER_SF_qLL kfn_WPP_RECORDER_SF_qLL = nullptr;
	pWPP_RECORDER_SF_qLqq kfn_WPP_RECORDER_SF_qLqq = nullptr;
	pWPP_RECORDER_SF_qlqqd kfn_WPP_RECORDER_SF_qlqqd = nullptr;

	uintptr_t* Gvar_kWPP_RECORDER_INITIALIZED = nullptr;
	uintptr_t* Gvar_kWPP_GLOBAL_Control = nullptr;


private:



};

class Gloable_1_GVar
{
public:
	static Gloable_1_GVar& get()
	{
		static Gloable_1_GVar Temp;
		return Temp;
	}

	virtual NTSTATUS BeginVTableFunction(ULONG64 arg1, ULONG64 arg2, ULONG64 arg3, ULONG64 arg4);

	virtual bool GloableInit();

	virtual NTSTATUS EndVTableFunction(ULONG64 arg1, ULONG64 arg2, ULONG64 arg3, ULONG64 arg4);

	uintptr_t* GVar_pPspNotifyEnableMask				= nullptr;
	uintptr_t* GVar_pMmPfnDatabase						= nullptr;
	uintptr_t* GVar_pPspCidTable						= nullptr;
	uintptr_t* GVar_pKernelHashBucketList				= nullptr;
	uintptr_t* GVar_pHashCacheLock						= nullptr;
	uintptr_t* GVar_CiEaCacheLookasideList				= nullptr;
	uintptr_t* GVar_pMmUnloadedDrivers					= nullptr;
	uintptr_t* GVar_pMmLastUnloadedDriver				= nullptr;
	uintptr_t* GVar_pPiDDBLock							= nullptr;
	uintptr_t* GVat_pPiDDBCacheTable					= nullptr;
	uintptr_t* GVat_pNtBuildNumber						= nullptr;
	uintptr_t* Gvar_pMmSystemRangeStart					= nullptr;
	uintptr_t* Gvar_pMiState							= nullptr;
	uintptr_t* Gvar_pMmSizeOfPagedPoolInBytes			= nullptr;
	uintptr_t* Gvar_pPoolBigPageTable					= nullptr;
	uintptr_t* Gvar_pPoolBigPageTableSize				= nullptr;
	uintptr_t* Gvar_pExPoolState						= nullptr;
	uintptr_t* Gvar_pPsInitialSystemProcess				= nullptr;
	uintptr_t* Gvar_pKdPitchDebugger					= nullptr;
	uintptr_t* Gvar_pKdDebuggerEnabled					= nullptr;
	uintptr_t* Gvar_pKdpDebugRoutineSelect				= nullptr;
	uintptr_t* Gvar_pKdpBreakpointTable					= nullptr;
	uintptr_t* Gvar_pKdAutoEnableOnEvent				= nullptr;
	uintptr_t* Gvar_pKdPreviouslyEnabled				= nullptr;
	uintptr_t* Gvar_pKdBlockEnable						= nullptr;
	uintptr_t* Gvar_pKdDebuggerNotPresent				= nullptr;
	uintptr_t* Gvar_pPsLoadedModuleList					= nullptr;
	uintptr_t* Gvar_pRtlpDebugPrintCallbackList			= nullptr;

	ULONG64 CIBase{};
	ULONG64 CISize{};

private:


};

class Gloable_F1
{
public:
	static Gloable_F1& get()
	{
		static Gloable_F1 Temp;
		return Temp;
	}


private:


};

class Gloable
{
public:

	static Gloable& get()
	{
		static Gloable Temp;
		return Temp;
	}

	virtual NTSTATUS BeginVTableFunction(ULONG64 arg1, ULONG64 arg2, ULONG64 arg3, ULONG64 arg4);

	virtual bool GloableInit();

	virtual bool PPLinitialize();

	virtual bool GloableInit2();

	RTL_OSVERSIONINFOEXW Gvar_version{};

	PDRIVER_OBJECT m_DriverObject{};
	PDEVICE_OBJECT m_DeviceObject{};

	PRKPROCESS oldProcess{};

	ULONG64 NtBase = NULL;
	ULONG64 NtSize = NULL;
	ULONG64 win32kbaseBase = NULL;
	ULONG64 win32kbaseSize = NULL;
	ULONG64 win32kBase = NULL;
	ULONG64 win32kSize = NULL;
	ULONG64 win32kfullBase = NULL;
	ULONG64 win32kfullSize = NULL;
	ULONG64 win32ksgdBase = NULL;
	ULONG64 win32ksgdSize = NULL;
	ULONG64 dxgkrnlBase = NULL;
	ULONG64 dxgkrnlSize = NULL;
	ULONG64 pciBase = NULL;
	ULONG64 pciSize = NULL;

	uintptr_t* Gvar_pgSharedInfo						= nullptr;
	uintptr_t* Gvar_pgpKernelHandleTable				= nullptr;
	uintptr_t* Gvar_pgSessionGlobalSlots				= nullptr;

	pW32GetUserSessionState fn_W32GetUserSessionState   = nullptr;
	pValidateHwnd fn_ValidateHwnd						= nullptr;
	pGreProtectSpriteContent fn_GreProtectSpriteContent = nullptr;
	pDWMSPRITEREF fn_DWMSPRITEREF						= nullptr;
	phspLookupWindow fn_hspLookupWindow					= nullptr;
	pHmgLock fn_HmgLock									= nullptr;
	pHmgLock_26H1 fn_HmgLock_26h1						= nullptr;
	pHmgUnlock fn_HmgUnlock								= nullptr;
	pHmgLockEx fn_HmgLockEx								= nullptr;
	pSGDGetSessionState fn_SGDGetSessionState			= nullptr;
	pGre_Base_Globals fn_Gre_Base_Globals				= nullptr;
	pDirectComposition_CCriticalSection_AcquireExclusive fn_DirectComposition_CCriticalSection_AcquireExclusive = nullptr;
	pDirectComposition_CCriticalSection_TryAcquireExclusive fn_DirectComposition_CCriticalSection_TryAcquireExclusive = nullptr;
	pW32ReleasePushLockExclusive fn_W32ReleasePushLockExclusive = nullptr;
	pGetDisplayAffinity fn_GetDisplayAffinity			= nullptr;
	pIsTopLevelWindow fn_IsTopLevelWindow				= nullptr;
	pGetSharedPropForFilteredProcesses fn_GetSharedPropForFilteredProcesses = nullptr;
	pW32GetWin32kBaseApiSetTable fn_W32GetWin32kBaseApiSetTable = nullptr;

	RSAI_PRIVATE Gloablepri;

	pGetAsyncKeyState fn_GetAsyncKeyState = nullptr;

	pApiSetEditionCreateDesktopEntryPoint fn_ApiSetEditionCreateDesktopEntryPoint = nullptr;
	pNtUserCreateDesktopEx fn_NtUserCreateDesktopEx = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_PsGetNextProcessThread{};
	pPsGetNextProcessThread					fn_PsGetNextProcessThread					= nullptr;
	RSAI_ENCRYPT_DATA enc_fn_PsQueryThreadStartAddress{};
	pPsQueryThreadStartAddress				fn_PsQueryThreadStartAddress				= nullptr;
	RSAI_ENCRYPT_DATA enc_fn_PsGetProcessSectionBaseAddress{};
	pPsGetProcessSectionBaseAddress			fn_PsGetProcessSectionBaseAddress			= nullptr;
	RSAI_ENCRYPT_DATA enc_fn_DbgPrintEx{};
	static inline pDbgPrintEx				fn_DbgPrintEx								= nullptr;
	RSAI_ENCRYPT_DATA enc_fn_RtlGetVersion{};
	pRtlGetVersion							fn_RtlGetVersion							= nullptr;
	RSAI_ENCRYPT_DATA enc_fn_MmGetPhysicalAddress{};
	pMmGetPhysicalAddress					fn_MmGetPhysicalAddress						= nullptr;
	RSAI_ENCRYPT_DATA enc_fn_MmCopyMemory{};
	pMmCopyMemory							fn_MmCopyMemory								= nullptr;

	RSAI_ENCRYPT_DATA enc_fn_MmMapIoSpaceEx{};
	pMmMapIoSpaceEx							fn_MmMapIoSpaceEx = nullptr;
	RSAI_ENCRYPT_DATA enc_fn_MmUnmapIoSpace{};
	pMmUnmapIoSpace							fn_MmUnmapIoSpace = nullptr;
	RSAI_ENCRYPT_DATA enc_fn_PsLookupProcessByProcessId{};
	pPsLookupProcessByProcessId				fn_PsLookupProcessByProcessId = nullptr;
	RSAI_ENCRYPT_DATA enc_fn_PsGetProcessExitStatus{};
	pPsGetProcessExitStatus					fn_PsGetProcessExitStatus = nullptr;
	RSAI_ENCRYPT_DATA enc_fn_ObfDereferenceObject{};
	pObfDereferenceObject					fn_ObfDereferenceObject = nullptr;
	RSAI_ENCRYPT_DATA enc_pMmGetVirtualForPhysical{};
	PUCHAR									pMmGetVirtualForPhysical = nullptr;
	RSAI_ENCRYPT_DATA enc_fn_ZwQuerySystemInformation{};
	pZwQuerySystemInformation				fn_ZwQuerySystemInformation = nullptr;
	RSAI_ENCRYPT_DATA enc_fn_ExAllocatePool{};
	pExAllocatePool							fn_ExAllocatePool = nullptr;
	RSAI_ENCRYPT_DATA enc_fn_ExFreePoolWithTag{};
	pExFreePoolWithTag						fn_ExFreePoolWithTag = nullptr;
	RSAI_ENCRYPT_DATA enc_fn_MmCopyVirtualMemory{};
	pMmCopyVirtualMemory					fn_MmCopyVirtualMemory = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_PsGetProcessImageFileName{};
	pPsGetProcessImageFileName				fn_PsGetProcessImageFileName = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_RtlCompareUnicodeString{};
	pRtlCompareUnicodeString				fn_RtlCompareUnicodeString = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_SeLocateProcessImageName{};
	pSeLocateProcessImageName				fn_SeLocateProcessImageName = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_RtlInitUnicodeString{};
	pRtlInitUnicodeString					fn_RtlInitUnicodeString = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_PsGetProcessId{};
	pPsGetProcessId							fn_PsGetProcessId = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_ExpLookupHandleTableEntry{};
	pExpLookupHandleTableEntry				fn_ExpLookupHandleTableEntry = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_ZwCreateFile{};
	pZwCreateFile							fn_ZwCreateFile = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_ZwQueryInformationFile{};
	pZwQueryInformationFile					fn_ZwQueryInformationFile = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_ZwClose{};
	pZwClose								fn_ZwClose = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_ExAllocatePoolWithTag{};
	pExAllocatePoolWithTag					fn_ExAllocatePoolWithTag = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_ZwReadFile{};
	pZwReadFile								fn_ZwReadFile = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_ZwFlushBuffersFile{};
	pZwFlushBuffersFile						fn_ZwFlushBuffersFile = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_ZwAllocateVirtualMemory{};
	pZwAllocateVirtualMemory				fn_ZwAllocateVirtualMemory = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_KeInitializeApc{};
	pKeInitializeApc						fn_KeInitializeApc = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_KeInsertQueueApc{};
	pKeInsertQueueApc						fn_KeInsertQueueApc = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_KeWaitForSingleObject{};
	pKeWaitForSingleObject					fn_KeWaitForSingleObject = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_KeSetEvent{};
	pKeSetEvent								fn_KeSetEvent = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_KeInitializeEvent{};
	pKeInitializeEvent						fn_KeInitializeEvent = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_KeInitializeDpc{};
	pKeInitializeDpc						fn_KeInitializeDpc = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_KeInitializeTimer{};
	pKeInitializeTimer						fn_KeInitializeTimer = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_KeSetTimer{};
	pKeSetTimer								fn_KeSetTimer = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_ExAcquireResourceExclusiveLite{};
	pExAcquireResourceExclusiveLite			fn_ExAcquireResourceExclusiveLite = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_RtlRandomEx{};
	pRtlRandomEx							fn_RtlRandomEx = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_ExReleaseResourceLite{};
	pExReleaseResourceLite					fn_ExReleaseResourceLite = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_ExDeleteLookasideListEx{};
	pExDeleteLookasideListEx				fn_ExDeleteLookasideListEx = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_ExInitializeLookasideListEx{};
	pExInitializeLookasideListEx			fn_ExInitializeLookasideListEx = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_MmIsAddressValid{};
	pMmIsAddressValid						fn_MmIsAddressValid = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_RtlLookupElementGenericTableAvl{};
	pRtlLookupElementGenericTableAvl		fn_RtlLookupElementGenericTableAvl = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_RtlDeleteElementGenericTableAvl{};
	pRtlDeleteElementGenericTableAvl		fn_RtlDeleteElementGenericTableAvl = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_KeGenericCallDpc{};
	pKeGenericCallDpc						fn_KeGenericCallDpc = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_KeSignalCallDpcDone{};
	pKeSignalCallDpcDone					fn_KeSignalCallDpcDone = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_KeSignalCallDpcSynchronize{};
	pKeSignalCallDpcSynchronize				fn_KeSignalCallDpcSynchronize = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_KeGetCurrentProcessorNumberEx{};
	pKeGetCurrentProcessorNumberEx			fn_KeGetCurrentProcessorNumberEx = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_MmAllocateContiguousMemorySpecifyCache{};
	pMmAllocateContiguousMemorySpecifyCache fn_MmAllocateContiguousMemorySpecifyCache = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_MmFreeContiguousMemorySpecifyCache{};
	pMmFreeContiguousMemorySpecifyCache		fn_MmFreeContiguousMemorySpecifyCache = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_IoGetCurrentProcess{};
	pIoGetCurrentProcess					fn_IoGetCurrentProcess = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_MmGetVirtualForPhysical2{};
	pMmGetVirtualForPhysical2				fn_MmGetVirtualForPhysical = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_KeQueryActiveProcessorCountEx{};
	pKeQueryActiveProcessorCountEx			fn_KeQueryActiveProcessorCountEx = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_KeGetProcessorNumberFromIndex{};
	pKeGetProcessorNumberFromIndex			fn_KeGetProcessorNumberFromIndex = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_KeSetSystemGroupAffinityThread{};
	pKeSetSystemGroupAffinityThread			fn_KeSetSystemGroupAffinityThread = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_KeRevertToUserGroupAffinityThread{};
	pKeRevertToUserGroupAffinityThread		fn_KeRevertToUserGroupAffinityThread = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_MmFreeContiguousMemory{};
	pMmFreeContiguousMemory					fn_MmFreeContiguousMemory = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_ZwFreeVirtualMemory{};
	pZwFreeVirtualMemory					fn_ZwFreeVirtualMemory = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_ZwProtectVirtualMemory{};
	pZwProtectVirtualMemory					fn_ZwProtectVirtualMemory = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_KeStackAttachProcess{};
	pKeStackAttachProcess					fn_KeStackAttachProcess = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_KeUnstackDetachProcess{};
	pKeUnstackDetachProcess					fn_KeUnstackDetachProcess = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_MmAllocatePagesForMdlEx{};
	pMmAllocatePagesForMdlEx				fn_MmAllocatePagesForMdlEx = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_MmProtectMdlSystemAddress{};
	pMmProtectMdlSystemAddress				fn_MmProtectMdlSystemAddress = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_IoAllocateMdl{};
	pIoAllocateMdl							fn_IoAllocateMdl = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_MmBuildMdlForNonPagedPool{};
	pMmBuildMdlForNonPagedPool				fn_MmBuildMdlForNonPagedPool = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_MmMapLockedPagesSpecifyCache{};
	pMmMapLockedPagesSpecifyCache			fn_MmMapLockedPagesSpecifyCache = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_RtlInitAnsiString{};
	pRtlInitAnsiString						fn_RtlInitAnsiString = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_RtlAnsiStringToUnicodeString{};
	pRtlAnsiStringToUnicodeString			fn_RtlAnsiStringToUnicodeString = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_RtlMultiByteToUnicodeN{};
	pRtlMultiByteToUnicodeN					fn_RtlMultiByteToUnicodeN = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_ExGetHeapFromVA{};
	pExGetHeapFromVA						fn_ExGetHeapFromVA = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_MiDeterminePoolType{};
	pMiDeterminePoolType					fn_MiDeterminePoolType = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_ZwOpenSymbolicLinkObject{};
	pZwOpenSymbolicLinkObject				fn_ZwOpenSymbolicLinkObject = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_ZwQuerySymbolicLinkObject{};
	pZwQuerySymbolicLinkObject				fn_ZwQuerySymbolicLinkObject = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_IoQueryFileDosDeviceName{};
	pIoQueryFileDosDeviceName				fn_IoQueryFileDosDeviceName = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_PsGetAllocatedFullProcessImageName{};
	pPsGetAllocatedFullProcessImageName		fn_PsGetAllocatedFullProcessImageName = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_RtlTimeToTimeFields{};
	pRtlTimeToTimeFields					fn_RtlTimeToTimeFields = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_MmAllocateContiguousMemory{};
	pMmAllocateContiguousMemory				fn_MmAllocateContiguousMemory = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_ZwOpenDirectoryObject{};
	pZwOpenDirectoryObject					fn_ZwOpenDirectoryObject = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_ZwQueryDirectoryFile{};
	pZwQueryDirectoryFile					fn_ZwQueryDirectoryFile = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_ZwWaitForSingleObject{};
	pZwWaitForSingleObject					fn_ZwWaitForSingleObject = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_ObReferenceObjectByName{};
	pObReferenceObjectByName				fn_ObReferenceObjectByName = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_FwpsCalloutRegister3{};
	pFwpsCalloutRegister3					fn_FwpsCalloutRegister3 = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_FwpmEngineOpen0{};
	pFwpmEngineOpen0						fn_FwpmEngineOpen0 = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_FwpmTransactionBegin0{};
	pFwpmTransactionBegin0					fn_FwpmTransactionBegin0 = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_FwpmCalloutAdd0{};
	pFwpmCalloutAdd0						fn_FwpmCalloutAdd0 = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_FwpmFilterAdd0{};
	pFwpmFilterAdd0							fn_FwpmFilterAdd0 = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_FwpmTransactionCommit0{};
	pFwpmTransactionCommit0					fn_FwpmTransactionCommit0 = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_FwpmFilterDeleteById0{};
	pFwpmFilterDeleteById0					fn_FwpmFilterDeleteById0 = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_FwpmCalloutDeleteById0{};
	pFwpmCalloutDeleteById0					fn_FwpmCalloutDeleteById0 = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_FwpsCalloutUnregisterById0{};
	pFwpsCalloutUnregisterById0				fn_FwpsCalloutUnregisterById0 = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_FwpmEngineClose0{};
	pFwpmEngineClose0						fn_FwpmEngineClose0 = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_NtSetCachedSigningLevel2{};
	pNtSetCachedSigningLevel2				fn_NtSetCachedSigningLevel2 = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_KeAcquireSpinLockAtDpcLevel{};
	pKeAcquireSpinLockAtDpcLevel			fn_KeAcquireSpinLockAtDpcLevel = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_KeReleaseSpinLockFromDpcLevel{};
	pKeReleaseSpinLockFromDpcLevel			fn_KeReleaseSpinLockFromDpcLevel = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_IofCompleteRequest{};
	pIofCompleteRequest						fn_IofCompleteRequest = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_IoReleaseRemoveLockEx{};
	pIoReleaseRemoveLockEx					fn_IoReleaseRemoveLockEx = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_KfRaiseIrql{};
	pKfRaiseIrql							fn_KfRaiseIrql = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_KeLowerIrql{};
	pKeLowerIrql							fn_KeLowerIrql = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_ObReferenceObjectByHandle{};
	pObReferenceObjectByHandle				fn_ObReferenceObjectByHandle = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_PsSuspendThread{};
	pPsSuspendThread						fn_PsSuspendThread = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_PspGetContextThreadInternal{};
	pPspGetContextThreadInternal			fn_PspGetContextThreadInternal = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_PspSetContextThreadInternal{};
	pPspSetContextThreadInternal			fn_PspSetContextThreadInternal = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_PsMultiResumeThread{};
	pPsMultiResumeThread					fn_PsMultiResumeThread = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_RtlCreateUserThread{};
	pRtlCreateUserThread					fn_RtlCreateUserThread = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_PiDqSerializationWrite{};
	pPiDqSerializationWrite					fn_PiDqSerializationWrite = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_ZwQueryVirtualMemory{};
	pZwQueryVirtualMemory					fn_ZwQueryVirtualMemory = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_RtlLookupElementGenericTable{};
	pRtlLookupElementGenericTable			fn_RtlLookupElementGenericTable = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_RtlDeleteElementGenericTable{};
	pRtlDeleteElementGenericTable			fn_RtlDeleteElementGenericTable = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_KeLeaveCriticalRegion{};
	pKeLeaveCriticalRegion					fn_KeLeaveCriticalRegion = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_MmCreateKernelStack{};
	pMmCreateKernelStack					fn_MmCreateKernelStack = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_MmDeleteKernelStack{};
	pMmDeleteKernelStack					fn_MmDeleteKernelStack = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_IoCreateFile{};
	pIoCreateFile							fn_IoCreateFile = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_ZwSetInformationFile{};
	pZwSetInformationFile					fn_ZwSetInformationFile = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_MmAllocateIndependentPages{};
	pMmAllocateIndependentPages				fn_MmAllocateIndependentPages = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_MmFreeIndependentPages{};
	pMmFreeIndependentPages					fn_MmFreeIndependentPages = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_MmSetPageProtection{};
	pMmSetPageProtection					fn_MmSetPageProtection = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_KeDelayExecutionThread{};
	pKeDelayExecutionThread					fn_KeDelayExecutionThread = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_DxgkGetDeviceState{};
	pDxgkGetDeviceState						fn_DxgkGetDeviceState = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_NtGdiDdDDIGetDeviceState{};
	pNtGdiDdDDIGetDeviceState				fn_NtGdiDdDDIGetDeviceState = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_KeUpdateTotalCyclesCurrentThread{};
	pKeUpdateTotalCyclesCurrentThread		fn_KeUpdateTotalCyclesCurrentThread = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_PsGetCurrentThreadProcess{};
	pPsGetCurrentThreadProcess				fn_PsGetCurrentThreadProcess = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_PsGetProcessPeb{};
	pPsGetProcessPeb						fn_PsGetProcessPeb = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_KeRegisterBoundCallback{};
	pKeRegisterBoundCallback				fn_KeRegisterBoundCallback = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_KeDeregisterBoundCallback{};
	pKeDeregisterBoundCallback				fn_KeDeregisterBoundCallback = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_ExAllocatePool2{};
	pExAllocatePool2						fn_ExAllocatePool2 = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_IoAllocateIrp{};
	pIoAllocateIrp							fn_IoAllocateIrp = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_ZwWriteFile{};
	pZwWriteFile							fn_ZwWriteFile = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_MmProbeAndLockPages{};
	pMmProbeAndLockPages					fn_MmProbeAndLockPages = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_MmUnlockPages{};
	pMmUnlockPages							fn_MmUnlockPages = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_IoFreeMdl{};
	pIoFreeMdl								fn_IoFreeMdl = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_IoFreeIrp{};
	pIoFreeIrp								fn_IoFreeIrp = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_PsReferenceProcessFilePointer{};
	pPsReferenceProcessFilePointer			fn_PsReferenceProcessFilePointer = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_PsGetProcessWow64Process{};
	pPsGetProcessWow64Process				fn_PsGetProcessWow64Process = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_IoGetDeviceObjectPointer{};
	pIoGetDeviceObjectPointer				fn_IoGetDeviceObjectPointer = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_IoGetLowerDeviceObject{};
	pIoGetLowerDeviceObject					fn_IoGetLowerDeviceObject = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_IoGetDevicePropertyData{};
	pIoGetDevicePropertyData				fn_IoGetDevicePropertyData = nullptr;

	RSAI_ENCRYPT_DATA enc_fn_SiGetBiosSystemDisk{};
	pSiGetBiosSystemDisk fn_SiGetBiosSystemDisk = nullptr;
	RSAI_PUBLIC Gloablepub;

	SIZE_T Off_pfn_ListEntry									= NULL;
	SIZE_T Off_pfn_PteAddress									= NULL;
	SIZE_T Off_pfn_u4											= NULL;
	SIZE_T Off_KPROCESS_SecureState								= NULL;
	SIZE_T Off_KPROCESS_DirectoryTableBase						= NULL;
	SIZE_T Off_Eprocess_UniqueProcessId							= NULL;
	SIZE_T Off_EPROCESS_VadRoot									= NULL;
	SIZE_T Off_EPROCESS_VadHint									= NULL;
	SIZE_T Off_EPROCESS_VadCount								= NULL;
	SIZE_T Off_EPROCESS_ImageFileName							= NULL;
	SIZE_T Off_EPROCESS_SeAuditProcessCreationInfo				= NULL;
	SIZE_T Off_EPROCESS_Protection								= NULL;
	SIZE_T Off_EPROCESS_InheritedFromUniqueProcessId			= NULL;
	SIZE_T Off_EPROCESS_DxgProcess								= NULL;
	SIZE_T Off_EPROCESS_ImagePathHash							= NULL;
	SIZE_T Off_EPROCESS_SectionBaseAddress						= NULL;
	SIZE_T Off_EPROCESS_SectionObject							= NULL;
	SIZE_T Off_EPROCESS_WoW64Process							= NULL;
	SIZE_T Off_KTHREAD_TrapFrame								= NULL;
	SIZE_T Off_KTHREAD_InitialStack								= NULL;
	SIZE_T Off_KTHREAD_EPROCESS									= NULL;
	SIZE_T Off_KTHREAD_ApcState									= NULL;
	SIZE_T Off_KTHREAD_TEB										= NULL;
	SIZE_T Off_TEB_ThreadLocalStoragePointer					= NULL;
	SIZE_T Off_ETHREAD_Cid										= NULL;
	SIZE_T Off_ETHREAD_CreateTime								= NULL;
	SIZE_T Off_ETHREAD_Win32StartAddress						= NULL;
	SIZE_T Off_MMPFN_OriginalPte								= NULL;
	SIZE_T Off_RTL_AVL_TREE_ROOT								= NULL;
	SIZE_T Off_MMVAD_SHORT_StartingVpn							= NULL;
	SIZE_T Off_MMVAD_SHORT_EndingVpn							= NULL;
	SIZE_T Off_MMVAD_SHORT_StartingVpnHigh						= NULL;
	SIZE_T Off_MMVAD_SHORT_EndingVpnHigh						= NULL;
	SIZE_T Off_MMVAD_SHORT_u									= NULL;
	SIZE_T Off_MI_SYSTEM_INFOMATION_Vs							= NULL;
	SIZE_T Off_MI_VISIBLE_STATE_PagingLevels					= NULL;
	SIZE_T Off_MI_VISIBLE_STATE_SystemVaType					= NULL;
	SIZE_T Off_MI_VISIBLE_STATE_SystemPteInfo					= NULL;
	size_t Off_MI_SYSTEM_PTE_TYPE_TotalSystemPtes				= NULL;
	SIZE_T Off_MI_ASSIGNED_REGION_TYPES_AssignedRegionMaximum   = NULL;
	SIZE_T Off_KAPC_STATE_EPROCESS								= NULL;

	PUCHAR Common_ExRegisterAttributeInformationCallback = nullptr;
	PUCHAR Common_NtConvertBetweenAuxiliaryCounterAndPerformanceCounter = nullptr;
	PUCHAR Common_NtSetCachedSigningLevel2 = nullptr;
private:

	virtual bool initializeSession();

	virtual bool initDriverObject();

	virtual NTSTATUS EndVTableFunction(ULONG64 arg1, ULONG64 arg2, ULONG64 arg3, ULONG64 arg4);
};

#ifdef __cplusplus
extern "C"
{
#endif
	extern POBJECT_TYPE* IoDeviceObjectType;
	extern POBJECT_TYPE* IoDriverObjectType;
	extern POBJECT_TYPE* ObpSymbolicLinkObjectType;
	extern POBJECT_TYPE* CmKeyObjectType;
	extern POBJECT_TYPE* AlpcPortObjectType;
#ifdef __cplusplus
}
#endif
