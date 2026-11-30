#include "..\Crypt\Crypter.hpp"

#include <ntifs.h>
#include <intrin.h>
#include <ntstrsafe.h>
#include "..\PDB Analyze\GloableInitialize.h"
#include "..\PTE\r0Memory.h"
#include "..\Utils\Utils.h"
#include "..\VAD\VAD.h"

#include "RW.h"

#define PTE_BASE 0xFFFFF68000000000ull
#define WIN1123H2_PfnExits 54
#define MAX_PATH          260

ULONG64 RW::GetPTEBase()
{
	static ULONG64 pteBase = 0;
	if (pteBase) {
		return pteBase;
	}

	if (Gloable::get().Gvar_version.dwBuildNumber == WIN7_SP1 || Gloable::get().Gvar_version.dwBuildNumber == WIN7_SP2) {
		pteBase = PTE_BASE;
	}
	else if (Gloable::get().Gvar_version.dwBuildNumber >= WIN10_1607) {
		pteBase = *(PULONG64)(RsaImport::get().Decrypt64(Gloable::get().enc_pMmGetVirtualForPhysical, Gloable::get().Gloablepub) + 0x22);
	}
	else {
		pteBase = PTE_BASE;
	}
	return pteBase;
}

NTSTATUS RW::ConvertDevicePathToDosPath(PUNICODE_STRING C, PUNICODE_STRING D, PUNICODE_STRING E, PUNICODE_STRING F, PUNICODE_STRING G, PUNICODE_STRING H)
{
	UNICODE_STRING symbolicLink{};
	OBJECT_ATTRIBUTES objAttr{};
	HANDLE linkHandle{};
	NTSTATUS status = STATUS_UNSUCCESSFUL;

	auto path1 = Encrypt(L"\\GLOBAL??\\C:");
	auto path2 = Encrypt(L"\\GLOBAL??\\D:");
	auto path3 = Encrypt(L"\\GLOBAL??\\E:");
	auto path4 = Encrypt(L"\\GLOBAL??\\F:");
	auto path5 = Encrypt(L"\\GLOBAL??\\G:");
	auto path6 = Encrypt(L"\\GLOBAL??\\H:");
	((pRtlInitUnicodeString)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlInitUnicodeString, Gloable::get().Gloablepub))(&symbolicLink, path1);
	InitializeObjectAttributes(&objAttr, &symbolicLink, OBJ_KERNEL_HANDLE, NULL, NULL);
	status = ((pZwOpenSymbolicLinkObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwOpenSymbolicLinkObject, Gloable::get().Gloablepub))(&linkHandle, SYMBOLIC_LINK_QUERY, &objAttr);
	if (!NT_SUCCESS(status)) {
		return status;
	}
	status = ((pZwQuerySymbolicLinkObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwQuerySymbolicLinkObject, Gloable::get().Gloablepub))(linkHandle, C, NULL);
	((pZwClose)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwClose, Gloable::get().Gloablepub))(linkHandle);

	((pRtlInitUnicodeString)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlInitUnicodeString, Gloable::get().Gloablepub))(&symbolicLink, path2);
	InitializeObjectAttributes(&objAttr, &symbolicLink, OBJ_KERNEL_HANDLE, NULL, NULL);
	status = ((pZwOpenSymbolicLinkObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwOpenSymbolicLinkObject, Gloable::get().Gloablepub))(&linkHandle, SYMBOLIC_LINK_QUERY, &objAttr);
	if (!NT_SUCCESS(status)) {
		return status;
	}
	status = ((pZwQuerySymbolicLinkObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwQuerySymbolicLinkObject, Gloable::get().Gloablepub))(linkHandle, D, NULL);
	((pZwClose)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwClose, Gloable::get().Gloablepub))(linkHandle);

	((pRtlInitUnicodeString)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlInitUnicodeString, Gloable::get().Gloablepub))(&symbolicLink, path3);
	InitializeObjectAttributes(&objAttr, &symbolicLink, OBJ_KERNEL_HANDLE, NULL, NULL);
	status = ((pZwOpenSymbolicLinkObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwOpenSymbolicLinkObject, Gloable::get().Gloablepub))(&linkHandle, SYMBOLIC_LINK_QUERY, &objAttr);
	if (!NT_SUCCESS(status)) {
		return status;
	}
	status = ((pZwQuerySymbolicLinkObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwQuerySymbolicLinkObject, Gloable::get().Gloablepub))(linkHandle, E, NULL);
	((pZwClose)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwClose, Gloable::get().Gloablepub))(linkHandle);

	((pRtlInitUnicodeString)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlInitUnicodeString, Gloable::get().Gloablepub))(&symbolicLink, path4);
	InitializeObjectAttributes(&objAttr, &symbolicLink, OBJ_KERNEL_HANDLE, NULL, NULL);
	status = ((pZwOpenSymbolicLinkObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwOpenSymbolicLinkObject, Gloable::get().Gloablepub))(&linkHandle, SYMBOLIC_LINK_QUERY, &objAttr);
	if (!NT_SUCCESS(status)) {
		return status;
	}
	status = ((pZwQuerySymbolicLinkObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwQuerySymbolicLinkObject, Gloable::get().Gloablepub))(linkHandle, F, NULL);
	((pZwClose)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwClose, Gloable::get().Gloablepub))(linkHandle);

	((pRtlInitUnicodeString)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlInitUnicodeString, Gloable::get().Gloablepub))(&symbolicLink, path5);
	InitializeObjectAttributes(&objAttr, &symbolicLink, OBJ_KERNEL_HANDLE, NULL, NULL);
	status = ((pZwOpenSymbolicLinkObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwOpenSymbolicLinkObject, Gloable::get().Gloablepub))(&linkHandle, SYMBOLIC_LINK_QUERY, &objAttr);
	if (!NT_SUCCESS(status)) {
		return status;
	}
	status = ((pZwQuerySymbolicLinkObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwQuerySymbolicLinkObject, Gloable::get().Gloablepub))(linkHandle, G, NULL);
	((pZwClose)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwClose, Gloable::get().Gloablepub))(linkHandle);

	((pRtlInitUnicodeString)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlInitUnicodeString, Gloable::get().Gloablepub))(&symbolicLink, path6);
	InitializeObjectAttributes(&objAttr, &symbolicLink, OBJ_KERNEL_HANDLE, NULL, NULL);
	status = ((pZwOpenSymbolicLinkObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwOpenSymbolicLinkObject, Gloable::get().Gloablepub))(&linkHandle, SYMBOLIC_LINK_QUERY, &objAttr);
	if (!NT_SUCCESS(status)) {
		return status;
	}
	status = ((pZwQuerySymbolicLinkObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwQuerySymbolicLinkObject, Gloable::get().Gloablepub))(linkHandle, H, NULL);
	((pZwClose)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwClose, Gloable::get().Gloablepub))(linkHandle);

	return status;
}

NTSTATUS RW::ReplacePrefixInString(
	const WCHAR* originalString,
	const WCHAR* oldPrefix,
	const WCHAR* newPrefix,
	WCHAR* resultString,
	size_t resultSize
)
{
	size_t oldPrefixLen = wcslen(oldPrefix);
	size_t newPrefixLen = wcslen(newPrefix);
	size_t originalLen = wcslen(originalString);

	if (resultSize < MAX_PATH_LEN) {
		return STATUS_BUFFER_TOO_SMALL;
	}

	if (wcsncmp(originalString, oldPrefix, oldPrefixLen) == 0) {
		size_t remainingLen = originalLen - oldPrefixLen;

		if ((newPrefixLen + remainingLen + 1) > resultSize) {
			return STATUS_BUFFER_OVERFLOW;
		}

		wcscpy_s(resultString, resultSize, newPrefix);

		wcscat_s(resultString, resultSize, originalString + oldPrefixLen);

		return STATUS_SUCCESS;
	}

	if ((originalLen + 1) > resultSize) {
		return STATUS_BUFFER_OVERFLOW;
	}

	wcscpy_s(resultString, resultSize, originalString);

	return STATUS_NOT_FOUND;
}

VOID RW::EnumProcessByMmPfnDataBase()
{

















}

VOID RW::GetProcessInfoByMmPfnDataBase(PROCESS_INFO* NonPagedPool_arg1, ULONG64 ProcessPID)
{















}

bool RW::IsVaildEprocess(uintptr_t PEPROCESS)
{
	auto print_err = Encrypt("Gloable::get().Off_EPROCESS_VadRoot is nullptr");
	if (!Gloable::get().Off_EPROCESS_VadRoot || !Gloable::get().Off_EPROCESS_VadHint || !Gloable::get().Off_EPROCESS_VadCount) { MYLOG(print_err, true); return false; }
	if (!R0Mem::get().MiAddrIsValid(PEPROCESS + Gloable::get().Off_EPROCESS_VadRoot)) { return false; }
	uintptr_t VadRoot = *(uintptr_t*)(PEPROCESS + Gloable::get().Off_EPROCESS_VadRoot);
	if (!R0Mem::get().MiAddrIsValid(PEPROCESS + Gloable::get().Off_EPROCESS_VadHint)) { return false; }
	uintptr_t VadHint = *(uintptr_t*)(PEPROCESS + Gloable::get().Off_EPROCESS_VadHint);
	if (!R0Mem::get().MiAddrIsValid(PEPROCESS + Gloable::get().Off_EPROCESS_VadCount)) { return false; }
	uintptr_t VadCount = *(uintptr_t*)(PEPROCESS + Gloable::get().Off_EPROCESS_VadCount);
	if (VadRoot != 0 && VadHint != 0 && VadCount != 0)
	{
		if (R0Mem::get().GetR0MemType(VadRoot) == 0 && R0Mem::get().GetR0MemType(VadHint) == 0)
		{
			return true;
		}
		return false;
	}
	else
	{
		return false;
	}
}

HANDLE RW::GetInheritedID(PEPROCESS ep)
{
	return *(HANDLE*)((ULONG64)ep + Gloable::get().Off_EPROCESS_InheritedFromUniqueProcessId);
}

bool RW::GetModuleBaseEx(HANDLE PID, const wchar_t* ModuleName, ULONG_PTR* ModuleAddress, SIZE_T* size, bool Is64bit)
{
	return 0;
}


ULONG64 RW::GetPte(ULONG64 VirtualAddress)
{
	ULONG64 pteBase = this->GetPTEBase();
	return ((VirtualAddress >> 9) & 0x7FFFFFFFF8) + pteBase;
}

ULONG64 RW::GetPde(ULONG64 VirtualAddress)
{
	ULONG64 pteBase = this->GetPTEBase();
	ULONG64 pte = this->GetPte(VirtualAddress);
	return ((pte >> 9) & 0x7FFFFFFFF8) + pteBase;
}

ULONG64 RW::GetPdpte(ULONG64 VirtualAddress)
{
	ULONG64 pteBase = this->GetPTEBase();
	ULONG64 pde = this->GetPde(VirtualAddress);
	return ((pde >> 9) & 0x7FFFFFFFF8) + pteBase;
}

ULONG64 RW::GetPml4e(ULONG64 VirtualAddress)
{
	ULONG64 pteBase = this->GetPTEBase();
	ULONG64 ppe = this->GetPdpte(VirtualAddress);
	return ((ppe >> 9) & 0x7FFFFFFFF8) + pteBase;
}

NTSTATUS RW::InsertNodeSorted(PROCESS_INFORMATION_NODE** head, HANDLE pid, UINT64 data, UCHAR* buffer, WCHAR* strData, HANDLE InheritedPID, UCHAR* InheritedfileName, WCHAR* InheritedPath)
{
	PROCESS_INFORMATION_NODE* newNode = (PROCESS_INFORMATION_NODE*)((pExAllocatePool)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePool, Gloable::get().Gloablepub))(NonPagedPool, sizeof(PROCESS_INFORMATION_NODE));
	if (!newNode) {
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	newNode->ProcessId = pid;
	newNode->EPROCESS = data;
	newNode->ImageName = buffer;
	newNode->ImagePath = strData;
	newNode->InheritedProcessId = InheritedPID;
	newNode->InheritedImageName = InheritedfileName;
	newNode->InheritedImagePath = InheritedPath;
	newNode->Next = NULL;

	if (*head == NULL || (*head)->ProcessId > pid) {
		newNode->Next = *head;
		*head = newNode;
	}
	else {
		PROCESS_INFORMATION_NODE* current = *head;
		while (current->Next != NULL && current->Next->ProcessId < pid) {
			current = current->Next;
		}
		newNode->Next = current->Next;
		current->Next = newNode;
	}

	return STATUS_SUCCESS;
}

NTSTATUS RW::InsertNodeSorted(PROCESS_IMAGEPATH_NODE** head, WCHAR* strData)
{
	PROCESS_IMAGEPATH_NODE* current = *head;

	PROCESS_IMAGEPATH_NODE* newNode = (PROCESS_IMAGEPATH_NODE*)((pExAllocatePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePoolWithTag, Gloable::get().Gloablepub))(NonPagedPool, sizeof(PROCESS_IMAGEPATH_NODE), 'pNod');
	if (!newNode) {
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	newNode->IMAGE_PATH = (WCHAR*)((pExAllocatePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePoolWithTag, Gloable::get().Gloablepub))(NonPagedPool, (wcslen(strData) + 1) * sizeof(WCHAR), 'pStr');
	if (newNode->IMAGE_PATH == NULL) {
		((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(newNode, 'pNod');
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	wcscpy(newNode->IMAGE_PATH, strData);
	newNode->Next = NULL;

	while (current != NULL) {
		if (wcscmp(current->IMAGE_PATH, strData) == 0)
		{
			((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(newNode->IMAGE_PATH, 'pStr');
			((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(newNode, 'pNod');
			return STATUS_SUCCESS;
		}
		current = current->Next;
	}

	newNode->Next = *head;
	*head = newNode;

	return STATUS_SUCCESS;
}

void RW::PrintList(PROCESS_INFORMATION_NODE* head) {
	PROCESS_INFORMATION_NODE* current = head;
	while (current != NULL) {
		auto print_str1 = Encrypt("PID: %5d, \t EPROCESS: 0x%llX, \tImageName: %14s, \t ImagePath: %ws");
		MYLOG(print_str1, false,
			current->ProcessId, current->EPROCESS, current->ImageName, current->ImagePath);
		auto print_str2 = Encrypt("InheritedProcessId : %5d, \t InheritedImageName : %14s, \t InheritedImagePath: %ws");
		MYLOG(print_str2, false,
			current->InheritedProcessId, current->InheritedImageName, current->InheritedImagePath);
		current = current->Next;
	}
}

#define _countof(arr) (sizeof(arr) / sizeof((arr)[0]))

void RW::Write2FileList(PROCESS_INFORMATION_NODE* head){
	HANDLE hFile = NULL;
	IO_STATUS_BLOCK ioStatus{};
	OBJECT_ATTRIBUTES objAttr{};
	UNICODE_STRING filePath{};
	size_t bufferLength = 0;

	PWCHAR logBuffer = (PWCHAR)((pExAllocatePool2)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePool2, Gloable::get().Gloablepub))(POOL_FLAG_PAGED,
		1024 * sizeof(WCHAR),
		'LogB');
	if (logBuffer == NULL) {
		return;
	}

	auto path_str = Encrypt(L"\\??\\C:\\log.txt");
	((pRtlInitUnicodeString)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlInitUnicodeString, Gloable::get().Gloablepub))(&filePath, path_str);

	InitializeObjectAttributes(&objAttr,
		&filePath,
		OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
		NULL,
		NULL);

	NTSTATUS status = ((pZwCreateFile)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwCreateFile, Gloable::get().Gloablepub))(&hFile,
		GENERIC_WRITE,
		&objAttr,
		&ioStatus,
		NULL,
		FILE_ATTRIBUTE_NORMAL,
		FILE_SHARE_READ,
		FILE_OPEN_IF,
		FILE_APPEND_DATA | FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
		NULL,
		0);

	if (!NT_SUCCESS(status) || hFile == NULL) {
		return;
	}

	PROCESS_INFORMATION_NODE* current = head;
	while (current != NULL) {
		RtlZeroMemory(logBuffer, sizeof(logBuffer));

		auto printf_str = Encrypt(L"PID: %5d, \t EPROCESS: 0x%llX, \tImageName: %14hs, \t ImagePath: %ws\r\n");
		status = RtlStringCchPrintfW(logBuffer,
			_countof(logBuffer),
			printf_str,
			current->ProcessId,
			current->EPROCESS,
			current->ImageName,
			current->ImagePath);
		if (!NT_SUCCESS(status)) {
			current = current->Next;
			continue;
		}

		bufferLength = wcslen(logBuffer) * sizeof(WCHAR);
		((pZwWriteFile)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwWriteFile, Gloable::get().Gloablepub))(hFile,
			NULL,
			NULL,
			NULL,
			&ioStatus,
			logBuffer,
			(ULONG)bufferLength,
			NULL,
			NULL);

		RtlZeroMemory(logBuffer, sizeof(logBuffer));
		auto printf_str1 = Encrypt(L"InheritedProcessId : %5d, \t InheritedImageName : %14hs, \t InheritedImagePath: %ws\r\n\r\n");
		status = RtlStringCchPrintfW(logBuffer,
			_countof(logBuffer),
			printf_str1,
			current->InheritedProcessId,
			current->InheritedImageName,
			current->InheritedImagePath);
		if (!NT_SUCCESS(status)) {
			current = current->Next;
			continue;
		}

		bufferLength = wcslen(logBuffer) * sizeof(WCHAR);
		((pZwWriteFile)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwWriteFile, Gloable::get().Gloablepub))(hFile,
			NULL,
			NULL,
			NULL,
			&ioStatus,
			logBuffer,
			(ULONG)bufferLength,
			NULL,
			NULL);

		current = current->Next;
	}

	if (hFile != NULL) {
		((pZwClose)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwClose, Gloable::get().Gloablepub))(hFile);
		hFile = NULL;
	}

	if (logBuffer != NULL) {
		((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(logBuffer, 'LogB');
		logBuffer = NULL;
	}
}

void RW::GetListInfo(PROCESS_INFORMATION_NODE* head, ULONG64 PID, PROCESS_INFO* NonPagedPool)
{
	PROCESS_INFORMATION_NODE* current = head;
	while (current != NULL) {
		if (current->ProcessId == (HANDLE)PID){
			NonPagedPool->EPROCESS = current->EPROCESS;
			NonPagedPool->ImageName = current->ImageName;
			NonPagedPool->ImagePath = current->ImagePath;
			NonPagedPool->InheritedImageName = current->InheritedImageName;
			NonPagedPool->InheritedImagePath = current->InheritedImagePath;
			NonPagedPool->InheritedProcessId = current->InheritedProcessId;
			NonPagedPool->ProcessId = current->ProcessId;
			break;
		}
		current = current->Next;
	}
}

void RW::PrintList(PROCESS_IMAGEPATH_NODE* head)
{
	PROCESS_IMAGEPATH_NODE* current = head;
	while (current != NULL) {
		auto print_str = Encrypt("ImagePath: %ws");
		MYLOG(print_str, false, current->IMAGE_PATH);
		current = current->Next;
	}
}

void RW::CheckProcessList(PROCESS_INFORMATION_NODE* head)
{
	NTSTATUS status = STATUS_SUCCESS;
	PROCESS_INFORMATION_NODE* current = head;

	while (current != NULL) {
		wchar_t ImageNameW[256]{};
		wchar_t ImagePathBak[256]{};
		auto printstr = Encrypt("char* to wchar* is error");
		status = Utils::get().ConvertCharToWchar((const char*)current->ImageName, ImageNameW, sizeof(ImageNameW) / sizeof(wchar_t));
		if (!NT_SUCCESS(status)) { MYLOG(printstr, true); }

		if (current->ImagePath != nullptr)
		{
			wcscpy_s(ImagePathBak, current->ImagePath);
			for (int i = 1; i < 256 * 2; i += 2)
			{
				*((PUCHAR)ImagePathBak + i) = 0;
			}
			if (wcsstr(ImagePathBak, ImageNameW) == NULL)
			{
				auto printstr2 = Encrypt("PID: %5d, \t EPROCESS: 0x%llX, \tImageName: %14s, \tImagePath: %ws");
				MYLOG(printstr2, false,
					current->ProcessId, current->EPROCESS, current->ImageName, current->ImagePath);
			}
		}
		current = current->Next;
	}
}

typedef struct _ETHREAD_META_2
{
	char pad_0x0000[0x4A0];
	PVOID StartAddress;
	char pad_0x04A8[0x20];
	_CLIENT_ID Cid;
	char pad_0x04D8[0x48];
	PVOID Win32StartAddress;
	char pad_0x0528[0x10];
	struct _LIST_ENTRY ThreadListEntry;
} ETHREAD_META_2, * PETHREAD_META_2;

void RW::CheckProcessListByImageName(PROCESS_INFORMATION_NODE* head)
{













}

void RW::CheckProcessListByImagePath(PROCESS_INFORMATION_NODE* head)
{
}

void RW::CheckDirectoryFile(PROCESS_IMAGEPATH_NODE* head)
{
	NTSTATUS status = STATUS_SUCCESS;
	PROCESS_IMAGEPATH_NODE* current = head;
	while (current != NULL) {
		UNICODE_STRING path{};
		((pRtlInitUnicodeString)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlInitUnicodeString, Gloable::get().Gloablepub))(&path, current->IMAGE_PATH);
		this->EnumerateDirectoryFiles(&path);
		current = current->Next;
	}
}

NTSTATUS RW::EnumerateDirectoryFiles(PUNICODE_STRING DirectoryPath)
{
	HANDLE hDirectory = NULL;
	OBJECT_ATTRIBUTES objAttr{};
	IO_STATUS_BLOCK ioStatus;
	NTSTATUS status;

	InitializeObjectAttributes(&objAttr, DirectoryPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

	status = ((pZwCreateFile)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwCreateFile, Gloable::get().Gloablepub))(&hDirectory, FILE_LIST_DIRECTORY | SYNCHRONIZE, &objAttr, &ioStatus, NULL,
		FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_OPEN,
		FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);

	if (!NT_SUCCESS(status)) {
		auto faildStr = Encrypt("faild to ZwCreateFile! status = %llX");
		MYLOG(faildStr, true, status);
		return status;
	}

	ULONG bufferSize = 32768;
	PVOID buffer = ((pExAllocatePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePoolWithTag, Gloable::get().Gloablepub))(PagedPool, bufferSize, 'BufT');
	if (!buffer) {
		((pZwClose)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwClose, Gloable::get().Gloablepub));
		auto faildStr = Encrypt("faild to ExAllocatePoolWithTag! status = %llX");
		MYLOG(faildStr, true, status);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	BOOLEAN restartScan = TRUE;
	ULONG queryContext = 0;
	do {

		status = ((pZwQueryDirectoryFile)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwQueryDirectoryFile, Gloable::get().Gloablepub))(
			hDirectory,
			NULL,
			NULL,
			NULL,
			&ioStatus,
			buffer,
			bufferSize,
			FileBothDirectoryInformation,
			FALSE,
			NULL,
			restartScan
		);

		if (status == STATUS_PENDING) {

			((pZwWaitForSingleObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwWaitForSingleObject, Gloable::get().Gloablepub))(hDirectory, FALSE, NULL);
			status = ioStatus.Status;
		}

		if (NT_SUCCESS(status))
		{
			PFILE_BOTH_DIR_INFORMATION pInfo = (PFILE_BOTH_DIR_INFORMATION)buffer;
			while (TRUE)
			{
				if (pInfo->FileName[0] == L'.' &&  (pInfo->FileNameLength == 2 || (pInfo->FileNameLength == 4 && pInfo->FileName[1] == L'.'))) {
					goto NextEntry;
				}

				auto str123 = Encrypt("Found file: %.*ls\n");
				MYLOG(str123, false, pInfo->FileNameLength / sizeof(WCHAR), pInfo->FileName);

			NextEntry:
				if (pInfo->NextEntryOffset == 0) break;
				pInfo = (PFILE_BOTH_DIR_INFORMATION)((PUCHAR)pInfo + pInfo->NextEntryOffset);
			}

			restartScan = FALSE;
		}
		else if (status == STATUS_NO_MORE_FILES) {
			break;
		}
		else {
			auto str132 = Encrypt("faild to ZwQueryDirectoryFile! status = %llX");
			MYLOG(str132, true, status);
			break;
		}
	} while (NT_SUCCESS(status));

	((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(buffer, 'BufT');
	((pZwClose)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwClose, Gloable::get().Gloablepub));
	return status;
}

void RW::FreeList(PROCESS_INFORMATION_NODE* head) {
	PROCESS_INFORMATION_NODE* current = head;
	while (current != NULL) {
		PROCESS_INFORMATION_NODE* temp = current;
		current = current->Next;
		((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(temp,0);
	}
}

void RW::FreeList(PROCESS_IMAGEPATH_NODE* head)
{
	PROCESS_IMAGEPATH_NODE* current = head;
	while (current != NULL) {
		PROCESS_IMAGEPATH_NODE* temp = current;
		current = current->Next;
		((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(temp, 'pNod');
	}
}

INT_PTR RW::DecryptEprocess(INT_PTR fackEprocess)
{
	fackEprocess |= 0xF000000000000000;
	fackEprocess >>= 0xD;
	fackEprocess |= 0xFFF8000000000000;
	return fackEprocess;
}

INT_PTR RW::DecryptEprocess_WIN1124H2(INT_PTR fackEprocess)
{
	return ((fackEprocess ^ 1) / 2 ^ 1) << 4 | this->NonPagePoolStart;
}

INT_PTR RW::DecryptEprocess_WIN1124H2_2(INT_PTR fackEprocess)
{
	return ((fackEprocess ^ 0x100000001) / 2 ^ 1) << 4 | this->NonPagePoolStart;
}

HANDLE RW::EnumProcess(const char* arg_ProcessName, ULONG64 arg_NameSize, const wchar_t* arg_PathName, ULONG64 InheritedID, const wchar_t* Vadfilenodename, int type)
{
	char* c0 = (char*)"";
	char* c2 = (char*)"";
	char* c4 = (char*)"";
	char* c6 = (char*)"";
	char* c8 = (char*)"";
	char* c10 = (char*)"";
	char* c12 = (char*)"";
	char* fProcessName = (char*)arg_ProcessName;
	int cL = strlen(fProcessName);
	auto str1 = Encrypt("|");
	for (int i = 0; i < cL; i++)
	{
		if (strcmp(&fProcessName[i], str1) > 0)
		{
			c2 = &fProcessName[i + 1];
			fProcessName[i] = '\0';
			c0 = &fProcessName[0];
			for (size_t i1 = 0; i1 < strlen(c2); i1++)
			{
				if (strcmp(&c2[i1], str1) > 0)
				{
					c4 = &c2[i1 + 1];
					c2[i1] = '\0';
					for (size_t i2 = 0; i2 < strlen(c4); i2++)
					{
						if (strcmp(&c4[i2], str1) > 0)
						{
							c6 = &c4[i2 + 1];
							c4[i] = '\0';
							for (size_t i3 = 0; i3 < strlen(c6); i3++)
							{
								if (strcmp(&c6[i3], str1) > 0)
								{
									c8 = &c6[i3 + 1];
									c6[i] = '\0';
									for (size_t i4 = 0; i4 < strlen(c8); i4++)
									{
										if (strcmp(&c8[i4], str1) > 0)
										{
											c10 = &c8[i4 + 1];
											c8[i] = '\0';
											for (size_t i5 = 0; i5 < strlen(c10); i5++)
											{
												if (strcmp(&c10[i5], str1) > 0)
												{
													c12 = &c10[i5 + 1];
													c10[i] = '\0';
													break;
												}
											}
											break;
										}
									}
									break;
								}
							}
							break;
						}
					}
					break;
				}
			}
			break;
		}
	}
	PEPROCESS eproc = NULL;
	for (int temp = 0; temp < 262144; temp += 4)
	{
		eproc = this->LookupProcess((HANDLE)temp);
		if (eproc != NULL)
		{
			auto print_1 = Encrypt("fn_PsGetProcessImageFileName is nullptr");
			if (! ((pPsGetProcessImageFileName)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsGetProcessImageFileName, Gloable::get().Gloablepub))) { MYLOG(print_1, true); return 0; }
			UCHAR* ProcessName =  ((pPsGetProcessImageFileName)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsGetProcessImageFileName, Gloable::get().Gloablepub))(eproc);
			if (ProcessName[0] == c0[0] && ProcessName[2] == c2[0] && ProcessName[4] == c4[0] && ProcessName[6] == c6[0] && ProcessName[8] == c8[0] && ProcessName[10] == c10[0] && ProcessName[12] == c12[0])
			{
				if (arg_NameSize >= 14)
				{
					PUNICODE_STRING ImageFullPath = nullptr;
					UNICODE_STRING PathName{};
					auto print_2 = Encrypt("fn_RtlInitUnicodeString is nullptr");
					if (!((pRtlInitUnicodeString)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlInitUnicodeString, Gloable::get().Gloablepub))) { MYLOG(print_2, true); return 0; }
					((pRtlInitUnicodeString)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlInitUnicodeString, Gloable::get().Gloablepub))(&PathName, arg_PathName);
					auto print_3 = Encrypt("fn_SeLocateProcessImageName is nullptr");
					if (!((pSeLocateProcessImageName)RsaImport::get().Decrypt64(Gloable::get().enc_fn_SeLocateProcessImageName, Gloable::get().Gloablepub))) { MYLOG(print_3, true); return 0; }
					NTSTATUS status = ((pSeLocateProcessImageName)RsaImport::get().Decrypt64(Gloable::get().enc_fn_SeLocateProcessImageName, Gloable::get().Gloablepub))(eproc, &ImageFullPath);
					if (!NT_SUCCESS(status)) return 0;
					if (!this->IsSubString(*ImageFullPath, PathName)) continue;
				}
				auto print_4 = Encrypt("fn_PsGetProcessId is nullptr");
				if (!((pPsGetProcessId)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsGetProcessId, Gloable::get().Gloablepub))) { MYLOG(print_4, true); return 0; }
				if (type)
				{
					ULONG64 VadNodeAddress{};
					size_t ModuleSize{};
					VAD::get().QueryR3ModuleBasebyVad(((pPsGetProcessId)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsGetProcessId, Gloable::get().Gloablepub))(eproc), Vadfilenodename, &VadNodeAddress, &ModuleSize, false);
					if (!VadNodeAddress) { continue; }
				}
				else
				{
					if (InheritedID && (ULONG64)this->GetInheritedID(eproc) != InheritedID) { continue; }
				}
				return ((pPsGetProcessId)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsGetProcessId, Gloable::get().Gloablepub))(eproc);
			}
		}
	}
	return 0;
}

ULONG RW::InitOSOffset()
{
	return Gloable::get().Gvar_version.dwBuildNumber;
}

ULONG_PTR RW::GetTarget_Cr3(HANDLE pid)
{
	PEPROCESS Pe_0{};
	UINT_PTR CR3{};
	NTSTATUS status = ((pPsLookupProcessByProcessId)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsLookupProcessByProcessId, Gloable::get().Gloablepub))(pid, &Pe_0);
	if (!NT_SUCCESS(status))
	{
		auto print_5 = Encrypt("failed to get eprocess");
		MYLOG(print_5, true);
		return 0;
	}

	if (Gloable::get().Gvar_version.dwBuildNumber >= WIN10_1803)
	{
		if (!R0Mem::get().MiAddrIsValid((uintptr_t)Pe_0) || !this->IsVaildEprocess((uintptr_t)Pe_0))
		{
			((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub))(Pe_0);
			return NULL;
		}
	}
	else
	{
		if (((pPsGetProcessExitStatus)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsGetProcessExitStatus, Gloable::get().Gloablepub))(Pe_0) != 0x103)
		{
			auto print_6 = Encrypt("process exited");
			MYLOG(print_6, true);
			((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub))(Pe_0);
			return 0;
		}
	}

	ULONG64 Pml4e = this->GetPml4e((ULONG64)Pe_0);
	if (!Pml4e)
	{
		auto print_7 = Encrypt("faild to get Pml4e");
		MYLOG(print_7, true);
		((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub))(Pe_0);
		return 0;
	}

	static ULONG OS = this->InitOSOffset();
	if (OS == 0)
	{
		auto print_8 = Encrypt("failed to get OS Infomation");
		MYLOG(print_8, true);
		((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub))(Pe_0);
		return 0;
	}

	ULONG BaseModule = 0;
	ULONG SizeModule = 0;

	ULONG_PTR MmNumberOfPhysicalPages = 0xffffff;
	ULONG_PTR G_MmPfnDatabase = *(ULONG_PTR*)Gloable_1_GVar::get().GVar_pMmPfnDatabase;

	if (!G_MmPfnDatabase)
	{
		auto print_9 = Encrypt("G_MmPfnDatabase is null");
		MYLOG(print_9, true);
		return 0;
	}

	for (size_t i = 0; i < MmNumberOfPhysicalPages * 4; ++i)
	{
		uintptr_t pnfinfo = (G_MmPfnDatabase + i * 0x30);
		PEPROCESS fackPe_1 = (PEPROCESS)((*(PLIST_ENTRY)(pnfinfo + Gloable::get().Off_pfn_ListEntry))).Flink;
		PEPROCESS realPe_1 = fackPe_1;

		if (OS >= WIN11_24H2)
		{
			if ((PEPROCESS)this->DecryptEprocess_WIN1124H2((INT_PTR)fackPe_1) == Pe_0)
			{
				realPe_1 = (PEPROCESS)this->DecryptEprocess_WIN1124H2((INT_PTR)fackPe_1);
			}
			else if ((PEPROCESS)this->DecryptEprocess_WIN1124H2_2((INT_PTR)fackPe_1) == Pe_0)
			{
				realPe_1 = (PEPROCESS)this->DecryptEprocess_WIN1124H2_2((INT_PTR)fackPe_1);
			}
			else
			{
				continue;
			}
		}
		else if (OS > WIN10_1703)
		{
			if ((PEPROCESS)this->DecryptEprocess((INT_PTR)fackPe_1) == Pe_0)
			{
				realPe_1 = (PEPROCESS)this->DecryptEprocess((INT_PTR)fackPe_1);
			}
			else
			{
				continue;
			}
		}

		if (realPe_1 == Pe_0)
		{
			ULONG64 CurrentPteAddress = *((ULONG64*)(pnfinfo + Gloable::get().Off_pfn_PteAddress));
			ULONG64 Currentu4 = *(ULONG64*)(pnfinfo + Gloable::get().Off_pfn_u4);
			ULONG64 CurrentPteFream = Currentu4 & 0xFFFFFFFFFF;
			if (Pml4e >> 0x0c != CurrentPteAddress >> 0x0c || i != CurrentPteFream) continue;
			CR3 = i << 12;
			break;
		}
	}
	((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub))(Pe_0);
	if (!CR3)
	{
		auto print_10 = Encrypt("failed to get cr3");
		MYLOG(print_10, true);
	}
	return CR3;
}

ULONG64 RW::GetTarget_Cr3_ByEProcess(HANDLE pid)
{
	PEPROCESS Pe_0{};
	UINT_PTR CR3{};
	NTSTATUS status = ((pPsLookupProcessByProcessId)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsLookupProcessByProcessId, Gloable::get().Gloablepub))(pid, &Pe_0);
	if (!NT_SUCCESS(status))
	{
		auto print_5 = Encrypt("failed to get eprocess");
		MYLOG(print_5, true);
		return 0;
	}

	if (Gloable::get().Gvar_version.dwBuildNumber >= WIN10_1803)
	{
		if (!R0Mem::get().MiAddrIsValid((uintptr_t)Pe_0) || !this->IsVaildEprocess((uintptr_t)Pe_0))
		{
			((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub))(Pe_0);
			return NULL;
		}
	}
	else
	{
		if (((pPsGetProcessExitStatus)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsGetProcessExitStatus, Gloable::get().Gloablepub))(Pe_0) != 0x103)
		{
			auto print_6 = Encrypt("process exited");
			MYLOG(print_6, true);
			((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub))(Pe_0);
			return 0;
		}
	}

	CR3 = *(ULONG64*)((ULONG64)Pe_0 + Gloable::get().Off_KPROCESS_DirectoryTableBase);
	((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub))(Pe_0);
	return CR3;
}

BOOLEAN RW::IsSubString(UNICODE_STRING str1, UNICODE_STRING str2)
{
	if (str2.Length > str1.Length) return FALSE;
	for (USHORT i = 0; i <= (str1.Length - str2.Length) / sizeof(WCHAR); i++) {
		UNICODE_STRING subStr1{};
		subStr1.Length = str2.Length;
		subStr1.MaximumLength = str2.Length;
		subStr1.Buffer = &str1.Buffer[i];
		if (((pRtlCompareUnicodeString)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlCompareUnicodeString, Gloable::get().Gloablepub))(&subStr1, &str2, TRUE) == 0) return TRUE;
	}
	return FALSE;
}

PEPROCESS RW::LookupProcess(HANDLE Pid)
{
	PEPROCESS eprocess = NULL;
	NTSTATUS Status = STATUS_UNSUCCESSFUL;
	auto print_11 = Encrypt("fn_PsLookupProcessByProcessId is nullptr");
	if (!((pPsLookupProcessByProcessId)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsLookupProcessByProcessId, Gloable::get().Gloablepub))) { MYLOG(print_11, true); return nullptr; }
	Status = ((pPsLookupProcessByProcessId)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsLookupProcessByProcessId, Gloable::get().Gloablepub))(Pid, &eprocess);
	if (NT_SUCCESS(Status))
	{
		if (Gloable::get().Gvar_version.dwBuildNumber >= WIN10_1803)
		{
			if (!R0Mem::get().MiAddrIsValid((uintptr_t)eprocess) || !this->IsVaildEprocess((uintptr_t)eprocess))
			{
				auto print_12 = Encrypt("fn_ObfDereferenceObject is nullptr");
				if (!((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub))) { MYLOG(print_12, true); return nullptr; }
				((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub))(eprocess);
				return NULL;
			}
		}
		else
		{
			if (((pPsGetProcessExitStatus)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsGetProcessExitStatus, Gloable::get().Gloablepub))(eprocess) != 0x103)
			{
				((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub))(eprocess);
				return NULL;
			}
		}

		auto print_13 = Encrypt("fn_ObfDereferenceObject is nullptr");
		if (!((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub))) { MYLOG(print_13, true); return nullptr; }
		((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub))(eprocess);
		return eprocess;
	}
	else
	{
	}
	return NULL;
}

HANDLE RW::GetPid(const char* ProcessName, const wchar_t* PathName, ULONG64 NameSize, ULONG64 InheritedID, const wchar_t* Vadfilenodename)
{
	char Process_Name[256] = { 0 };
	wchar_t Path_Name[256] = { 0 };
	wchar_t VadKernelName[256] = { 0 };
	ULONG64 Name_Size = NameSize;
	int Type{};

	strcpy(Process_Name, ProcessName);
	wcscpy(Path_Name, PathName);
	if (Vadfilenodename)
	{
		wcscpy(VadKernelName, Vadfilenodename);
		Type = 1;
	}

	return this->EnumProcess(Process_Name, Name_Size, Path_Name, InheritedID, VadKernelName, Type);
}

NTSTATUS RW::ReadPhysicalAddress(PVOID address, PVOID buffer, SIZE_T size, SIZE_T* BytesTransferred)
{
	NTSTATUS status = STATUS_SUCCESS;
	MM_COPY_ADDRESS Read = { 0 };
	Read.PhysicalAddress.QuadPart = (LONG64)address;
	status = ((pMmCopyMemory)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmCopyMemory, Gloable::get().Gloablepub))(buffer, Read, size, MM_COPY_MEMORY_PHYSICAL, BytesTransferred);
	if (!NT_SUCCESS(status)) {
		ULONG_PTR MmPfnDatabase = *(ULONG_PTR*)Gloable_1_GVar::get().GVar_pMmPfnDatabase;
		ULONG_PTR u4Flags = *(ULONG_PTR*)(MmPfnDatabase + ((ULONG64)address >> 12) * 48 + Gloable::get().Off_pfn_u4);
		if ((u4Flags >> WIN1123H2_PfnExits & 1) != 1) {
			auto print_14 = Encrypt("PfnExits is zero");
			MYLOG(print_14, true);
			*(ULONG_PTR*)(MmPfnDatabase + ((ULONG64)address >> 12) * 48 + Gloable::get().Off_pfn_u4) = u4Flags | (1ull << WIN1123H2_PfnExits);
			status = ((pMmCopyMemory)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmCopyMemory, Gloable::get().Gloablepub))(buffer, Read, size, MM_COPY_MEMORY_PHYSICAL, BytesTransferred);
		}
	}
	return status;
}

void RW::ReadPhysicalAddress(const UINT32 pageIndex, PVOID targetAddress, ULONG64* buffer, const SIZE_T size)
{
	const ULONG pageOffset = (ULONG64)targetAddress % PAGE_SIZE;
	const ULONG64 pageStartPhysical = (ULONG64)targetAddress - pageOffset;
	_PAGE* pageInfo = &PageList[pageIndex];
	const ULONG64 OldPFN = pageInfo->PTE->PFN;
	pageInfo->PTE->PFN = PAGE_TO_PFN(pageStartPhysical);
	__invlpg(pageInfo->VirtualAddress);
	const PVOID virtualAddress = (PVOID)(((ULONG64)(pageInfo->VirtualAddress) + pageOffset));
	if (R0Mem::get().MiAddrIsValid((ULONG64)virtualAddress) && R0Mem::get().MiAddrIsValid((ULONG64)buffer)) {
		memcpy(buffer, virtualAddress, size);
	}
	pageInfo->PTE->PFN = OldPFN;
	__invlpg(pageInfo->VirtualAddress);
}

NTSTATUS RW::WritePhysicalAddress(PVOID address, PVOID buffer, SIZE_T size, SIZE_T* BytesTransferred)
{
	if (!address) return STATUS_UNSUCCESSFUL;
	PHYSICAL_ADDRESS Write = { 0 };
	Write.QuadPart = (LONG64)address;
	PVOID map = Gloable::get().fn_MmMapIoSpaceEx(Write, size, PAGE_READWRITE);
	if (!map) return STATUS_UNSUCCESSFUL;
	RtlCopyMemory(map, buffer, size);
	*BytesTransferred = size;
	((pMmUnmapIoSpace)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmUnmapIoSpace, Gloable::get().Gloablepub))(map, size);
	return STATUS_SUCCESS;
}

void RW::WritePhysicalAddress(const UINT32 pageIndex, ULONG64 targetAddress, ULONG64* buffer, SIZE_T size)
{
	ULONG pageOffset = targetAddress % PAGE_SIZE;
	ULONG64 pageStartPhysical = targetAddress - pageOffset;
	_PAGE* pageInfo = &PageList[pageIndex];
	const ULONG64 OldPFN = pageInfo->PTE->PFN;
	pageInfo->PTE->PFN = PAGE_TO_PFN(pageStartPhysical);
	__invlpg(pageInfo->VirtualAddress);
	const PVOID virtualAddress = (PVOID)(((ULONG64)(pageInfo->VirtualAddress) + pageOffset));
	if (R0Mem::get().MiAddrIsValid((ULONG64)virtualAddress) && R0Mem::get().MiAddrIsValid((ULONG64)buffer)) {
		memcpy(virtualAddress, buffer, size);
	}
	pageInfo->PTE->PFN = OldPFN;
	__invlpg(pageInfo->VirtualAddress);
}
ULONG64 RW::TransformationCR3(ULONG64 cr3, ULONG64 VirtualAddress)
{
	cr3 &= ~0xf;
	ULONG64 PAGE_OFFSET = VirtualAddress & ~(~0ul << 12);
	SIZE_T BytesTransferred = 0;
	ULONG64 a = 0, b = 0, c = 0;
	this->ReadPhysicalAddress((PVOID)(cr3 + 8 * ((VirtualAddress >> 39) & (0x1ffll))), &a, sizeof(a), &BytesTransferred);
	if (~a & 1) return 0;
	this->ReadPhysicalAddress((PVOID)((a & ((~0xfull << 8) & 0xfffffffffull)) + 8 * ((VirtualAddress >> 30) & (0x1ffll))), &b, sizeof(b), &BytesTransferred);
	if (~b & 1) return 0;
	if (b & 0x80) return (b & (~0ull << 42 >> 12)) + (VirtualAddress & ~(~0ull << 30));
	this->ReadPhysicalAddress((PVOID)((b & ((~0xfull << 8) & 0xfffffffffull)) + 8 * ((VirtualAddress >> 21) & (0x1ffll))), &c, sizeof(c), &BytesTransferred);
	if (~c & 1) return 0;
	if (c & 0x80) return (c & ((~0xfull << 8) & 0xfffffffffull)) + (VirtualAddress & ~(~0ull << 21));
	ULONG64 address = 0;
	this->ReadPhysicalAddress((PVOID)((c & ((~0xfull << 8) & 0xfffffffffull)) + 8 * ((VirtualAddress >> 12) & (0x1ffll))), &address, sizeof(address), &BytesTransferred);
	address &= ((~0xfull << 8) & 0xfffffffffull);
	if (!address) return 0;
	return address + PAGE_OFFSET;
}

ULONG64 RW::TransformationCR3(const int pageindex, ULONG64 cr3, ULONG64 VirtualAddress)
{
	cr3 &= ~0xf;
	ULONG64 PAGE_OFFSET = VirtualAddress & ~(~0ul << 12);
	ULONG64 a = 0, b = 0, c = 0;
	this->ReadPhysicalAddress(pageindex, (PVOID)(cr3 + 8 * ((VirtualAddress >> 39) & (0x1ffll))), &a, sizeof(a));
	if (~a & 1) return 0;
	this->ReadPhysicalAddress(pageindex, (PVOID)((a & ((~0xfull << 8) & 0xfffffffffull)) + 8 * ((VirtualAddress >> 30) & (0x1ffll))), &b, sizeof(b));
	if (~b & 1) return 0;
	if (b & 0x80) return (b & (~0ull << 42 >> 12)) + (VirtualAddress & ~(~0ull << 30));
	this->ReadPhysicalAddress(pageindex, (PVOID)((b & ((~0xfull << 8) & 0xfffffffffull)) + 8 * ((VirtualAddress >> 21) & (0x1ffll))), &c, sizeof(c));
	if (~c & 1) return 0;
	if (c & 0x80) return (c & ((~0xfull << 8) & 0xfffffffffull)) + (VirtualAddress & ~(~0ull << 21));
	ULONG64 address = 0;
	this->ReadPhysicalAddress(pageindex, (PVOID)((c & ((~0xfull << 8) & 0xfffffffffull)) + 8 * ((VirtualAddress >> 12) & (0x1ffll))), &address, sizeof(address));
	address &= ((~0xfull << 8) & 0xfffffffffull);
	if (!address) return 0;
	return address + PAGE_OFFSET;
}

void RW::Physical_Read(HANDLE PID, ULONG_PTR Cr3, ULONG64 address, SIZE_T size, ULONG64 Buffer)
{
	NTSTATUS Status = STATUS_SUCCESS;
	SIZE_T read = 0;
	while (size)
	{
		ULONG64 PhysicalAddress = this->TransformationCR3(Cr3, address + read);
		ULONG64 ReadSize = min(PAGE_SIZE - (PhysicalAddress & 0xfff), size);
		SIZE_T BytesTransferred = 0;
		Status = this->ReadPhysicalAddress(reinterpret_cast<PVOID>(PhysicalAddress), reinterpret_cast<PVOID>(Buffer + read), ReadSize, &BytesTransferred);
		size -= BytesTransferred;
		read += BytesTransferred;
		if (!NT_SUCCESS(Status)) break;
		if (!BytesTransferred) break;
	}
}

void RW::Physical_Read2(HANDLE PID, ULONG_PTR Cr3, ULONG64 address, SIZE_T size, ULONG64 Buffer)
{
	const UINT32 pageIndex = KeGetCurrentProcessorIndex();

	NTSTATUS Status = STATUS_SUCCESS;

	if (address <= 0 || (UINT_PTR)address > 0x7FFFFFFFFFFF || size <= 0 || Buffer <= 0) return;

	if (Cr3)
	{
		ULONG64 TargetAddress = (ULONG64)address;
		SIZE_T TargetSize = size;
		SIZE_T read = 0;

		while (TargetSize)
		{
			ULONG64 PhysicalAddress = this->TransformationCR3(pageIndex, Cr3, TargetAddress + read);
			ULONG64 ReadSize = min(PAGE_SIZE - (PhysicalAddress & 0xfff), TargetSize);
			this->ReadPhysicalAddress(pageIndex, (PVOID)(PhysicalAddress), (ULONG64*)((UINT_PTR)Buffer + read), ReadSize);
			TargetSize -= ReadSize;
			read += ReadSize;
		}
	}
}

int RW::Physical_Write(HANDLE PID, ULONG_PTR Cr3, ULONG64 address, SIZE_T size, ULONG64 buf)
{
	NTSTATUS Status = STATUS_SUCCESS;
	SIZE_T read = 0;
	while (size)
	{
		ULONG64 PhysicalAddress = this->TransformationCR3(Cr3, address + read);
		ULONG64 WriteSize = min(PAGE_SIZE - (PhysicalAddress & 0xfff), size);
		SIZE_T BytesTransferred = 0;
		Status = this->WritePhysicalAddress(reinterpret_cast<PVOID>(PhysicalAddress), reinterpret_cast<PVOID>(buf + read), WriteSize, &BytesTransferred);
		size -= BytesTransferred;
		read += BytesTransferred;
		if (!NT_SUCCESS(Status)) return 2;
		if (!BytesTransferred) return 3;
	}
	return 0;
}

int RW::Physical_Write2(HANDLE PID, ULONG_PTR Cr3, ULONG64 address, SIZE_T size, ULONG64 buf)
{
	const UINT32 pageIndex = KeGetCurrentProcessorIndex();

	NTSTATUS Status = STATUS_SUCCESS;

	if (address <= 0 || (UINT_PTR)address > 0x7FFFFFFFFFFF || size <= 0 || buf <= 0) return 2;

	if (Cr3)
	{
		ULONG64 TargetAddress = (ULONG64)address;
		SIZE_T TargetSize = size;
		SIZE_T write = 0;

		while (TargetSize)
		{
			ULONG64 PhysicalAddress = this->TransformationCR3(pageIndex, Cr3, TargetAddress + write);
			ULONG64 writeSize = min(PAGE_SIZE - (PhysicalAddress & 0xfff), TargetSize);
			this->WritePhysicalAddress(pageIndex, (PhysicalAddress), (ULONG64*)((UINT_PTR)buf + write), writeSize);
			TargetSize -= writeSize;
			write += writeSize;
		}

		return 0;
	}
	return 1;
}

ULONG64 RW::GetPte(ULONG_PTR Cr3, ULONG64 VirtualAddress)
{
	const UINT32 pageIndex = KeGetCurrentProcessorIndex();
	ULONG64 pte = NULL;
	SIZE_T BytesTransferred = 0;
	ULONG64 pde = this->GetPde(Cr3, VirtualAddress);
	if (!pde) { return 0; }
	if (pde & 0x80) { return (pde & ((~0xfull << 8) & 0xfffffffffull)) + (VirtualAddress & ~(~0ull << 21)); }
	this->ReadPhysicalAddress(pageIndex, (PVOID)((pde & ((~0xfull << 8) & 0xfffffffffull)) + 8 * ((VirtualAddress >> 12) & (0x1ffll))), &pte, sizeof(pte));
	if (!pte) return 0;
	return pte;
}

ULONG64 RW::GetPde(ULONG_PTR Cr3, ULONG64 VirtualAddress)
{
	const UINT32 pageIndex = KeGetCurrentProcessorIndex();
	ULONG64 pde = NULL;
	SIZE_T BytesTransferred = 0;
	ULONG64 pdpte = this->GetPdpte(Cr3, VirtualAddress);
	if (!pdpte) { return 0; }
	if (pdpte & 0x80) { return (pdpte & (~0ull << 42 >> 12)) + (VirtualAddress & ~(~0ull << 30)); }
	this->ReadPhysicalAddress(pageIndex, (PVOID)((pdpte & ((~0xfull << 8) & 0xfffffffffull)) + 8 * ((VirtualAddress >> 21) & (0x1ffll))), &pde, sizeof(pde));
	if (~pde & 1) { return 0; }
	return pde;
}

ULONG64 RW::GetPdpte(ULONG_PTR Cr3, ULONG64 VirtualAddress)
{
	const UINT32 pageIndex = KeGetCurrentProcessorIndex();
	ULONG64 pdpte = NULL;
	SIZE_T BytesTransferred = 0;
	ULONG64 pxe = this->GetPml4e(Cr3, VirtualAddress);
	if (!pxe) { return 0; }
	this->ReadPhysicalAddress(pageIndex, (PVOID)((pxe & ((~0xfull << 8) & 0xfffffffffull)) + 8 * ((VirtualAddress >> 30) & (0x1ffll))), &pdpte, sizeof(pdpte));
	if(~pdpte & 1) { return 0; }
	return pdpte;
}

ULONG64 RW::GetPml4e(ULONG_PTR Cr3, ULONG64 VirtualAddress)
{
	const UINT32 pageIndex = KeGetCurrentProcessorIndex();
	Cr3 &= ~0xf;
	ULONG64 pxe = NULL;
	SIZE_T BytesTransferred = 0;
	this->ReadPhysicalAddress(pageIndex, (PVOID)(Cr3 + 8 * ((VirtualAddress >> 39) & (0x1ffll))), &pxe, sizeof(pxe));
	if (~pxe & 1) { return 0; }
	return pxe;
}

PVOID RW::PhysicalToVirtual(ULONG64 physicalAddress)
{
	PHYSICAL_ADDRESS physical{};
	physical.QuadPart = physicalAddress;
	return ((pMmGetVirtualForPhysical2)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmGetVirtualForPhysical2, Gloable::get().Gloablepub))(physical);
}

NTSTATUS RW::InitializeReadMemory()
{
	R0Mem::get().GetVaTypeAddress(Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2 ? _MI_SYSTEM_VA_TYPE_ENUM_WIN11_24H2::MiVaNonPagedPool_WIN11_24H2 : _MI_SYSTEM_VA_TYPE_ENUM::MiVaNonPagedPool, this->NonPagePoolStart, this->NonPagePoolEnd);

	for (UINT32 i = 0; i < 64; i++)
	{
		PHYSICAL_ADDRESS maxAddress{};
		maxAddress.QuadPart = MAXULONG64;

		PageList[i].VirtualAddress = ((pMmAllocateContiguousMemory)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmAllocateContiguousMemory, Gloable::get().Gloablepub))(PAGE_SIZE, maxAddress);
		if (!PageList[i].VirtualAddress)
			return STATUS_UNSUCCESSFUL;

		PageList[i].PTE = this->MemoryGetPte((ULONG64)(PageList[i].VirtualAddress));
		if (!PageList[i].PTE)
			return STATUS_UNSUCCESSFUL;
	}

	return STATUS_SUCCESS;
}

PTE* RW::MemoryGetPte(const ULONG64 address)
{
	VIRTUAL_ADDRESS virtualAddress{};
	virtualAddress.Value = address;

	PTE_CR3 cr3{};
	cr3.Value = __readcr3();

	PML4E* pml4 = (PML4E*)(this->PhysicalToVirtual(PFN_TO_PAGE(cr3.Pml4)));
	const PML4E* pml4e = (pml4 + virtualAddress.Pml4Index);
	if (!pml4e->Present)
		return 0;

	PDPTE* pdpt = (PDPTE*)(this->PhysicalToVirtual(PFN_TO_PAGE(pml4e->Pdpt)));
	const PDPTE* pdpte = pdpte = (pdpt + virtualAddress.PdptIndex);
	if (!pdpte->Present)
		return 0;

	if (pdpte->PageSize)
		return 0;

	PDE* pd = (PDE*)(this->PhysicalToVirtual(PFN_TO_PAGE(pdpte->Pd)));
	const PDE* pde = pde = (pd + virtualAddress.PdIndex);
	if (!pde->Present)
		return 0;

	if (pde->PageSize)
		return 0;

	PTE* pt = (PTE*)(this->PhysicalToVirtual(PFN_TO_PAGE(pde->Pt)));
	PTE* pte = (pt + virtualAddress.PtIndex);
	if (!pte->Present)
		return 0;

	return pte;
}

ULONG64 RW::GetNonPagePoolStart() const
{
	return this->NonPagePoolStart;
}

ULONG64 RW::GetNonPagePoolEnd() const
{
	return this->NonPagePoolEnd;
}

void RW::SetwinlogonEP(ULONG64 Value)
{
	this->winlogonEP = Value;
}

void RW::SetwinlogonCr3(ULONG64 Value)
{
	this->winlogonCr3 = Value;
}

ULONG64 RW::GetwinlogonCr3()
{
	return this->winlogonCr3;
}

ULONG64 RW::GetwinlogonEP()
{
	return this->winlogonEP;
}
