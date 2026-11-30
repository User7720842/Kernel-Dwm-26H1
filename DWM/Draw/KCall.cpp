#include "..\..\Crypt\Crypter.hpp"

#include "..\..\PDB Analyze\GloableInitialize.h"
#include "..\..\Utils\Utils.h"
#include "..\..\AsmCode\KernelAsm.h"
#include "..\..\PTE\r0Memory.h"
#include "..\..\R3Mem\R3Mem.h"
#include "..\..\RW\RW.h"
#include "KCall.h"
#include <ntimage.h>

bool KCall::InitializeKCall()
{
	if (!((pMmCreateKernelStack)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmCreateKernelStack, Gloable::get().Gloablepub)) || !((pMmDeleteKernelStack)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmDeleteKernelStack, Gloable::get().Gloablepub))) {
		auto error_Str = Encrypt("faild to get fn_MmCreateKernelStack or fn_MmDeleteKernelStack");
		MYLOG(error_Str, true);
		return false;
	}

	WCHAR wstr[50];
	auto path_str = Encrypt("\\SystemRoot\\System32\\ntdll.dll");
	Utils::get().AnsiToUnicode(path_str, wstr, 49);
	KBuffer ntdll = this->KLoadLibrary(wstr);
	if (!ntdll.Address || !ntdll.Size) {
		auto error_Str2 = Encrypt("faild to Load ntdll");
		MYLOG(error_Str2, true);
		return false;
	}

	auto path_str2 = Encrypt("\\SystemRoot\\System32\\user32.dll");
	Utils::get().AnsiToUnicode(path_str2, wstr, 49);
	KBuffer user32 = this->KLoadLibrary(wstr);
	if (!user32.Address || !user32.Size) {
		auto error_Str3 = Encrypt("faild to Load user32");
		MYLOG(error_Str3, true);
		return false;
	}

	auto printStr = Encrypt("ntdll.Address = %llX | user32.Address = %llX");

	auto Section_str = Encrypt(".text");
	auto Code_str = Encrypt("48 8B 4C 24 ?? 48 8B 54 24 ?? 4C");
	auto Code_str2 = Encrypt("45 33 C0 48 89 44 24 20 48 8D 4C 24 20");
	precall_offset = (ULONG)(Utils::get().ScanSection_Image(ntdll.Address, Section_str, Code_str) - (ULONG_PTR)ntdll.Address);
	postcall_offset = (ULONG)(Utils::get().ScanSection_Image(user32.Address, Section_str, Code_str2) - (ULONG_PTR)user32.Address);

	this->KFreeLibrary(ntdll);
	this->KFreeLibrary(user32);

	ULONG64 pSyscall = ((ULONG64)AsmReadMsr(0xC0000082));
	if (!pSyscall) {
		auto error_str4 = Encrypt("faild to find nt!KiSystemCall64 address");
		MYLOG(error_str4, true);
		return false;
	}

	ULONG offset = *(ULONG*)(pSyscall + 8);
	if ((offset & 0xFF) != 0x10) {
		auto error_str5 = Encrypt("faild to find text flags");
		MYLOG(error_str5, true);
		return false;
	}
	offset &= 0xFF00;
	this->m_offset_stack = offset + 8;
	if (offset != 0) {
		this->m_kvashadow = 1;
	}
	else {
		this->m_kvashadow = 0;
	}

	auto print_str = Encrypt("precall_offset = %X | postcall_offset = %X | pSyscall = %llX | m_offset_stack = %X | m_kvashadow = %d");
	return true;
}

KBuffer KCall::KLoadLibrary(LPCWSTR ModuleFileName)
{
	NTSTATUS status{};
	HANDLE hFile{};
	OBJECT_ATTRIBUTES oa{};
	IO_STATUS_BLOCK isb{};
	UNICODE_STRING uFileName{};

	((pRtlInitUnicodeString)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlInitUnicodeString, Gloable::get().Gloablepub))(&uFileName, ModuleFileName);
	InitializeObjectAttributes(&oa, &uFileName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
	status = ((pIoCreateFile)RsaImport::get().Decrypt64(Gloable::get().enc_fn_IoCreateFile, Gloable::get().Gloablepub))(&hFile, FILE_READ_DATA, &oa, &isb, NULL, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_OPEN, FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0, CreateFileTypeNone, NULL, IO_NO_PARAMETER_CHECKING);
	if (!NT_SUCCESS(status))return { 0,0 };
	FILE_STANDARD_INFORMATION fileInfo{};
	FILE_POSITION_INFORMATION posinfo{};
	posinfo.CurrentByteOffset.QuadPart = 0;
	status = ((pZwSetInformationFile)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwSetInformationFile, Gloable::get().Gloablepub))(hFile, &isb, &posinfo, sizeof(FILE_POSITION_INFORMATION), FilePositionInformation);
	if (!NT_SUCCESS(status)) {
		((pZwClose)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwClose, Gloable::get().Gloablepub))(hFile);
		return { 0,0 };
	}
	status = ((pZwQueryInformationFile)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwQueryInformationFile, Gloable::get().Gloablepub))(hFile, &isb, &fileInfo, sizeof(FILE_STANDARD_INFORMATION), FileStandardInformation);
	if (!NT_SUCCESS(status)) {
		((pZwClose)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwClose, Gloable::get().Gloablepub))(hFile);
		return { 0,0 };
	}
	LARGE_INTEGER FileSize = fileInfo.EndOfFile;

	ULONG FileImageSize = FileSize.QuadPart;
	PUCHAR FileImage = (PUCHAR)((pExAllocatePool)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePool, Gloable::get().Gloablepub))(NonPagedPoolNx, FileImageSize);
	status = ((pZwReadFile)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwReadFile, Gloable::get().Gloablepub))(hFile, NULL, NULL, NULL, &isb, FileImage, FileSize.QuadPart, NULL, NULL);
	if (!NT_SUCCESS(status)) {
		((pZwClose)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwClose, Gloable::get().Gloablepub))(hFile);
		((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(FileImage, 0);
		return { 0,0 };
	}
	((pZwClose)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwClose, Gloable::get().Gloablepub))(hFile);

	IMAGE_DOS_HEADER* idh = (IMAGE_DOS_HEADER*)FileImage;
	IMAGE_NT_HEADERS64* inh = (IMAGE_NT_HEADERS64*)(FileImage + idh->e_lfanew);
	IMAGE_SECTION_HEADER* ish = IMAGE_FIRST_SECTION(inh);
	ULONG ModSize = inh->OptionalHeader.SizeOfImage;
	PUCHAR ModuleHandle = (PUCHAR)((pExAllocatePool)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePool, Gloable::get().Gloablepub))(NonPagedPoolNx, ModSize);

	memcpy(ModuleHandle, FileImage, inh->OptionalHeader.SizeOfHeaders);
	for (int i = 0; i < inh->FileHeader.NumberOfSections; i++) {
		memcpy(ModuleHandle + ish[i].VirtualAddress, FileImage + ish[i].PointerToRawData, ish[i].SizeOfRawData);
	}
	((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(FileImage, 0);
	return { ModuleHandle,ModSize };
}

KBuffer KCall::KLoadLibrary2(LPCWSTR ModuleFileName, ULONG64 BaseAddress)
{
	NTSTATUS status{};
	HANDLE hFile{};
	OBJECT_ATTRIBUTES oa{};
	IO_STATUS_BLOCK isb{};
	UNICODE_STRING uFileName{};
	const ULONG POOL_TAG = 'rdLk';

	((pRtlInitUnicodeString)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlInitUnicodeString, Gloable::get().Gloablepub))(&uFileName, ModuleFileName);
	InitializeObjectAttributes(&oa, &uFileName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
	status = ((pIoCreateFile)RsaImport::get().Decrypt64(Gloable::get().enc_fn_IoCreateFile, Gloable::get().Gloablepub))(&hFile, FILE_READ_DATA, &oa, &isb, NULL, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_OPEN, FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0, CreateFileTypeNone, NULL, IO_NO_PARAMETER_CHECKING);
	if (!NT_SUCCESS(status)) return { 0,0 };

	FILE_STANDARD_INFORMATION fileInfo{};
	FILE_POSITION_INFORMATION posinfo{};
	posinfo.CurrentByteOffset.QuadPart = 0;
	status = ((pZwSetInformationFile)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwSetInformationFile, Gloable::get().Gloablepub))(hFile, &isb, &posinfo, sizeof(FILE_POSITION_INFORMATION), FilePositionInformation);
	if (!NT_SUCCESS(status)) {
		((pZwClose)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwClose, Gloable::get().Gloablepub))(hFile);
		return { 0,0 };
	}

	status = ((pZwQueryInformationFile)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwQueryInformationFile, Gloable::get().Gloablepub))(hFile, &isb, &fileInfo, sizeof(FILE_STANDARD_INFORMATION), FileStandardInformation);
	if (!NT_SUCCESS(status)) {
		((pZwClose)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwClose, Gloable::get().Gloablepub))(hFile);
		return { 0,0 };
	}

	LARGE_INTEGER FileSize = fileInfo.EndOfFile;
	ULONG FileImageSize = (ULONG)FileSize.QuadPart;
	PUCHAR FileImage = (PUCHAR)((pExAllocatePool)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePool, Gloable::get().Gloablepub))(NonPagedPoolNx, FileImageSize);
	if (!FileImage) {
		((pZwClose)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwClose, Gloable::get().Gloablepub))(hFile);
		return { 0,0 };
	}

	status = ((pZwReadFile)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwReadFile, Gloable::get().Gloablepub))(hFile, NULL, NULL, NULL, &isb, FileImage, FileSize.QuadPart, NULL, NULL);
	if (!NT_SUCCESS(status)) {
		((pZwClose)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwClose, Gloable::get().Gloablepub))(hFile);
		((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(FileImage, POOL_TAG);
		return { 0,0 };
	}
	((pZwClose)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ZwClose, Gloable::get().Gloablepub))(hFile);

	IMAGE_DOS_HEADER* idh = (IMAGE_DOS_HEADER*)FileImage;
	if (idh->e_magic != IMAGE_DOS_SIGNATURE) {
		((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(FileImage, POOL_TAG);
		return { 0,0 };
	}

	IMAGE_NT_HEADERS64* inh = (IMAGE_NT_HEADERS64*)(FileImage + idh->e_lfanew);
	if (inh->Signature != IMAGE_NT_SIGNATURE) {
		((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(FileImage, POOL_TAG);
		return { 0,0 };
	}

	IMAGE_SECTION_HEADER* ish = IMAGE_FIRST_SECTION(inh);
	ULONG ModSize = inh->OptionalHeader.SizeOfImage;
	PUCHAR ModuleHandle = (PUCHAR)((pExAllocatePool)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExAllocatePool, Gloable::get().Gloablepub))(NonPagedPoolNx, ModSize);
	if (!ModuleHandle) {
		((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(FileImage, POOL_TAG);
		return { 0,0 };
	}

	memcpy(ModuleHandle, FileImage, inh->OptionalHeader.SizeOfHeaders);

	for (int i = 0; i < inh->FileHeader.NumberOfSections; i++) {
		IMAGE_SECTION_HEADER* pSection = &ish[i];
		if (pSection->SizeOfRawData > 0) {
			memcpy(ModuleHandle + pSection->VirtualAddress, FileImage + pSection->PointerToRawData, pSection->SizeOfRawData);
		}

		if (pSection->Misc.VirtualSize > pSection->SizeOfRawData) {
			RtlZeroMemory(ModuleHandle + pSection->VirtualAddress + pSection->SizeOfRawData,
				pSection->Misc.VirtualSize - pSection->SizeOfRawData);
		}
	}

	ULONG64 Delta{};
	if (BaseAddress){
		Delta = (ULONG64)BaseAddress - inh->OptionalHeader.ImageBase;
	}
	else {
		Delta = (ULONG64)ModuleHandle - inh->OptionalHeader.ImageBase;
	}

	if (Delta != 0) {
		IMAGE_DATA_DIRECTORY* pRelocDir = &inh->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
		if (pRelocDir->VirtualAddress != 0 && pRelocDir->Size != 0) {
			IMAGE_BASE_RELOCATION* pRelocBlock = (IMAGE_BASE_RELOCATION*)(ModuleHandle + pRelocDir->VirtualAddress);
			while (pRelocBlock->VirtualAddress != 0 && pRelocBlock->SizeOfBlock != 0) {
				ULONG RelocItemCount = (pRelocBlock->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(USHORT);
				USHORT* pRelocItems = (USHORT*)(pRelocBlock + 1);

				for (ULONG j = 0; j < RelocItemCount; j++) {
					USHORT RelocItem = pRelocItems[j];
					UCHAR RelocType = (RelocItem >> 12) & 0x0F;
					ULONG RelocOffset = RelocItem & 0xFFF;

					if (RelocType == IMAGE_REL_BASED_DIR64) {
						ULONG64* pTargetAddr = (ULONG64*)(ModuleHandle + pRelocBlock->VirtualAddress + RelocOffset);
						*pTargetAddr += Delta;
					}
				}

				pRelocBlock = (IMAGE_BASE_RELOCATION*)((PUCHAR)pRelocBlock + pRelocBlock->SizeOfBlock);

				if ((PUCHAR)pRelocBlock > (ModuleHandle + pRelocDir->VirtualAddress + pRelocDir->Size)) {
					break;
				}
			}
		}
	}

	((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(FileImage, POOL_TAG);

	return { ModuleHandle, ModSize };
}

VOID KCall::KFreeLibrary(KBuffer ModuleHandle)
{
	((pExFreePoolWithTag)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ExFreePoolWithTag, Gloable::get().Gloablepub))(ModuleHandle.Address,0);
}

PVOID KCall::KAllocatePool(SIZE_T Size)
{
	if (this->KInitMemoryRoutine()) {
		ULONG64 rSize = this->InternalAlian4K(Size);
		PVOID result = 0;
		while (1) {
			result = (PVOID)((pMmAllocateIndependentPages)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmAllocateIndependentPages, Gloable::get().Gloablepub))(rSize, -1);
			if (result != 0) {
				break;
			}
			Utils::get().Sleep(500);
		}
		this->InternalSetPageProtection(result, rSize, PAGE_EXECUTE_READWRITE);
		if (!R0Mem::get().MiAddrIsExecute((ULONG64)result)) {
			ULONG64 rSize = this->InternalAlian4K(Size);
			for (int i = 0; i < rSize / 0x1000; i++) {
				PVOID addr = (PVOID)((ULONG64)result + i * 0x1000);
				HardwarePteX64* pte = (HardwarePteX64*)RW::get().GetPte((ULONG64)addr);
				if (pte) {
					pte->no_execute = 0;
					R3Mem::get().MmiFlushTLB(addr);
				}
			}
		}
		RtlZeroMemory(result, Size);
		return result;
	}
	return NULL;
}

bool KCall::TryInitProcess(ProcessContext* ctx)
{
	if (ctx->inited) {
		return true;
	}

	bool i_enable = AsmReadRFlags() & 0x200;
	if (i_enable) {
		AsmCli();
	}

	_CR4 cr4 = { 0 };
	cr4.all = AsmReadCr4();
	bool smap = cr4.SMAP == 1;
	if (smap == true) {
		cr4.SMAP = 0;
		AsmWriteCr4(cr4.all);
	}

	bool result = this->TryInitProcessImpl(ctx);

	if (smap == true) {
		cr4.SMAP = 1;
		AsmWriteCr4(cr4.all);
	}
	if (i_enable) {
		AsmSti();
	}

	if (result) {
		ctx->inited = result;
	}

	return result;
}

bool KCall::TryInitProcessImpl(ProcessContext* ctx)
{
	auto ntdll_str = Encrypt("ntdll.dll");
	auto user32_str = Encrypt("user32.dll");

	if (ctx->ntdll == 0) {
		ctx->ntdll = Utils::get().GetUserModeModuleBaseX64A(ntdll_str);
		ctx->PreCall = (PUCHAR)ctx->ntdll + precall_offset;
	}
	if (ctx->user32 == 0) {
		ctx->user32 = Utils::get().GetUserModeModuleBaseX64A(user32_str);
		ctx->PostCall = (PUCHAR)ctx->user32 + postcall_offset;
	}
	if (ctx->shell32 == 0) {
		ctx->shell32 = Utils::get().GetUserModeModuleBaseX64A(ntdll_str);
	}
	if (ctx->pKCallU == 0)
	{
		ctx->pKCallU = (UCHAR*)this->KAllocatePool(0x400);
	}

	if (ctx->ntdll && ctx->PostCall && ctx->PreCall && ctx->user32 && ctx->shell32) {
		for (int i = 0; i < 10; i++) {
			if (Gloable::get().Gvar_version.dwBuildNumber >= WIN11_24H2) {
				ctx->stack[i] = (ULONG64)KCall::get().KAllocatePool(0x6000) + 0x3000;
			}
			else {
				ctx->stack[i] = ((pMmCreateKernelStack)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmCreateKernelStack, Gloable::get().Gloablepub))(false, 0, 0);
			}
			ctx->stackUseStatus[i] = 0;
		}
		ctx->stackLock = 0;

		char shellcode[385] = {};
		auto Code_str = Encrypt("\x90\xEB\x08\x90\x90\x90\x90\x90\x90\x90\x90\x48\xC7\xC0\xE4\x0E\x00\x00\x48\x35\xDC\x0F\x00\x00\x48\x2B\xE0\x48\x83\xC4\x10\x74\x06\x75\x04\x90\x90\x90\x90\x48\x83\xEC\x10\x44\x0F\x29\x54\x24\x70\x0F\x29\x7C\x24\x40\x48\x8D\x84\x24\x00\x01\x00\x00\x44\x0F\x29\x58\x80\x44\x0F\x29\x70\xB0\x0F\x29\x74\x24\x30\x44\x0F\x29\x68\xA0\x44\x0F\x29\x44\x24\x50\x44\x0F\x29\x78\xC0\x44\x0F\x29\x4C\x24\x60\x44\x0F\x29\x60\x90\x48\x89\x68\xF8\x48\x8B\xEC\x48\x89\x18\x48\x89\x78\x08\x48\x89\x70\x10\x4C\x89\x68\x20\x4C\x89\x78\x30\x4C\x89\x60\x18\x4C\x89\x70\x28\x48\x89\x8D\xD8\x00\x00\x00\x49\x8D\x40\xD0\x48\x89\x85\xE0\x00\x00\x00\x68\x01\x09\x00\x00\x48\x81\x34\x24\x89\x08\x00\x00\x58\x65\x48\x8B\x18\x49\x89\x60\x20\x48\x8B\xB3\x90\x00\x00\x00\x48\x89\xB5\xD0\x00\x00\x00\xFA\x4C\x89\x43\x28\x4D\x8D\x48\x50\x4C\x89\x4B\x38\xE8\x00\x00\x00\x00\x58\x48\x2D\xCB\x00\x00\x00\x83\x38\x00\x74\x15\xE8\x00\x00\x00\x00\x58\x48\x2D\xE0\x00\x00\x00\x8B\x00\x67\x65\x4C\x89\x00\xEB\x0D\x65\x48\x8B\x3C\x25\x08\x00\x00\x00\x4C\x89\x47\x04\xB9\x00\x60\x00\x00\x4C\x2B\xC9\x65\x4C\x89\x04\x25\xA8\x01\x00\x00\x4C\x89\x4B\x30\x49\x8D\xA0\x70\xFE\xFF\xFF\x48\x8B\xFC\xB9\x32\x00\x00\x00\xF3\x48\xA5\x48\x8D\xAE\xF0\xFE\xFF\xFF\x0F\xAE\x55\xAC\x4C\x8B\x9D\xF8\x00\x00\x00\x48\x8B\xAD\xD8\x00\x00\x00\x48\x8B\x42\x10\x48\x8B\x62\x08\x48\x8B\x0A\xF3\x0F\x10\x42\x18\xF3\x0F\x10\x52\x28\xF3\x0F\x10\x4A\x20\xF3\x0F\x10\x5A\x30\x48\x83\x7A\x38\x00\x74\x04\x4C\x8B\x6A\x38\xE8\x00\x00\x00\x00\x48\x83\x04\x24\x07\xC3\x01\x0F\x01\xF8\x48\x0F\x07\x59\x66\xCF\xEF");

		memcpy(shellcode, Code_str, 385);
		*(ULONG*)(shellcode + 3) = this->m_offset_stack;
		*(ULONG*)(shellcode + 7) = this->m_kvashadow;
		memcpy(ctx->pKCallU, shellcode, sizeof(shellcode));
		rc4::rc4(ctx->pKCallU, 400);

		return true;
	}


	return false;
}

PVOID KCall::KAllocateHeap(SIZE_T Size)
{
	if (this->KInitMemoryRoutine()) {
		ULONG64 rSize = this->InternalAlian4K(Size);
		PVOID result = 0;
		while (1) {
			result = (PVOID)((pMmAllocateIndependentPages)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmAllocateIndependentPages, Gloable::get().Gloablepub))(rSize, -1);
			if (result != 0)
				break;
			Utils::get().Sleep(500);
		}
		RtlZeroMemory(result, Size);
		return result;
	}
	return NULL;
}

VOID KCall::KFreePool(PVOID Address, SIZE_T Size)
{
	if (this->KInitMemoryRoutine()) {
		ULONG64 rSize = this->InternalAlian4K(Size);
		((pMmFreeIndependentPages)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmFreeIndependentPages, Gloable::get().Gloablepub))((ULONG64)Address, rSize);
	}
	return;
}

ULONG64 KCall::KGetRspBase()
{
	return __readgsqword(0x1A8);
}

ULONG64 KCall::KGetProcessCr3(PEPROCESS Process)
{
	return *(PULONG64)(((PUCHAR)Process) + 0x28);
}

BOOLEAN KCall::KInitMemoryRoutine()
{
	if (!((pMmAllocateIndependentPages)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmAllocateIndependentPages, Gloable::get().Gloablepub)) || !((pMmSetPageProtection)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmSetPageProtection, Gloable::get().Gloablepub)) || !((pMmFreeIndependentPages)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmFreeIndependentPages, Gloable::get().Gloablepub))) {
		auto error_str = Encrypt("faild to InitMemoryRoutine");
		MYLOG(error_str, true);
		return false;
	}
	return true;
}

ULONG64 KCall::InternalAlian4K(ULONG64 Size)
{
	ULONG64 erse = Size % 0x1000;
	if (erse) {
		return Size + 0x1000 - erse;
	}
	return Size;
}

BOOLEAN KCall::InternalSetPageProtection(PVOID VirtualAddress, ULONG64 NumberOfBytes, ULONG NewProtect)
{
	ULONG64 rSize = this->InternalAlian4K(NumberOfBytes);
	ULONG64 cnt = rSize / 0x1000;
	ULONG64 Address = (ULONG64)VirtualAddress;
	for (ULONG64 i = 0; i < cnt; i++) {
		if (!((pMmSetPageProtection)RsaImport::get().Decrypt64(Gloable::get().enc_fn_MmSetPageProtection, Gloable::get().Gloablepub))((Address + i * 0x1000), 0x1000, NewProtect))
			return FALSE;
	}
	return TRUE;
}

void rc4::rc4(unsigned char* Data, unsigned long DataLen)
{
	unsigned char key[32];
	auto key_str = Encrypt("OIUADJ1231232JKHKJHWELkj12378987");
	memcpy(key, key_str, 32);
	rc4impl(Data, DataLen, key, 32);
}
