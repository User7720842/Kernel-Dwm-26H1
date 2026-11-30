#include "..\Crypt\Crypter.hpp"

#include "VAD.h"
#include "..\PDB Analyze\GloableInitialize.h"
#include "..\RW\RW.h"
#include "..\PTE\r0Memory.h"

void VAD::testfn0()
{
}
void VAD::testfn1()
{
}
void VAD::testfn2()
{
}
void VAD::testfn3()
{
}
void VAD::testfn4()
{
}

void VAD::QueryR3ModuleBasebyVad(HANDLE PID, const wchar_t* ModuleName, ULONG_PTR* ModuleAddress, SIZE_T* size, bool Query)
{
	wchar_t Kernel_ModuleName[256]{};
	UNICODE_STRING Ustr{};
	PEPROCESS Peprocess{};
	PRTL_AVL_TREE Table{};
	PMMVAD Root{};

	Peprocess = RW::get().LookupProcess(PID);
	if (!Query)
	{
		wcscpy(Kernel_ModuleName, ModuleName);
	}

	if (!Gloable::get().Off_EPROCESS_VadRoot)
	{
		auto error_str = Encrypt("faild to get Off_EPROCESS_VadRoot!");
		MYLOG(error_str, true);
		return;
	}

	Table = (PRTL_AVL_TREE)((UCHAR*)Peprocess + Gloable::get().Off_EPROCESS_VadRoot);
	if (!R0Mem::get().MiAddrIsValid((ULONG64)Table) || !Gloable::get().Off_EPROCESS_VadRoot)
	{
		auto error_str = Encrypt("faild to get Table or VadRoot! Table = %llX");
		MYLOG(error_str, true, (ULONG64)Table);
		return;
	}
	Root = (PMMVAD)Table->Root;

	if (!Root || !R0Mem::get().MiAddrIsValid((ULONG64)Root))
	{
		auto error_str = Encrypt("faild to get Root!");
		MYLOG(error_str, true);
		return;
	}

	if (wcslen(Kernel_ModuleName) != 0 || Query)
	{
		if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Subsection) && Root->Subsection)
		{
			if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Subsection->ControlArea) && Root->Subsection->ControlArea)
			{
				if (R0Mem::get().MiAddrIsValid((ULONG64)((Root->Subsection->ControlArea->FilePointer.Value >> 4) << 4)))
				{
					PFILE_OBJECT pFile = (PFILE_OBJECT)(Root->Subsection->ControlArea->FilePointer.Value & ~0xF);
					if (pFile && R0Mem::get().MiAddrIsValid((ULONG64)pFile))
					{
						if (&pFile->FileName && R0Mem::get().MiAddrIsValid((ULONG64)&pFile->FileName))
						{
							if (!Query)
							{
								((pRtlInitUnicodeString)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlInitUnicodeString, Gloable::get().Gloablepub))(&Ustr, Kernel_ModuleName);
								if (RW::get().IsSubString(pFile->FileName, Ustr))
								{
									ULONG64 startptr = (ULONG64)Root->Core.StartingVpnHigh;
									startptr = startptr << 32;
									*ModuleAddress = (startptr | Root->Core.StartingVpn) << PAGE_SHIFT;
									ULONG64 EndAddress = (((ULONG64)Root->Core.EndingVpnHigh << 32) | Root->Core.EndingVpn) << PAGE_SHIFT;
									*size = EndAddress - *ModuleAddress;
									return;
								}
							}
							else
							{
								ULONG64 startptr = (((ULONG64)Root->Core.StartingVpnHigh << 32) | Root->Core.StartingVpn) << PAGE_SHIFT;
								ULONG64 endptr = (((ULONG64)Root->Core.EndingVpnHigh << 32) | Root->Core.EndingVpn) << PAGE_SHIFT;
								auto printf = Encrypt("FileName: %wZ,\t Start: 0x%llX, Size = %llX");
								MYLOG(printf, false, &(pFile->FileName), startptr, endptr - startptr);
							}
						}
					}
				}
			}
		}
	}

	if (Table->Root->Left && R0Mem::get().MiAddrIsValid((ULONG64)Table->Root->Left))
	{
		EnumVad((MMVAD*)Table->Root->Left, Kernel_ModuleName, ModuleAddress, size, Query);
	}

	if (Table->Root->Right && R0Mem::get().MiAddrIsValid((ULONG64)Table->Root->Right))
	{
		EnumVad((MMVAD*)Table->Root->Right, Kernel_ModuleName, ModuleAddress, size, Query);
	}
}

void VAD::QueryAllVad(HANDLE PID)
{
	wchar_t Kernel_ModuleName[256]{};
	UNICODE_STRING Ustr{};
	PEPROCESS Peprocess{};
	PRTL_AVL_TREE Table{};
	PMMVAD Root{};

	Peprocess = RW::get().LookupProcess(PID);
	if (!Gloable::get().Off_EPROCESS_VadRoot)
	{
		auto error_str = Encrypt("faild to get Off_EPROCESS_VadRoot!");
		MYLOG(error_str, true);
		return;
	}

	Table = (PRTL_AVL_TREE)((UCHAR*)Peprocess + Gloable::get().Off_EPROCESS_VadRoot);
	if (!R0Mem::get().MiAddrIsValid((ULONG64)Table) || !Gloable::get().Off_EPROCESS_VadRoot)
	{
		auto error_str = Encrypt("faild to get Table or VadRoot! Table = %llX");
		MYLOG(error_str, true, (ULONG64)Table);
		return;
	}
	Root = (PMMVAD)Table->Root;

	if (!Root || !R0Mem::get().MiAddrIsValid((ULONG64)Root))
	{
		auto error_str = Encrypt("faild to get Root!");
		MYLOG(error_str, true);
		return;
	}

	if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Subsection) && Root->Subsection)
	{
		if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Subsection->ControlArea) && Root->Subsection->ControlArea)
		{
			ULONG64 startptr = (((ULONG64)Root->Core.StartingVpnHigh << 32) | Root->Core.StartingVpn) << PAGE_SHIFT;
			ULONG64 endptr = (((ULONG64)Root->Core.EndingVpnHigh << 32) | Root->Core.EndingVpn) << PAGE_SHIFT;
			auto print2 = Encrypt("Root: 0x%llX ,Start: 0x%llX, Size = %llX");
			MYLOG(print2, false, (ULONG64)Root, startptr, endptr - startptr);
		}
	}

	if (Table->Root->Left && R0Mem::get().MiAddrIsValid((ULONG64)Table->Root->Left))
	{
		EnumAllVad((MMVAD*)Table->Root->Left);
	}

	if (Table->Root->Right && R0Mem::get().MiAddrIsValid((ULONG64)Table->Root->Right))
	{
		EnumAllVad((MMVAD*)Table->Root->Right);
	}
}

void VAD::GetModuleBaseBySize(HANDLE PID, ULONG_PTR* ModuleAddress, SIZE_T size)
{
	PEPROCESS Peprocess{};
	PRTL_AVL_TREE Table{};
	PMMVAD Root{};

	Peprocess = RW::get().LookupProcess(PID);
	if (!Gloable::get().Off_EPROCESS_VadRoot)
	{
		auto error_str = Encrypt("faild to get Off_EPROCESS_VadRoot!");
		MYLOG(error_str, true);
		return;
	}

	Table = (PRTL_AVL_TREE)((UCHAR*)Peprocess + Gloable::get().Off_EPROCESS_VadRoot);
	if (!R0Mem::get().MiAddrIsValid((ULONG64)Table) || !Gloable::get().Off_EPROCESS_VadRoot)
	{
		auto error_str = Encrypt("faild to get Table or VadRoot! Table = %llX");
		MYLOG(error_str, true, (ULONG64)Table);
		return;
	}
	Root = (PMMVAD)Table->Root;

	if (!Root || !R0Mem::get().MiAddrIsValid((ULONG64)Root))
	{
		auto error_str = Encrypt("faild to get Root!");
		MYLOG(error_str, true);
		return;
	}

	if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Subsection) && Root->Subsection)
	{
		if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Subsection->ControlArea) && Root->Subsection->ControlArea)
		{
			ULONG64 startptr = (((ULONG64)Root->Core.StartingVpnHigh << 32) | Root->Core.StartingVpn) << PAGE_SHIFT;
			ULONG64 endptr = (((ULONG64)Root->Core.EndingVpnHigh << 32) | Root->Core.EndingVpn) << PAGE_SHIFT;
			if (endptr - startptr == size && (ULONG64)Root->Core.StartingVpnHigh == 7){
				*ModuleAddress = startptr;
				return;
			}
		}
	}

	if (Table->Root->Left && R0Mem::get().MiAddrIsValid((ULONG64)Table->Root->Left))
	{
		EnumAllVadBySize((MMVAD*)Table->Root->Left, ModuleAddress, size);
	}

	if (Table->Root->Right && R0Mem::get().MiAddrIsValid((ULONG64)Table->Root->Right))
	{
		EnumAllVadBySize((MMVAD*)Table->Root->Right, ModuleAddress, size);
	}
}

void VAD::GetModuleBasebyVad(HANDLE PID, const wchar_t* ModuleName, ULONG_PTR* ModuleAddress, SIZE_T* size, bool Query, ULONG64* StartingVpn, ULONG64* StartingHigh, bool base7)
{
	wchar_t Kernel_ModuleName[256]{};
	UNICODE_STRING Ustr{};
	PEPROCESS Peprocess{};
	PRTL_AVL_TREE Table{};
	PMMVAD Root{};

	Peprocess = RW::get().LookupProcess(PID);
	if (!Query)
	{
		wcscpy(Kernel_ModuleName, ModuleName);
	}

	if (!Gloable::get().Off_EPROCESS_VadRoot)
	{
		auto error_str = Encrypt("faild to get Off_EPROCESS_VadRoot!");
		MYLOG(error_str, true);
		return;
	}

	Table = (PRTL_AVL_TREE)((UCHAR*)Peprocess + Gloable::get().Off_EPROCESS_VadRoot);
	if (!R0Mem::get().MiAddrIsValid((ULONG64)Table) || !Gloable::get().Off_EPROCESS_VadRoot)
	{
		auto error_str = Encrypt("faild to get Table or VadRoot! Table = %llX");
		MYLOG(error_str, true, (ULONG64)Table);
		return;
	}
	Root = (PMMVAD)Table->Root;

	if (!Root || !R0Mem::get().MiAddrIsValid((ULONG64)Root))
	{
		auto error_str = Encrypt("faild to get Root!");
		MYLOG(error_str, true);
		return;
	}

	if (wcslen(Kernel_ModuleName) != 0 || Query)
	{
		if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Subsection) && Root->Subsection)
		{
			if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Subsection->ControlArea) && Root->Subsection->ControlArea)
			{
				if (R0Mem::get().MiAddrIsValid((ULONG64)((Root->Subsection->ControlArea->FilePointer.Value >> 4) << 4)))
				{
					PFILE_OBJECT pFile = (PFILE_OBJECT)(Root->Subsection->ControlArea->FilePointer.Value & ~0xF);
					if (pFile && R0Mem::get().MiAddrIsValid((ULONG64)pFile))
					{
						if (&pFile->FileName && R0Mem::get().MiAddrIsValid((ULONG64)&pFile->FileName))
						{
							if (!Query)
							{
								((pRtlInitUnicodeString)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlInitUnicodeString, Gloable::get().Gloablepub))(&Ustr, Kernel_ModuleName);
								if (RW::get().IsSubString(pFile->FileName, Ustr))
								{
									if (base7){
										if ((ULONG64)Root->Core.StartingVpnHigh == 0x7){
											ULONG64 startptr = (ULONG64)Root->Core.StartingVpnHigh;
											*StartingHigh = (ULONG64)Root->Core.StartingVpnHigh;
											*StartingVpn = (ULONG64)Root->Core.StartingVpn;
											startptr = startptr << 32;
											*ModuleAddress = (startptr | Root->Core.StartingVpn) << PAGE_SHIFT;
											ULONG64 EndAddress = (((ULONG64)Root->Core.EndingVpnHigh << 32) | Root->Core.EndingVpn) << PAGE_SHIFT;
											*size = EndAddress - *ModuleAddress;
											return;
										}
									}
									else {
										ULONG64 startptr = (ULONG64)Root->Core.StartingVpnHigh;
										*StartingHigh = (ULONG64)Root->Core.StartingVpnHigh;
										*StartingVpn = (ULONG64)Root->Core.StartingVpn;
										startptr = startptr << 32;
										*ModuleAddress = (startptr | Root->Core.StartingVpn) << PAGE_SHIFT;
										ULONG64 EndAddress = (((ULONG64)Root->Core.EndingVpnHigh << 32) | Root->Core.EndingVpn) << PAGE_SHIFT;
										*size = EndAddress - *ModuleAddress;
										return;
									}
								}
							}
							else
							{
								auto print2 = Encrypt("FileName: %wZ,\t Start: 0x%llX");
								MYLOG(print2, false, &(pFile->FileName), (((ULONG64)Root->Core.StartingVpnHigh << 32) | Root->Core.StartingVpn) << PAGE_SHIFT);
							}
						}
					}
				}
			}
		}
	}

	if (Table->Root->Left && R0Mem::get().MiAddrIsValid((ULONG64)Table->Root->Left))
	{
		EnumVad((MMVAD*)Table->Root->Left, Kernel_ModuleName, ModuleAddress, size, Query, StartingVpn, StartingHigh, base7);
	}

	if (Table->Root->Right && R0Mem::get().MiAddrIsValid((ULONG64)Table->Root->Right))
	{
		EnumVad((MMVAD*)Table->Root->Right, Kernel_ModuleName, ModuleAddress, size, Query, StartingVpn, StartingHigh, base7);
	}
}

void VAD::GetModuleSizebyVad(HANDLE PID, const wchar_t* ModuleName, SIZE_T* size)
{
	wchar_t Kernel_ModuleName[256]{};
	UNICODE_STRING Ustr{};
	PEPROCESS Peprocess{};
	PRTL_AVL_TREE Table{};
	PMMVAD Root{};

	Peprocess = RW::get().LookupProcess(PID);
	wcscpy(Kernel_ModuleName, ModuleName);
	if (!Gloable::get().Off_EPROCESS_VadRoot)
	{
		auto error_str = Encrypt("faild to get Off_EPROCESS_VadRoot!");
		MYLOG(error_str, true);
		return;
	}

	Table = (PRTL_AVL_TREE)((UCHAR*)Peprocess + Gloable::get().Off_EPROCESS_VadRoot);
	if (!R0Mem::get().MiAddrIsValid((ULONG64)Table) || !Gloable::get().Off_EPROCESS_VadRoot)
	{
		auto error_str = Encrypt("faild to get Table or VadRoot! Table = %llX");
		MYLOG(error_str, true, (ULONG64)Table);
		return;
	}
	Root = (PMMVAD)Table->Root;

	if (!Root || !R0Mem::get().MiAddrIsValid((ULONG64)Root))
	{
		auto error_str = Encrypt("faild to get Root!");
		MYLOG(error_str, true);
		return;
	}

	if (wcslen(Kernel_ModuleName) != 0)
	{
		if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Subsection) && Root->Subsection)
		{
			if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Subsection->ControlArea) && Root->Subsection->ControlArea)
			{
				if (R0Mem::get().MiAddrIsValid((ULONG64)((Root->Subsection->ControlArea->FilePointer.Value >> 4) << 4)))
				{
					PFILE_OBJECT pFile = (PFILE_OBJECT)(Root->Subsection->ControlArea->FilePointer.Value & ~0xF);
					if (pFile && R0Mem::get().MiAddrIsValid((ULONG64)pFile))
					{
						if (&pFile->FileName && R0Mem::get().MiAddrIsValid((ULONG64)&pFile->FileName))
						{
							((pRtlInitUnicodeString)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlInitUnicodeString, Gloable::get().Gloablepub))(&Ustr, Kernel_ModuleName);
							if (RW::get().IsSubString(pFile->FileName, Ustr))
							{
								ULONG64 startptr =	 (((ULONG64)Root->Core.StartingVpnHigh << 32) | Root->Core.StartingVpn) << PAGE_SHIFT;
								ULONG64 EndAddress = (((ULONG64)Root->Core.EndingVpnHigh << 32) | Root->Core.EndingVpn) << PAGE_SHIFT;
								*size = EndAddress - startptr;
								return;
							}

						}
					}
				}
			}
		}
	}

	if (Table->Root->Left && R0Mem::get().MiAddrIsValid((ULONG64)Table->Root->Left))
	{
		EnumVad((MMVAD*)Table->Root->Left, Kernel_ModuleName, size);
	}

	if (Table->Root->Right && R0Mem::get().MiAddrIsValid((ULONG64)Table->Root->Right))
	{
		EnumVad((MMVAD*)Table->Root->Right, Kernel_ModuleName, size);
	}
}

void VAD::QueryVad(PEPROCESS EPROCESS)
{
	wchar_t Kernel_ModuleName[256]{};
	UNICODE_STRING Ustr{};
	PEPROCESS Peprocess{};
	PRTL_AVL_TREE Table{};
	PMMVAD Root{};

	Peprocess = EPROCESS;

	if (!Gloable::get().Off_EPROCESS_VadRoot)
	{
		auto error_str = Encrypt("faild to get Off_EPROCESS_VadRoot!");
		MYLOG(error_str, true);
		return;
	}

	Table = (PRTL_AVL_TREE)((UCHAR*)Peprocess + Gloable::get().Off_EPROCESS_VadRoot);
	if (!R0Mem::get().MiAddrIsValid((ULONG64)Table) || !Gloable::get().Off_EPROCESS_VadRoot)
	{
		auto error_str = Encrypt("faild to get Table or VadRoot! Table = %llX");
		MYLOG(error_str, true, (ULONG64)Table);
		return;
	}
	Root = (PMMVAD)Table->Root;

	if (!Root || !R0Mem::get().MiAddrIsValid((ULONG64)Root))
	{
		auto error_str = Encrypt("faild to get Root!");
		MYLOG(error_str, true);
		return;
	}

	if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Subsection) && Root->Subsection)
	{
		if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Subsection->ControlArea) && Root->Subsection->ControlArea)
		{
			if (R0Mem::get().MiAddrIsValid((ULONG64)((Root->Subsection->ControlArea->FilePointer.Value >> 4) << 4)))
			{
				PFILE_OBJECT pFile = (PFILE_OBJECT)(Root->Subsection->ControlArea->FilePointer.Value & ~0xF);
				if (pFile && R0Mem::get().MiAddrIsValid((ULONG64)pFile))
				{
					if (&pFile->FileName && R0Mem::get().MiAddrIsValid((ULONG64)&pFile->FileName))
					{
						auto print2 = Encrypt("FileName: %wZ,\t Start: 0x%llX");
						MYLOG(print2, false, &(pFile->FileName), (((ULONG64)Root->Core.StartingVpnHigh << 32) | Root->Core.StartingVpn) << PAGE_SHIFT);
					}
				}
			}
		}
	}

	if (Table->Root->Left && R0Mem::get().MiAddrIsValid((ULONG64)Table->Root->Left))
	{
		EnumVad((MMVAD*)Table->Root->Left);
	}

	if (Table->Root->Right && R0Mem::get().MiAddrIsValid((ULONG64)Table->Root->Right))
	{
		EnumVad((MMVAD*)Table->Root->Right);
	}
}

void VAD::EnumVad(PMMVAD Root, const wchar_t* ModuleName, ULONG_PTR* ModuleAddress, SIZE_T* size, bool Query)
{
	if (!Root || !R0Mem::get().MiAddrIsValid((ULONG64)Root))
	{
		return ;
	}

	UNICODE_STRING Ustr{};

	if (wcslen(ModuleName) != 0 || Query)
	{
		if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Subsection) && Root->Subsection)
		{
			if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Subsection->ControlArea) && Root->Subsection->ControlArea)
			{
				if (R0Mem::get().MiAddrIsValid((ULONG64)((Root->Subsection->ControlArea->FilePointer.Value >> 4) << 4)))
				{
					PFILE_OBJECT pFile = (PFILE_OBJECT)(Root->Subsection->ControlArea->FilePointer.Value & ~0xF);
					if (pFile && R0Mem::get().MiAddrIsValid((ULONG64)pFile))
					{
						if (&pFile->FileName && R0Mem::get().MiAddrIsValid((ULONG64)&pFile->FileName))
						{
							if (!Query)
							{
								((pRtlInitUnicodeString)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlInitUnicodeString, Gloable::get().Gloablepub))(&Ustr, ModuleName);
								if (RW::get().IsSubString(pFile->FileName, Ustr))
								{
									ULONG64 startptr = (ULONG64)Root->Core.StartingVpnHigh;
									startptr = startptr << 32;
									*ModuleAddress = (startptr | Root->Core.StartingVpn) << PAGE_SHIFT;
									ULONG64 EndAddress = (((ULONG64)Root->Core.EndingVpnHigh << 32) | Root->Core.EndingVpn) << PAGE_SHIFT;
									*size = EndAddress - *ModuleAddress;
									auto print2 = Encrypt("ModuleAddress = %llX | size = %llX");
								}
							}
							else
							{
								auto print23 = Encrypt("FileName: %wZ,\t Start: 0x%llX");
							}
						}
					}
				}
			}
		}
	}

	if (Root->Core.VadNode.Left)
	{
		EnumVad((MMVAD*)Root->Core.VadNode.Left, ModuleName, ModuleAddress, size, Query);
	}

	if (Root->Core.VadNode.Right)
	{
		EnumVad((MMVAD*)Root->Core.VadNode.Right, ModuleName, ModuleAddress, size, Query);
	}
}

void VAD::EnumVad(PMMVAD Root, const wchar_t* ModuleName, ULONG_PTR* ModuleAddress, SIZE_T* size, bool Query, ULONG64* StartingVpn, ULONG64* StartingHigh, bool base7)
{
	if (!Root || !R0Mem::get().MiAddrIsValid((ULONG64)Root))
	{
		return;
	}

	UNICODE_STRING Ustr{};

	if (wcslen(ModuleName) != 0 || Query)
	{
		if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Subsection) && Root->Subsection)
		{
			if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Subsection->ControlArea) && Root->Subsection->ControlArea)
			{
				if (R0Mem::get().MiAddrIsValid((ULONG64)((Root->Subsection->ControlArea->FilePointer.Value >> 4) << 4)))
				{
					PFILE_OBJECT pFile = (PFILE_OBJECT)(Root->Subsection->ControlArea->FilePointer.Value & ~0xF);
					if (pFile && R0Mem::get().MiAddrIsValid((ULONG64)pFile))
					{
						if (&pFile->FileName && R0Mem::get().MiAddrIsValid((ULONG64)&pFile->FileName))
						{
							if (!Query)
							{
								((pRtlInitUnicodeString)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlInitUnicodeString, Gloable::get().Gloablepub))(&Ustr, ModuleName);
								if (RW::get().IsSubString(pFile->FileName, Ustr))
								{
									if (base7) {
										if ((ULONG64)Root->Core.StartingVpnHigh == 0x7) {
											ULONG64 startptr = (ULONG64)Root->Core.StartingVpnHigh;
											*StartingHigh = (ULONG64)Root->Core.StartingVpnHigh;
											*StartingVpn = (ULONG64)Root->Core.StartingVpn;
											startptr = startptr << 32;
											*ModuleAddress = (startptr | Root->Core.StartingVpn) << PAGE_SHIFT;
											ULONG64 EndAddress = (((ULONG64)Root->Core.EndingVpnHigh << 32) | Root->Core.EndingVpn) << PAGE_SHIFT;
											*size = EndAddress - *ModuleAddress;
											return;
										}
									}
									else {
										ULONG64 startptr = (ULONG64)Root->Core.StartingVpnHigh;
										*StartingHigh = (ULONG64)Root->Core.StartingVpnHigh;
										*StartingVpn = (ULONG64)Root->Core.StartingVpn;
										startptr = startptr << 32;
										*ModuleAddress = (startptr | Root->Core.StartingVpn) << PAGE_SHIFT;
										ULONG64 EndAddress = (((ULONG64)Root->Core.EndingVpnHigh << 32) | Root->Core.EndingVpn) << PAGE_SHIFT;
										*size = EndAddress - *ModuleAddress;
										return;
									}
								}
							}
							else
							{
								auto print23 = Encrypt("FileName: %wZ,\t Start: 0x%llX");
								MYLOG(print23, false, &(pFile->FileName), (((ULONG64)Root->Core.StartingVpnHigh << 32) | Root->Core.StartingVpn) << PAGE_SHIFT);
							}
						}
					}
				}
			}
		}
	}

	if (Root->Core.VadNode.Left)
	{
		EnumVad((MMVAD*)Root->Core.VadNode.Left, ModuleName, ModuleAddress, size, Query, StartingVpn, StartingHigh, base7);
	}

	if (Root->Core.VadNode.Right)
	{
		EnumVad((MMVAD*)Root->Core.VadNode.Right, ModuleName, ModuleAddress, size, Query, StartingVpn, StartingHigh, base7);
	}
}

void VAD::EnumVad(PMMVAD Root, const wchar_t* ModuleName, SIZE_T* size)
{
	if (!Root || !R0Mem::get().MiAddrIsValid((ULONG64)Root))
	{
		return;
	}

	UNICODE_STRING Ustr{};

	if (wcslen(ModuleName) != 0)
	{
		if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Subsection) && Root->Subsection)
		{
			if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Subsection->ControlArea) && Root->Subsection->ControlArea)
			{
				if (R0Mem::get().MiAddrIsValid((ULONG64)((Root->Subsection->ControlArea->FilePointer.Value >> 4) << 4)))
				{
					PFILE_OBJECT pFile = (PFILE_OBJECT)(Root->Subsection->ControlArea->FilePointer.Value & ~0xF);
					if (pFile && R0Mem::get().MiAddrIsValid((ULONG64)pFile))
					{
						if (&pFile->FileName && R0Mem::get().MiAddrIsValid((ULONG64)&pFile->FileName))
						{
							((pRtlInitUnicodeString)RsaImport::get().Decrypt64(Gloable::get().enc_fn_RtlInitUnicodeString, Gloable::get().Gloablepub))(&Ustr, ModuleName);
							if (RW::get().IsSubString(pFile->FileName, Ustr))
							{
								ULONG64 startptr  =  (((ULONG64)Root->Core.StartingVpnHigh << 32) | Root->Core.StartingVpn) << PAGE_SHIFT;
								ULONG64 EndAddress = (((ULONG64)Root->Core.EndingVpnHigh << 32) | Root->Core.EndingVpn) << PAGE_SHIFT;
								*size = EndAddress - startptr;
								return;
							}
						}
					}
				}
			}
		}
	}

	if (Root->Core.VadNode.Left)
	{
		EnumVad((MMVAD*)Root->Core.VadNode.Left, ModuleName, size);
	}

	if (Root->Core.VadNode.Right)
	{
		EnumVad((MMVAD*)Root->Core.VadNode.Right, ModuleName, size);
	}
}

void VAD::EnumVad(PMMVAD Root)
{
	if (!Root || !R0Mem::get().MiAddrIsValid((ULONG64)Root)){ return; }

	if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Subsection) && Root->Subsection)
	{
		if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Subsection->ControlArea) && Root->Subsection->ControlArea)
		{
			if (R0Mem::get().MiAddrIsValid((ULONG64)((Root->Subsection->ControlArea->FilePointer.Value >> 4) << 4)))
			{
				PFILE_OBJECT pFile = (PFILE_OBJECT)(Root->Subsection->ControlArea->FilePointer.Value & ~0xF);
				if (pFile && R0Mem::get().MiAddrIsValid((ULONG64)pFile))
				{
					if (&pFile->FileName && R0Mem::get().MiAddrIsValid((ULONG64)&pFile->FileName))
					{
						auto print23 = Encrypt("FileName: %wZ,\t Start: 0x%llX");
						MYLOG(print23, false, &(pFile->FileName), (((ULONG64)Root->Core.StartingVpnHigh << 32) | Root->Core.StartingVpn) << PAGE_SHIFT);
					}
				}
			}
		}
	}

	if (Root->Core.VadNode.Left)
	{
		EnumVad((MMVAD*)Root->Core.VadNode.Left);
	}

	if (Root->Core.VadNode.Right)
	{
		EnumVad((MMVAD*)Root->Core.VadNode.Right);
	}
}

void VAD::EnumAllVad(PMMVAD Root)
{
	if (!Root || !R0Mem::get().MiAddrIsValid((ULONG64)Root)) { return; }

	if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Subsection) && Root->Subsection)
	{
		if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Subsection->ControlArea) && Root->Subsection->ControlArea)
		{
			ULONG64 startptr = (((ULONG64)Root->Core.StartingVpnHigh << 32) | Root->Core.StartingVpn) << PAGE_SHIFT;
			ULONG64 endptr = (((ULONG64)Root->Core.EndingVpnHigh << 32) | Root->Core.EndingVpn) << PAGE_SHIFT;
			auto print23 = Encrypt("Root: 0x%llX ,Start: 0x%llX, Size = %llX");
			MYLOG(print23, false, (ULONG64)Root, startptr, endptr - startptr);
		}
	}

	if (Root->Core.VadNode.Left)
	{
		EnumAllVad((MMVAD*)Root->Core.VadNode.Left);
	}

	if (Root->Core.VadNode.Right)
	{
		EnumAllVad((MMVAD*)Root->Core.VadNode.Right);
	}
}

void VAD::EnumAllVadBySize(PMMVAD Root, ULONG_PTR* ModuleAddress, SIZE_T size)
{
	if (!Root || !R0Mem::get().MiAddrIsValid((ULONG64)Root)) { return; }

	if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Subsection) && Root->Subsection)
	{
		if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Subsection->ControlArea) && Root->Subsection->ControlArea)
		{
			ULONG64 startptr = (((ULONG64)Root->Core.StartingVpnHigh << 32) | Root->Core.StartingVpn) << PAGE_SHIFT;
			ULONG64 endptr = (((ULONG64)Root->Core.EndingVpnHigh << 32) | Root->Core.EndingVpn) << PAGE_SHIFT;
			if (endptr - startptr == size && (ULONG64)Root->Core.StartingVpnHigh == 7) {
				*ModuleAddress = startptr;
				return;
			}
		}
	}

	if (Root->Core.VadNode.Left)
	{
		EnumAllVadBySize((MMVAD*)Root->Core.VadNode.Left, ModuleAddress, size);
	}

	if (Root->Core.VadNode.Right)
	{
		EnumAllVadBySize((MMVAD*)Root->Core.VadNode.Right, ModuleAddress, size);
	}
}

VOID VAD::EnumVad(PMMVAD Root, PVOID TargetAddress, bool ChainBreakingFlags)
{
    int nCnt = 0;
    if (!Root)
    {
        return;
    }
    if (0x1000 > nCnt)
    {
        ULONG64 endptr = (ULONG64)Root->Core.EndingVpnHigh;
        endptr = endptr << 32;
        ULONG64 startptr = (ULONG64)Root->Core.StartingVpnHigh;
        startptr = startptr << 32;
        if ((startptr | Root->Core.StartingVpn) << PAGE_SHIFT == (ULONG_PTR)TargetAddress)
        {
            if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Subsection))
            {
                Root->Subsection->u.SubsectionFlags.Protection = 0;
            }
            else
            {
                Root->Core.u1.Flags.flag |= 0x2200000;
            }
            Root->Core.u1.Flags.VadFlags.Protection = 0;
			if (ChainBreakingFlags) Root->Core.StartingVpn = Root->Core.EndingVpn - 1;
        }
        nCnt++;
    }

    if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Core.VadNode.Left))
    {
        EnumVad((PMMVAD)Root->Core.VadNode.Left, TargetAddress, ChainBreakingFlags);
    }

    if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Core.VadNode.Right))
    {
        EnumVad((PMMVAD)Root->Core.VadNode.Right, TargetAddress, ChainBreakingFlags);
    }
}

BOOLEAN VAD::HideVad(ULONG Pid, PVOID TargetAddress, bool ChainBreakingFlags)
{
    PEPROCESS Peprocess = 0;
    PRTL_AVL_TREE Table = NULL;
    PMMVAD Root = NULL;
    int nCnt = 0;

    if (NT_SUCCESS(((pPsLookupProcessByProcessId)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsLookupProcessByProcessId, Gloable::get().Gloablepub))((HANDLE)Pid, &Peprocess)))
    {
        if (((pPsGetProcessExitStatus)RsaImport::get().Decrypt64(Gloable::get().enc_fn_PsGetProcessExitStatus, Gloable::get().Gloablepub))(Peprocess) != 0x103)
        {
			((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub))(Peprocess);
            return NULL;
        }
        Table = (PRTL_AVL_TREE)((UCHAR*)Peprocess + Gloable::get().Off_EPROCESS_VadRoot);
        if (!R0Mem::get().MiAddrIsValid((ULONG64)Table) || !Gloable::get().Off_EPROCESS_VadRoot)
        {
            return FALSE;
        }
        Root = (PMMVAD)Table->Root;

        if (0x1000 > nCnt)
        {
            ULONG64 endptr = (ULONG64)Root->Core.EndingVpnHigh;
            endptr = endptr << 32;

            ULONG64 startptr = (ULONG64)Root->Core.StartingVpnHigh;
            startptr = startptr << 32;

            if ((startptr | Root->Core.StartingVpn) << PAGE_SHIFT == (ULONG_PTR)TargetAddress)
            {
                if (R0Mem::get().MiAddrIsValid((ULONG64)Root->Subsection))
                {
                    Root->Subsection->u.SubsectionFlags.Protection = 0;
                }
                else
                {
                    Root->Core.u1.Flags.flag |= 0x2200000;
                }
                Root->Core.u1.Flags.VadFlags.Protection = 0;
				if(ChainBreakingFlags) Root->Core.StartingVpn = Root->Core.EndingVpn - 1;
				((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub))(Peprocess);
				return TRUE;
            }
            nCnt++;
        }
        if (Table->Root->Left)
        {
            EnumVad((MMVAD*)Table->Root->Left, TargetAddress, ChainBreakingFlags);
        }
        if (Table->Root->Right)
        {
            EnumVad((MMVAD*)Table->Root->Right, TargetAddress, ChainBreakingFlags);
        }
    }
    else
    {
        ((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub))(Peprocess);
        return FALSE;
    }

	((pObfDereferenceObject)RsaImport::get().Decrypt64(Gloable::get().enc_fn_ObfDereferenceObject, Gloable::get().Gloablepub))(Peprocess);
    return TRUE;
}

void VAD::GetMoudleBase_EAC(HANDLE PID, const wchar_t* ModuleName, ULONG_PTR* ModuleAddress, SIZE_T* size)
{
	this->GetModuleSizebyVad(PID, ModuleName, size);

	if (*size) {
		this->GetModuleBaseBySize(PID, ModuleAddress, *size);
	}
}



