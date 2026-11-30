#pragma once
#include <ntifs.h>

typedef struct _FindCode
{
	UCHAR code[0x200];
	ULONG_PTR len;
	ULONG_PTR offset;
	ULONG_PTR lastAddressOffset;
}FindCode, * PFindCode;

typedef enum _SYSTEM_INFORMATION_CLASS {
	SystemBasicInformation,
	SystemProcessorInformation,
	SystemPerformanceInformation,
	SystemTimeOfDayInformation,
	SystemPathInformation,
	SystemProcessInformation,
	SystemCallCountInformation,
	SystemDeviceInformation,
	SystemProcessorPerformanceInformation,
	SystemFlagsInformation,
	SystemCallTimeInformation,
	SystemModuleInformation,
	SystemLocksInformation,
	SystemStackTraceInformation,
	SystemPagedPoolInformation,
	SystemNonPagedPoolInformation,
	SystemHandleInformation,
	SystemObjectInformation,
	SystemPageFileInformation,
	SystemVdmInstemulInformation,
	SystemVdmBopInformation,
	SystemFileCacheInformation,
	SystemPoolTagInformation,
	SystemInterruptInformation,
	SystemDpcBehaviorInformation,
	SystemFullMemoryInformation,
	SystemLoadGdiDriverInformation,
	SystemUnloadGdiDriverInformation,
	SystemTimeAdjustmentInformation,
	SystemSummaryMemoryInformation,
	SystemMirrorMemoryInformation,
	SystemPerformanceTraceInformation,
	SystemObsolete0,
	SystemExceptionInformation,
	SystemCrashDumpStateInformation,
	SystemKernelDebuggerInformation,
	SystemContextSwitchInformation,
	SystemRegistryQuotaInformation,
	SystemExtendServiceTableInformation,
	SystemPrioritySeperation,
	SystemVerifierAddDriverInformation,
	SystemVerifierRemoveDriverInformation,
	SystemProcessorIdleInformation,
	SystemLegacyDriverInformation,
	SystemCurrentTimeZoneInformation,
	SystemLookasideInformation,
	SystemTimeSlipNotification,
	SystemSessionCreate,
	SystemSessionDetach,
	SystemSessionInformation,
	SystemRangeStartInformation,
	SystemVerifierInformation,
	SystemVerifierThunkExtend,
	SystemSessionProcessInformation,
	SystemLoadGdiDriverInSystemSpace,
	SystemNumaProcessorMap,
	SystemPrefetcherInformation,
	SystemExtendedProcessInformation,
	SystemRecommendedSharedDataAlignment,
	SystemComPlusPackage,
	SystemNumaAvailableMemory,
	SystemProcessorPowerInformation,
	SystemEmulationBasicInformation,
	SystemEmulationProcessorInformation,
	SystemExtendedHandleInformation,
	SystemLostDelayedWriteInformation,
	SystemBigPoolInformation,
	SystemSessionPoolTagInformation,
	SystemSessionMappedViewInformation,
	SystemHotpatchInformation,
	SystemObjectSecurityMode,
	SystemWatchdogTimerHandler,
	SystemWatchdogTimerInformation,
	SystemLogicalProcessorInformation,
	SystemWow64SharedInformation,
	SystemRegisterFirmwareTableInformationHandler,
	SystemFirmwareTableInformation,
	SystemModuleInformationEx,
	SystemVerifierTriageInformation,
	SystemSuperfetchInformation,
	SystemMemoryListInformation,
	SystemFileCacheInformationEx,
	MaxSystemInfoClass
} SYSTEM_INFORMATION_CLASS;

typedef struct _RTL_PROCESS_MODULE_INFORMATION {
	HANDLE Section;
	PVOID MappedBase;
	PVOID ImageBase;
	ULONG ImageSize;
	ULONG Flags;
	USHORT LoadOrderIndex;
	USHORT InitOrderIndex;
	USHORT LoadCount;
	USHORT OffsetToFileName;
	UCHAR  FullPathName[256];
} RTL_PROCESS_MODULE_INFORMATION, * PRTL_PROCESS_MODULE_INFORMATION;

typedef struct _RTL_PROCESS_MODULES {
	ULONG NumberOfModules;
	RTL_PROCESS_MODULE_INFORMATION Modules[1];
} RTL_PROCESS_MODULES, * PRTL_PROCESS_MODULES;

typedef struct _MY_ATTACH_OBJ {
	ULONG64 cr0;
	ULONG64 cr3;
	ULONG64 cr4;
} MY_ATTACH_OBJ, * PMY_ATTACH_OBJ;

typedef struct _KSYSTEM_SERVICE_TABLE
{
	PULONG  ServiceTableBase;
	PULONG  ServiceCounterTableBase;
	ULONG64   NumberOfService;
	PULONG   ParamTableBase;
} KSYSTEM_SERVICE_TABLE, * PKSYSTEM_SERVICE_TABLE;
typedef struct _KSERVICE_TABLE_DESCRIPTOR
{
	KSYSTEM_SERVICE_TABLE   ntoskrnl;
	KSYSTEM_SERVICE_TABLE   win32k;
	KSYSTEM_SERVICE_TABLE   notUsed1;
	KSYSTEM_SERVICE_TABLE   notUsed2;
}KSERVICE_TABLE_DESCRIPTOR, * PKSERVICE_TABLE_DESCRIPTOR;

typedef struct _PEB_LDR_DATA
{
	unsigned long Length;
	UCHAR Initialized;
	PVOID SsHandle;
	LIST_ENTRY InLoadOrderModuleList;
	LIST_ENTRY InMemoryOrderModuleList;
	LIST_ENTRY InInitializationOrderModuleList;
	PVOID EntryInProgress;
}PEB_LDR_DATA, * PPEB_LDR_DATA;

typedef struct _MYPEB
{
	UCHAR InheritedAddressSpace;
	UCHAR ReadImageFileExecOptions;
	UCHAR BeingDebugged;
	UCHAR SpareBool;
	PVOID Mutant;
	PVOID ImageBaseAddress;
	PPEB_LDR_DATA Ldr;
}MYPEB, * PMYPEB;

typedef struct _LDR_DATA_TABLE_ENTRY
{
	LIST_ENTRY InLoadOrderLinks;
	LIST_ENTRY InMemoryOrderLinks;
	LIST_ENTRY InInitializationOrderLinks;
	PVOID DllBase;
	PVOID EntryPoint;
	unsigned long SizeOfImage;
	UNICODE_STRING FullDllName;
	UNICODE_STRING BaseDllName;
	unsigned long Flags;
	unsigned short LoadCount;
	unsigned short TlsIndex;
	LIST_ENTRY HashLinks;
	PVOID SectionPointer;
	unsigned long CheckSum;
	unsigned long TimeDateStamp;
	PVOID LoadedImports;
	PVOID EntryPointActivationContext;
	PVOID PatchInformation;
}LDR_DATA_TABLE_ENTRY, * PLDR_DATA_TABLE_ENTRY;

typedef struct _PEB
{
	UCHAR InheritedAddressSpace;
	UCHAR ReadImageFileExecOptions;
	UCHAR BeingDebugged;
	UCHAR BitField;
	PVOID Mutant;
	PVOID ImageBaseAddress;
	PPEB_LDR_DATA Ldr;
	PVOID ProcessParameters;
	PVOID SubSystemData;
	PVOID ProcessHeap;
	PVOID FastPebLock;
	PVOID AtlThunkSListPtr;
	PVOID IFEOKey;
	PVOID CrossProcessFlags;
	PVOID KernelCallbackTable;
	ULONG SystemReserved;
	ULONG AtlThunkSListPtr32;
	PVOID ApiSetMap;
} PEB, * PPEB;

class Utils
{
public:

	static Utils& get()
	{
		static Utils Temp;
		return Temp;
	}

	static NTSTATUS BeginVTableFunction(ULONG64 arg1, ULONG64 arg2, ULONG64 arg3, ULONG64 arg4);
	static void EncryptTextCode(void* VtablePoint, ULONG64 VtableFunctionCount);
	static ULONG64 GetVirFuncAddr(void* VtablePoint, ULONG64 VtableIndex, ULONG64& IncrementalLink);
	static NTSTATUS EndVTableFunction(ULONG64 arg1, ULONG64 arg2, ULONG64 arg3, ULONG64 arg4);


public:
	virtual bool IsVaildAddr(UINT64 addr);
	virtual void AttachProcess(uintptr_t CR3, uintptr_t Process, uintptr_t* OldCR3, uintptr_t* OldProcess);
	virtual void AttackProcess2(ULONG64 cr3, MY_ATTACH_OBJ* obj);
	virtual void DeatchProcess2(MY_ATTACH_OBJ* obj);
	virtual auto kalloc(ULONG_PTR cr3, HANDLE PID, size_t size, bool VadHideFlags, bool MdlFlags) -> PVOID;
	virtual auto kfree(ULONG_PTR cr3, HANDLE PID, ULONG64 address) -> VOID;
	virtual PETHREAD GetMainThread(PEPROCESS Process);
	virtual PVOID GetModuleExport(IN PVOID pBase, IN PCCHAR name_ord);
	virtual PVOID ResolveRelativeAddress(PVOID Instruction, ULONG OffsetOffset, ULONG InstructionSize);
	virtual wchar_t* random_wstring(wchar_t* str, size_t size);
	virtual ULONG_PTR searchOtherCode(ULONG_PTR startAdd, ULONG_PTR endAddr, const char* code, int offset);
	virtual ULONG_PTR searchNtCode(const char* code, int offset);
	virtual ULONG_PTR searchCode(const char* moduleName, const char* segmentName, const char* code, int offset);
	virtual ULONG_PTR searchCode(ULONG64 StartAddress, SIZE_T size, const char* segmentName, const char* code, int offset);
	virtual PVOID R3alloc(ULONG_PTR cr3, HANDLE PID, SIZE_T size);
	virtual NTSTATUS CharToWchar(const char*, wchar_t*, size_t);
	virtual void AnsiToUnicode(LPCSTR AnsiStr, LPWSTR UnicodeStrBuffer, ULONG MaxLenth);
	virtual void UnicodeToAnsi(LPCWSTR UnicodeStr, LPSTR AnsiStrBuffer, ULONG MaxLenth);
	virtual NTSTATUS CharToWcharUsingRtl(const char*, wchar_t*, size_t);
	virtual void PhysicalReadInvaild(ULONG64 Cr3, ULONG64 BeginAddr, ULONG64 MemSize);
	virtual NTSTATUS ConvertCharToWchar(const char* src, wchar_t* dest, size_t destSize);
	virtual BOOLEAN ConvertAnsiToUnicode(IN CHAR* AnsiString, OUT UNICODE_STRING* UnicodeOutput);
	virtual bool charCopytowchar(const char* ser, wchar_t* destbuffer, size_t Copysize);
	virtual NTSTATUS GetProcessImageDirectory(PEPROCESS Process, PUNICODE_STRING DirectoryPath);
	virtual NTSTATUS s_memcpy(void* destination, void* Source, int size);
	virtual ULONG dv_rand(ULONG min, ULONG max);
	virtual ULONG64 GetFuncLenth(PVOID FunctionAddress);
	virtual ULONG64 GetFuncLenthEx(PVOID FunctionAddress);
	virtual VOID RandomText(char* text, const int length);
	virtual bool charcpy(char* dest, char* source, const int len);
	virtual bool charcpy_Safe(char* dest, char* source, const int len);
	virtual PVOID SafeCopy(PVOID src, ULONG size);
	virtual PWCHAR TrimGUID(PWCHAR guid, ULONG max);
	virtual char* random_string(char* str, int size);
	virtual bool equal_Byte(char* Source, char* patten, int pattenLen);
	virtual bool equal_Byte_Safe(char* Source, char* patten, int pattenLen);
	virtual bool equal_Byte_Safe2(char* Source, char* patten, int pattenLen);
	virtual bool equal_Byte_Safe3(char* Source, char* patten, int pattenLen);
	virtual void PrintArray(uintptr_t* Array);
	virtual void ConvertGuidToLowercaseCopy(char* srcGuid, char* dstGuid, size_t dstSize);
	virtual NTSTATUS ReadKernelMemory(_In_ PVOID VirtualAddress, _Out_writes_bytes_(Size) PVOID Buffer, _In_ SIZE_T Size, _Out_opt_ PSIZE_T BytesRead);
	virtual bool convertToEuiFormatCStr(const char* SerialNumber, int Len, char* Eui);
	virtual ULONG64 ScanSection_Image(PVOID hImage, LPCSTR SectionName, LPCSTR Pattern);
	virtual INT64 FindSignatureCode_nocheck(PVOID Memory, UINT64 MemoryLenth, LPCSTR SignatureCode, UINT64 Pos);
	virtual PVOID KGetFunctionBegin(PVOID Module, PVOID pc);
	virtual PVOID KGetFunctionEnd(PVOID Module, PVOID pc);
	virtual PVOID KGetImportFunctionPtr(PVOID64 ModuleBase, LPCSTR ImportModule, LPCSTR ImportFunction);
	virtual int HdeCalc(ULONG_PTR code_addr, int inst_sz);
	virtual void Sleep(LONG Millsecond);
	virtual ULONG64 GetRealTime();
	virtual PVOID64 GetUserModeModuleBaseX64A(LPCSTR ModuleName);
	virtual PVOID64 GetUserModeModuleBaseX64W(LPCWSTR ModuleName);
	virtual BOOLEAN MmiReadVirtualAddressSafe(DWORD64 VirtualAddress, PVOID64 Dst, ULONG Lenth);
	virtual BOOLEAN MmiReadPhysicalMemory(DWORD64 PhysicalAddress, PVOID64 Dst, ULONG Lenth);
	virtual BOOLEAN MmiWriteVirtualAddressSafe(DWORD64 VirtualAddress, PVOID64 Src, ULONG Lenth);
	virtual BOOLEAN MmiWritePhysicalMemory(DWORD64 PhysicalAddress, PVOID64 Src, ULONG Lenth);
	virtual BOOLEAN MemCachedReadMemory(ULONG64 address, PVOID buffer, ULONG64 size, ULONG64* CacheVa, PVOID Cache);
	virtual UCHAR MemCachedReadByte(ULONG64 va, PVOID Cache);
	virtual LPCWSTR GetSuffixFileName(LPCWSTR a);
	virtual ULONG_PTR QuerySysModule(const char* MoudleName, _Out_opt_ ULONG_PTR* module);
	virtual __int16 Kernel_GetAsyncKeyState(unsigned int a1);
private:
	virtual UCHAR charToHex(UCHAR* ch);
	virtual void initFindCodeStruct(PFindCode findCode, PCHAR code, ULONG_PTR offset, ULONG_PTR lastAddrOffset);
	virtual ULONG_PTR findAddressByCode(ULONG_PTR beginAddr, ULONG_PTR endAddr, PFindCode  findCode, ULONG numbers);
	virtual char* CharToUper(const char* wstr, BOOLEAN isAllocateMemory);
	virtual PVOID MdlMapRing0ToRing3(PVOID Address, ULONG Size);
	virtual PVOID AllocMdlMemory(ULONG64 Size, ULONG Protect);
	virtual bool PageToExecutable(PVOID pAddress, ULONG64 PTE);
	virtual VOID ModifyPTEToExecutable(PVOID Addres, SIZE_T Sizs);
	virtual PVOID AllocRing3MdlMemory(ULONG sSIZE);
	virtual PVOID MyMmGetSystemAddressForMdlSafe(PMDL Mdl, ULONG Priority);
	virtual ULONG64 GetSystemTime();
	virtual PVOID GetUserModeModuleBaseX64WImpl1(LPCWSTR ModuleName);
	virtual PVOID GetUserModeModuleBaseX64WImpl2(LPCWSTR ModuleName);
public:
	virtual void EncryptTextCodePro();
};

namespace sd {
#define sd_c2v(v)((v>='0'&&v<='9')?(v-'0'):(v-'A'+10))

	int sd_toval(const char* vs);

	char sd_toupper(char v);

	struct sd_skip {
		int offset;
		unsigned char cmap[256];
	};
#define sd_setcmap(m,p)(m[p]=1)
#define sd_iscmap(m,p)(m[p]==1)
	int sd_convert(const char* pattern, unsigned short* pat);

	int sd_praseskip(unsigned short* pat, int pat_len, sd_skip* skip);

	int sd_dosearch
	(
		const unsigned char* buf, size_t	buf_len,
		const unsigned short* pat, int		pat_len,
		sd_skip* skip, int		skip_cnt
	);

	int sd_dosearch_noskip
	(
		const unsigned char* buf, size_t		buf_len,
		const unsigned short* pat, int		pat_len
	);

	int sd_lstrip(unsigned short* pat, int pat_len);

	int sd_rstrip(unsigned short* pat, int pat_len);

	int sd_search(const unsigned char* buf, size_t buf_len, const char* pattern);
}

namespace smem {
	bool read_data(const void* address, void* buffer, size_t size);
	bool read_data(unsigned long long address, void* buffer, size_t size);
	bool write_data(void* address, const void* buffer, size_t size);

	template <typename T>
	bool read(void* address, T* buffer) {
		return read_data(address, buffer, sizeof(T));
	}
	template <typename T>
	bool write(void* address, T* buffer) {
		return write_data(address, buffer, sizeof(T));
	}
	template <typename T>
	bool read(unsigned long long address, T* buffer) {
		return read<T>((void*)address, buffer);
	}
	template <typename T>
	bool write(unsigned long long address, T* buffer) {
		return write<T>((void*)address, buffer);
	}
	bool read_string(const char* str, char* buffer, size_t buffer_size);
	bool read_string_quick(const char* str, char* buffer, size_t buffer_size);
}

namespace mem {
	extern UCHAR readCache[0x1000];
	extern ULONG64 readCacheVa;
	template <typename T>
	T read(ULONG64 address) {
		T v;
		if (Utils::get().MmiReadVirtualAddressSafe(address, &v, sizeof(T)))
			return v;
		else
			memset(&v, 0, sizeof(v));
		return v;
	}
	template <typename T>
	T r(ULONG64 address) {
		T v;
		if (Utils::get().MmiReadVirtualAddressSafe(address, &v, sizeof(T)))
			return v;
		else
			memset(&v, 0, sizeof(v));
		return v;
	}
	template <typename T>
	T r(PVOID address) {
		return r<T>((ULONG64)address);
	}

	template <typename T>
	bool w(ULONG64 address, T v) {
		if (Utils::get().MmiWriteVirtualAddressSafe(address, &v, sizeof(T)))
			return true;
		return false;
	}

	template <typename T>
	bool w(PVOID address, T v) {
		return w<T>((ULONG64)address, v);
	}

	template <typename T>
	T read2(ULONG64 address) {
		T v;
		if (Utils::get().MemCachedReadMemory(address, &v, sizeof(T), &readCacheVa, readCache))
			return v;
		else
			memset(&v, 0, sizeof(v));
		return v;
	}
	template <typename T>
	bool read_t(ULONG64 address, T* ret) {
		return Utils::get().MmiReadVirtualAddressSafe(address, ret, sizeof(T));
	}
	bool read(ULONG64 address, PVOID buffer, SIZE_T sz);
	bool w_t(ULONG64 address, PVOID buffer, SIZE_T sz);
}
