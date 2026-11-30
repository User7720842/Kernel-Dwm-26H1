#pragma once

#define MODULE_NAME_MAX_LEN 256

using ptr_t = ULONG_PTR;

typedef struct _MODULE_INFO {
	ptr_t BaseAddress;
	ULONG Size;
	WCHAR ModuleName[MODULE_NAME_MAX_LEN];
	struct _MODULE_INFO* Next;
} MODULE_INFO, * PMODULE_INFO;

typedef struct _MI_SYSTEM_VA_TYPE
{
	ptr_t MiVaUnused;
	ptr_t MiVaSessionSpace;
	ptr_t MiVaProcessSpace;
	ptr_t MiVaBootLoaded;
	ptr_t MiVaPfnDatabase;
	ptr_t MiVaNonPagedPool;
	ptr_t MiVaPagedPool;
	ptr_t MiVaSpecialPoolPaged;
	ptr_t MiVaSystemCache;
	ptr_t MiVaSystemPtes;
	ptr_t MiVaHal;
	ptr_t MiVaFormerlySessionGlobalSpace;
	ptr_t MiVaDriverImages;
	ptr_t MiVaSystemPtesLarge;
	ptr_t MiVaKernelStacks;
	ptr_t MiVaSecureNonPagedPool;
	ptr_t MiVaKernelShadowStacks;
	ptr_t MiVaKasan;
	ptr_t MiVaMaximumType;
}MI_SYSTEM_VA_TYPE, * PMI_SYSTEM_VA_TYPE;

typedef struct _ALL_VAILD_VA_TYPE
{
	ptr_t MiVaSessionSpaceStart;
	ptr_t MiVaProcessSpaceStart;
	ptr_t MiVaBootLoadedStart;
	ptr_t MiVaPfnDatabaseStart;
	ptr_t MiVaNonPagedPoolStart;
	ptr_t MiVaPagedPoolStart;
	ptr_t MiVaSpecialPoolPagedStart;
	ptr_t MiVaSystemCacheStart;
	ptr_t MiVaSystemPtesStart;
	ptr_t MiVaHalStart;
	ptr_t MiVaFormerlySessionGlobalSpaceStart;
	ptr_t MiVaDriverImagesStart;
	ptr_t MiVaSystemPtesLargeStart;
	ptr_t MiVaKernelStacksStart;
	ptr_t MiVaSecureNonPagedPoolStart;
	ptr_t MiVaKernelShadowStacksStart;
	ptr_t MiVaKasanStart;
	ptr_t MiVaSessionSpaceEnd;
	ptr_t MiVaProcessSpaceEnd;
	ptr_t MiVaBootLoadedEnd;
	ptr_t MiVaPfnDatabaseEnd;
	ptr_t MiVaNonPagedPoolEnd;
	ptr_t MiVaPagedPoolEnd;
	ptr_t MiVaSpecialPoolPagedEnd;
	ptr_t MiVaSystemCacheEnd;
	ptr_t MiVaSystemPtesEnd;
	ptr_t MiVaHalEnd;
	ptr_t MiVaFormerlySessionGlobalSpaceEnd;
	ptr_t MiVaDriverImagesEnd;
	ptr_t MiVaSystemPtesLargeEnd;
	ptr_t MiVaKernelStacksEnd;
	ptr_t MiVaSecureNonPagedPoolEnd;
	ptr_t MiVaKernelShadowStacksEnd;
	ptr_t MiVaKasanEnd;
	ptr_t MiVaNonCachedMappingsStart;
	ptr_t MiVaNonCachedMappingsLargeStart;
	ptr_t MiVaSoftWslesStart;
	ptr_t MiVaSystemDataViewsStart;
	ptr_t MiVaKernelControlFlowGuardStart;
	ptr_t MiVaNonCachedMappingsEnd;
	ptr_t MiVaNonCachedMappingsLargeEnd;
	ptr_t MiVaSoftWslesEnd;
	ptr_t MiVaSystemDataViewsEnd;
	ptr_t MiVaKernelControlFlowGuardEnd;
}ALL_VAILD_VA_TYPE, * PALL_VAILD_VA_TYPE;

enum _MI_SYSTEM_VA_TYPE_ENUM
{
	MiVaUnused = 0,
	MiVaSessionSpace = 1,
	MiVaProcessSpace = 2,
	MiVaBootLoaded = 3,
	MiVaPfnDatabase = 4,
	MiVaNonPagedPool = 5,
	MiVaPagedPool = 6,
	MiVaSpecialPoolPaged = 7,
	MiVaSystemCache = 8,
	MiVaSystemPtes = 9,
	MiVaHal = 10,
	MiVaFormerlySessionGlobalSpace = 11,
	MiVaDriverImages = 12,
	MiVaSystemPtesLarge = 13,
	MiVaKernelStacks = 14,
	MiVaSecureNonPagedPool = 15,
	MiVaKernelShadowStacks = 16,
	MiVaKasan = 17,
	MiVaMaximumType = 18,
};

typedef struct _MI_SYSTEM_VA_TYPE_WIN1124H2
{
	ptr_t MiVaUnused;
	ptr_t MiVaProcessSpace;
	ptr_t MiVaBootLoaded;
	ptr_t MiVaPfnDatabase;
	ptr_t MiVaNonPagedPool;
	ptr_t MiVaPagedPool;
	ptr_t MiVaNonCachedMappings;
	ptr_t MiVaSystemCache;
	ptr_t MiVaSystemPtes;
	ptr_t MiVaHal;
	ptr_t MiVaNonCachedMappingsLarge;
	ptr_t MiVaDriverImages;
	ptr_t MiVaSystemPtesLarge;
	ptr_t MiVaKernelStacks;
	ptr_t MiVaSecureNonPagedPool;
	ptr_t MiVaKernelShadowStacks;
	ptr_t MiVaSoftWsles;
	ptr_t MiVaSystemDataViews;
	ptr_t MiVaKernelControlFlowGuard;
	ptr_t MiVaKasan;
	ptr_t MiVaMaximumType;
}MI_SYSTEM_VA_TYPE_WIN1124H2, * PMI_SYSTEM_VA_TYPE_WIN1124H2;

enum _MI_SYSTEM_VA_TYPE_ENUM_WIN11_24H2
{
	MiVaUnused_WIN11_24H2 = 0,
	MiVaProcessSpace_WIN11_24H2 = 1,
	MiVaBootLoaded_WIN11_24H2 = 2,
	MiVaPfnDatabase_WIN11_24H2 = 3,
	MiVaNonPagedPool_WIN11_24H2 = 4,
	MiVaPagedPool_WIN11_24H2 = 5,
	MiVaNonCachedMappings_WIN11_24H2 = 6,
	MiVaSystemCache_WIN11_24H2 = 7,
	MiVaSystemPtes_WIN11_24H2 = 8,
	MiVaHal_WIN11_24H2 = 9,
	MiVaNonCachedMappingsLarge_WIN11_24H2 = 10,
	MiVaDriverImages_WIN11_24H2 = 11,
	MiVaSystemPtesLarge_WIN11_24H2 = 12,
	MiVaKernelStacks_WIN11_24H2 = 13,
	MiVaSecureNonPagedPool_WIN11_24H2 = 14,
	MiVaKernelShadowStacks_WIN11_24H2 = 15,
	MiVaSoftWsles_WIN11_24H2 = 16,
	MiVaSystemDataViews_WIN11_24H2 = 17,
	MiVaKernelControlFlowGuard_WIN11_24H2 = 18,
	MiVaKasan_WIN11_24H2 = 19,
	MiVaMaximumType_WIN11_24H2 = 20
};



class R0Mem
{
public:
	virtual bool MiAddrIsExecute(ULONG64 VirtualAddress);

	virtual bool MiAddrIsExecuteByPte(ULONG64 VirtualAddress);

	virtual bool MiAddrIsValid(ULONG64 VirtualAddress);

	virtual UINT_PTR AnalyzeMemBegin();

	virtual VOID AnalyzeMem();

	virtual PMODULE_INFO GetKernelModulesSorted();

	virtual void FreeModuleList(PMODULE_INFO head);

	virtual void SearchMemory(ptr_t VaStart, ptr_t VaEnd);

	virtual void SearchMemory2(ptr_t VaStart, ptr_t VaEnd, bool PrintBigPageAndExquate);
	virtual uintptr_t* ScanMemFindData(ptr_t VaStart, ptr_t VaEnd, char* patten, int pattenLen);
	virtual uintptr_t* ScanMemFindDataArray(ptr_t VaStart, ptr_t VaEnd, PVOID pattenArray, PVOID pattenLenArray);
	virtual void TraverseReplaceDataArray(ptr_t VaStart, ptr_t VaEnd, PVOID pattenArray, PVOID pattenLenArray, PVOID RandomTextArray);
	virtual void ScanAllMemTraverseReplaceData(char* patten, int pattenLen, char* RandomText);

	static R0Mem& get()
	{
		static R0Mem Temp;
		return Temp;
	}

	virtual void ParseKernelNonPagedPoolX64();

	virtual void ParseRing3PoolX64();

	virtual void GetVaTypeAddress(int TypeIndex, ptr_t& BeginAddr, ptr_t& EndAddr);

	virtual void GetAllVaildVaTypeAddress(PALL_VAILD_VA_TYPE VaInfo);

	virtual void ParseMemoryBitmap();

	virtual SIZE_T GetR0MemorySize(ptr_t VirtualAddress);

	virtual int GetR0MemType(ptr_t VirtualAddress);

	virtual void EnumProcessByVad();

private:
	virtual void InsertModuleSorted(PMODULE_INFO* head, ptr_t baseAddress, ULONG size, const WCHAR* moduleName);

	virtual void PrintKernelModules(PMODULE_INFO head);

	virtual ptr_t InitializeSystemVaTypeBase();

	virtual SIZE_T GetMmSizeOfPagedPoolInBytes();

	virtual SIZE_T GetNonPagedPoolSize();

};
