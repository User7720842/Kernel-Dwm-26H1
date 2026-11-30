#pragma once

#define WIN7_SP1	(7600)
#define WIN7_SP2	(7601)
#define WIN10		(10240)
#define WIN10_1507	(10240)
#define WIN10_1511	(10586)
#define WIN10_1607	(14393)
#define WIN10_1703	(15063)
#define WIN10_1709	(16299)
#define WIN10_1803	(17134)
#define WIN10_1809	(17763)
#define WIN10_1903	(18362)
#define WIN10_1909	(18363)
#define WIN10_2004	(19041)
#define WIN10_20H2	(19042)
#define WIN10_21H1	(19043)
#define WIN10_21H2	(19044)
#define WIN10_22H2	(19045)
#define WIN11		(22000)
#define WIN11_21H2	(22000)
#define WIN11_22H2	(22621)
#define WIN11_23H2	(22631)
#define WIN11_24H2  (26100)
#define WIN11_25H2  (26200)
#define WIN11_26H1  (28000)

#define MAX_PATH_LEN 512

typedef struct _PROCESS_INFORMATION_NODE {
	HANDLE ProcessId;
	UINT64 EPROCESS;
	UCHAR* ImageName;
	WCHAR* ImagePath;
    HANDLE InheritedProcessId;
    UCHAR* InheritedImageName;
    WCHAR* InheritedImagePath;
	struct _PROCESS_INFORMATION_NODE* Next;
} PROCESS_INFORMATION_NODE, * PPROCESS_INFORMATION_NODE;

typedef struct _PROCESS_INFO {
    HANDLE ProcessId;
    UINT64 EPROCESS;
    UCHAR* ImageName;
    WCHAR* ImagePath;
    char ImagePath_char[256];
    HANDLE InheritedProcessId;
    UCHAR* InheritedImageName;
    WCHAR* InheritedImagePath;
    char InheritedImagePath_char[256];
    ULONG64 Cr3;
    ULONG64 StartingVpn;
    ULONG64 StartingVpnHigh;
    ULONG64 GameBase;
    SIZE_T GameBaseSize;
    ULONG64 UEngine{};
    ULONG64 UWorld{};
    ULONG64 GameInstance{};
    ULONG64 GameViewPortClient{};
    ULONG64 LevelCollections{};
    ULONG64 ULevel{};
    ULONG64 GameState{};
    ULONG64 PawnPrivate{};
    ULONG64 PlayerControl{};
    ULONG64 OwnPlayerCameraManager{};
    ULONG64 OwnHUD{};
    ULONG64 OwnPlayerState{};
    ULONG64 OwnPioneerCharacter{};

}PROCESS_INFO, *PPROCESS_INFO;

typedef struct _DRAW_INFO {
    bool isY;
    int Module;
    int x;
    int y;
    int z;
    int o;
    int col;
    char Str[0x256];
    int size;
}DRAW_INFO, * PDRAW_INFO;


struct PROCESS_IMAGEPATH_NODE
{
    WCHAR* IMAGE_PATH;
    struct PROCESS_IMAGEPATH_NODE* Next;
};

#define PFN_TO_PAGE(pfn) (pfn << PAGE_SHIFT)
#define PAGE_TO_PFN(pfn) (pfn >> PAGE_SHIFT)

#pragma warning(push)
#pragma warning(disable : 4201)

#pragma pack(push, 1)
typedef union CR3_
{
    ULONG64 Value;
    struct
    {
        ULONG64 Ignored1 : 3;
        ULONG64 WriteThrough : 1;
        ULONG64 CacheDisable : 1;
        ULONG64 Ignored2 : 7;
        ULONG64 Pml4 : 40;
        ULONG64 Reserved : 12;
    };
} PTE_CR3;

typedef union VIRT_ADDR_
{
    ULONG64 Value;
    void* Pointer;
    struct
    {
        ULONG64 Offset : 12;
        ULONG64 PtIndex : 9;
        ULONG64 PdIndex : 9;
        ULONG64 PdptIndex : 9;
        ULONG64 Pml4Index : 9;
        ULONG64 Reserved : 16;
    };
} VIRTUAL_ADDRESS;

typedef union PML4E_
{
    ULONG64 Value;
    struct
    {
        ULONG64 Present : 1;
        ULONG64 Rw : 1;
        ULONG64 User : 1;
        ULONG64 WriteThrough : 1;
        ULONG64 CacheDisable : 1;
        ULONG64 Accessed : 1;
        ULONG64 Ignored1 : 1;
        ULONG64 Reserved1 : 1;
        ULONG64 Ignored2 : 4;
        ULONG64 Pdpt : 40;
        ULONG64 Ignored3 : 11;
        ULONG64 Xd : 1;
    };
} PML4E;

typedef union PDPTE_
{
    ULONG64 Value;
    struct
    {
        ULONG64 Present : 1;
        ULONG64 Rw : 1;
        ULONG64 User : 1;
        ULONG64 WriteThrough : 1;
        ULONG64 CacheDisable : 1;
        ULONG64 Accessed : 1;
        ULONG64 Dirty : 1;
        ULONG64 PageSize : 1;
        ULONG64 Ignored2 : 4;
        ULONG64 Pd : 40;
        ULONG64 Ignored3 : 11;
        ULONG64 Xd : 1;
    };
} PDPTE;

typedef union PDE_
{
    ULONG64 Value;
    struct
    {
        ULONG64 Present : 1;
        ULONG64 Rw : 1;
        ULONG64 User : 1;
        ULONG64 WriteThrough : 1;
        ULONG64 CacheDisable : 1;
        ULONG64 Accessed : 1;
        ULONG64 Dirty : 1;
        ULONG64 PageSize : 1;
        ULONG64 Ignored2 : 4;
        ULONG64 Pt : 40;
        ULONG64 Ignored3 : 11;
        ULONG64 Xd : 1;
    };
} PDE;
typedef union PTE_
{
    ULONG64 Value;
    VIRTUAL_ADDRESS VirtualAddress;
    struct
    {
        ULONG64 Present : 1;
        ULONG64 Rw : 1;
        ULONG64 User : 1;
        ULONG64 WriteThrough : 1;
        ULONG64 CacheDisable : 1;
        ULONG64 Accessed : 1;
        ULONG64 Dirty : 1;
        ULONG64 Pat : 1;
        ULONG64 Global : 1;
        ULONG64 Ignored1 : 3;
        ULONG64 PFN : 40;
        ULONG64 Ignored3 : 11;
        ULONG64 Xd : 1;
    };
} PTE;
typedef struct _MMPTE_HARDWARE
{
    struct
    {
          unsigned __int64 Valid : 1;
          unsigned __int64 Dirty1 : 1;
          unsigned __int64 Owner : 1;
          unsigned __int64 WriteThrough : 1;
          unsigned __int64 CacheDisable : 1;
          unsigned __int64 Accessed : 1;
          unsigned __int64 Dirty : 1;
          unsigned __int64 LargePage : 1;
          unsigned __int64 Global : 1;
          unsigned __int64 CopyOnWrite : 1;
          unsigned __int64 Unused : 1;
          unsigned __int64 Write : 1;
          unsigned __int64 PageFrameNumber : 36;
          unsigned __int64 ReservedForHardware : 4;
          unsigned __int64 ReservedForSoftware : 4;
          unsigned __int64 WsleAge : 4;
          unsigned __int64 WsleProtection : 3;
          unsigned __int64 NoExecute : 1;
    };
} MMPTE_HARDWARE, * PMMPTE_HARDWARE;

typedef struct _MMPTE_PROTOTYPE
{
    struct
    {
          unsigned __int64 Valid : 1;
          unsigned __int64 DemandFillProto : 1;
          unsigned __int64 HiberVerifyConverted : 1;
          unsigned __int64 ReadOnly : 1;
          unsigned __int64 SwizzleBit : 1;
          unsigned __int64 Protection : 5;
          unsigned __int64 Prototype : 1;
          unsigned __int64 Combined : 1;
          unsigned __int64 Unused1 : 4;
          __int64 ProtoAddress : 48;
    };
} MMPTE_PROTOTYPE, * PMMPTE_PROTOTYPE;

typedef struct _MMPTE_SOFTWARE
{
    struct
    {
          unsigned __int64 Valid : 1;
          unsigned __int64 PageFileReserved : 1;
          unsigned __int64 PageFileAllocated : 1;
          unsigned __int64 ColdPage : 1;
          unsigned __int64 SwizzleBit : 1;
          unsigned __int64 Protection : 5;
          unsigned __int64 Prototype : 1;
          unsigned __int64 Transition : 1;
          unsigned __int64 PageFileLow : 4;
          unsigned __int64 UsedPageTableEntries : 10;
          unsigned __int64 ShadowStack : 1;
          unsigned __int64 Unused : 5;
          unsigned __int64 PageFileHigh : 32;
    };
} MMPTE_SOFTWARE, * PMMPTE_SOFTWARE;

typedef struct _MMPTE_TIMESTAMP
{
    struct
    {
          unsigned __int64 MustBeZero : 1;
          unsigned __int64 Unused : 3;
          unsigned __int64 SwizzleBit : 1;
          unsigned __int64 Protection : 5;
          unsigned __int64 Prototype : 1;
          unsigned __int64 Transition : 1;
          unsigned __int64 PageFileLow : 4;
          unsigned __int64 Reserved : 16;
          unsigned __int64 GlobalTimeStamp : 32;
    };
} MMPTE_TIMESTAMP, * PMMPTE_TIMESTAMP;

typedef struct _MMPTE_TRANSITION
{
    struct
    {
          unsigned __int64 Valid : 1;
          unsigned __int64 Write : 1;
          unsigned __int64 Spare : 1;
          unsigned __int64 IoTracker : 1;
          unsigned __int64 SwizzleBit : 1;
          unsigned __int64 Protection : 5;
          unsigned __int64 Prototype : 1;
          unsigned __int64 Transition : 1;
          unsigned __int64 PageFrameNumber : 36;
          unsigned __int64 Unused : 16;
    };
} MMPTE_TRANSITION, * PMMPTE_TRANSITION;

typedef struct _MMPTE_SUBSECTION
{
    struct
    {
          unsigned __int64 Valid : 1;
          unsigned __int64 Unused0 : 3;
          unsigned __int64 SwizzleBit : 1;
          unsigned __int64 Protection : 5;
          unsigned __int64 Prototype : 1;
          unsigned __int64 ColdPage : 1;
          unsigned __int64 Unused1 : 3;
          unsigned __int64 ExecutePrivilege : 1;
          __int64 SubsectionAddress : 48;
    };
} MMPTE_SUBSECTION, * PMMPTE_SUBSECTION;

typedef struct _MMPTE_LIST
{
    struct
    {
          unsigned __int64 Valid : 1;
          unsigned __int64 OneEntry : 1;
          unsigned __int64 filler0 : 2;
          unsigned __int64 SwizzleBit : 1;
          unsigned __int64 Protection : 5;
          unsigned __int64 Prototype : 1;
          unsigned __int64 Transition : 1;
          unsigned __int64 filler1 : 16;
          unsigned __int64 NextEntry : 36;
    };
} MMPTE_LIST, * PMMPTE_LIST;

typedef struct _MMPTE
{
    union
    {
        union
        {
              unsigned __int64 Long;
              volatile unsigned __int64 VolatileLong;
              struct _MMPTE_HARDWARE Hard;
              struct _MMPTE_PROTOTYPE Proto;
              struct _MMPTE_SOFTWARE Soft;
              struct _MMPTE_TIMESTAMP TimeStamp;
              struct _MMPTE_TRANSITION Trans;
              struct _MMPTE_SUBSECTION Subsect;
              struct _MMPTE_LIST List;
        };
    }   u;
} MMPTE, * PMMPTE;
#pragma pack(pop)

typedef struct _PAGE
{
    PVOID VirtualAddress;
    PTE* PTE;

    ULONG64 PreviousPageFrame;
} _PAGE;

#define PageCount 64
class RW{
public:


	virtual BOOLEAN IsSubString(UNICODE_STRING str1, UNICODE_STRING str2);
	virtual void Physical_Read(HANDLE PID, ULONG_PTR Cr3, ULONG64 address, SIZE_T size, ULONG64 Buffer);
    virtual void Physical_Read2(HANDLE PID, ULONG_PTR Cr3, ULONG64 address, SIZE_T size, ULONG64 Buffer);
	virtual int Physical_Write(HANDLE PID, ULONG_PTR Cr3, ULONG64 address, SIZE_T size, ULONG64 buf);
    virtual int Physical_Write2(HANDLE PID, ULONG_PTR Cr3, ULONG64 address, SIZE_T size, ULONG64 buf);
	virtual ULONG64 TransformationCR3(ULONG64 cr3, ULONG64 VirtualAddress);
    virtual ULONG64 TransformationCR3(const int pageindex, ULONG64 cr3, ULONG64 VirtualAddress);
	virtual ULONG_PTR GetTarget_Cr3(HANDLE pid);
    virtual ULONG64 GetTarget_Cr3_ByEProcess(HANDLE pid);
	virtual HANDLE GetPid(const char* ProcessName, const wchar_t* PathName, ULONG64 NameSize, ULONG64 InheritedID, const wchar_t* Vadfilenodename);
    virtual PEPROCESS LookupProcess(HANDLE Pid);
	virtual ULONG64 GetPTEBase();
	virtual VOID EnumProcessByMmPfnDataBase();
    virtual VOID GetProcessInfoByMmPfnDataBase(PROCESS_INFO* NonPagedPool, ULONG64 ProcessPID);
	virtual bool IsVaildEprocess(uintptr_t PEPROCESS);
    virtual HANDLE GetInheritedID(PEPROCESS ep);
    virtual bool GetModuleBaseEx(HANDLE PID, const wchar_t* ModuleName, ULONG_PTR* ModuleAddress, SIZE_T* size, bool Is64bit);

	static RW& get()
	{
		static RW Temp;
		return Temp;
	}

	virtual ULONG64 GetPte(ULONG64 VirtualAddress);
	virtual ULONG64 GetPde(ULONG64 VirtualAddress);
	virtual ULONG64 GetPdpte(ULONG64 VirtualAddress);
	virtual ULONG64 GetPml4e(ULONG64 VirtualAddress);

	virtual ULONG64 GetPte(ULONG_PTR Cr3, ULONG64 VirtualAddress);
	virtual ULONG64 GetPde(ULONG_PTR Cr3, ULONG64 VirtualAddress);
	virtual ULONG64 GetPdpte(ULONG_PTR Cr3, ULONG64 VirtualAddress);
	virtual ULONG64 GetPml4e(ULONG_PTR Cr3, ULONG64 VirtualAddress);

    virtual PVOID PhysicalToVirtual(ULONG64 physicalAddress);
    virtual NTSTATUS InitializeReadMemory();

private:
	virtual NTSTATUS ReadPhysicalAddress(PVOID address, PVOID buffer, SIZE_T size, SIZE_T* BytesTransferred);
    virtual void ReadPhysicalAddress(const UINT32 pageIndex, PVOID targetAddress, ULONG64* buffer, const SIZE_T size);
	virtual NTSTATUS WritePhysicalAddress(PVOID address, PVOID buffer, SIZE_T size, SIZE_T* BytesTransferred);
    virtual void WritePhysicalAddress(const UINT32 pageIndex, ULONG64 targetAddress, ULONG64* buffer, SIZE_T size);
	virtual ULONG InitOSOffset();
	virtual INT_PTR DecryptEprocess(INT_PTR fackEprocess);
    virtual INT_PTR DecryptEprocess_WIN1124H2(INT_PTR fackEprocess);
    virtual INT_PTR DecryptEprocess_WIN1124H2_2(INT_PTR fackEprocess);
	virtual HANDLE EnumProcess(const char* arg_ProcessName, ULONG64 arg_NameSize, const wchar_t* arg_PathName, ULONG64 InheritedID, const wchar_t* Vadfilenodename, int type);
	virtual NTSTATUS InsertNodeSorted(PROCESS_INFORMATION_NODE** head, HANDLE pid, UINT64 data, UCHAR* buffer, WCHAR* strData, HANDLE InheritedPID, UCHAR* InheritedfileName, WCHAR* InheritedPath);
    virtual NTSTATUS InsertNodeSorted(PROCESS_IMAGEPATH_NODE** head, WCHAR* strData);
	virtual void PrintList(PROCESS_INFORMATION_NODE* head);
    virtual void Write2FileList(PROCESS_INFORMATION_NODE* head);
    virtual void GetListInfo(PROCESS_INFORMATION_NODE* head, ULONG64 PID, PROCESS_INFO* NonPagedPool);
    virtual void PrintList(PROCESS_IMAGEPATH_NODE* head);
    virtual void CheckProcessList(PROCESS_INFORMATION_NODE* head);
    virtual void CheckProcessListByImageName(PROCESS_INFORMATION_NODE* head);
    virtual void CheckProcessListByImagePath(PROCESS_INFORMATION_NODE* head);
    virtual void CheckDirectoryFile(PROCESS_IMAGEPATH_NODE* head);
    virtual NTSTATUS EnumerateDirectoryFiles(PUNICODE_STRING DirectoryPath);
	virtual void FreeList(PROCESS_INFORMATION_NODE* head);
    virtual void FreeList(PROCESS_IMAGEPATH_NODE* head);
	virtual NTSTATUS ConvertDevicePathToDosPath(PUNICODE_STRING C, PUNICODE_STRING D, PUNICODE_STRING E, PUNICODE_STRING F, PUNICODE_STRING G, PUNICODE_STRING H);
	virtual NTSTATUS ReplacePrefixInString(
		const WCHAR* originalString,
		const WCHAR* oldPrefix,
		const WCHAR* newPrefix,
		WCHAR* resultString,
		size_t resultSize
	);
    virtual PTE* MemoryGetPte(const ULONG64 address);

private:
    ULONG64 NonPagePoolStart;
    ULONG64 NonPagePoolEnd;
    ULONG64 winlogonEP;
    ULONG64 winlogonCr3;

public:
    ULONG64 GetNonPagePoolStart() const;
    ULONG64 GetNonPagePoolEnd() const;

    void SetwinlogonEP(ULONG64 Value);
    ULONG64 GetwinlogonEP();
    void SetwinlogonCr3(ULONG64 Value);
    ULONG64 GetwinlogonCr3();

private:
	_PAGE PageList[PageCount];

public:
	ULONG64 G_Cr3;

};
