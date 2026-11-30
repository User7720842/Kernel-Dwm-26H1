#pragma once

#ifndef _WINDOWS
#include <ntifs.h>
#else
#include <Windows.h>

typedef struct _UNICODE_STRING {
	USHORT Length;
	USHORT MaximumLength;
#ifdef MIDL_PASS
	[size_is(MaximumLength / 2), length_is((Length) / 2)] USHORT* Buffer;
#else
	_Field_size_bytes_part_opt_(MaximumLength, Length) PWCH   Buffer;
#endif
} UNICODE_STRING, * PUNICODE_STRING;

typedef struct _FILE_OBJECT
{
	  SHORT Type;
	  SHORT Size;
	  PVOID DeviceObject;
	  PVOID Vpb;
	  PVOID FsContext;
	  PVOID FsContext2;
	  PVOID SectionObjectPointer;
	  PVOID PrivateCacheMap;
	  PVOID FinalStatus;
	  PVOID RelatedFileObject;
	  UCHAR LockOperation;
	  UCHAR DeletePending;
	  UCHAR ReadAccess;
	  UCHAR WriteAccess;
	  UCHAR DeleteAccess;
	  UCHAR SharedRead;
	  UCHAR SharedWrite;
	  UCHAR SharedDelete;
	  INT64 Flags;
	  UNICODE_STRING FileName;
	  PVOID CurrentByteOffset;
	  INT Waiters;
	  INT Busy;
	  PVOID LastLock;
	  char Lock[0x18];
	  char Event[0x18];
	  PVOID CompletionContext;
	  UINT64 IrpListLock;
	  CHAR IrpList[0x10];
	  PVOID FileObjectExtension;
}FILE_OBJECT, * PFILE_OBJECT;

#endif
typedef struct _CommPackage
{
	ULONG64 Id;
	ULONG64 cmd;
	ULONG64 Data;
	ULONG64 Size;
	ULONG64 retStatus;
}CommPackage, * PCommPackage;

typedef enum _CMD
{
	CMD_TEST,
	CMD_GET_MODULE,
	CMD_READ_MEMORY,
	CMD_WRITE_MEMORY,
	CMD_QUERY_MEMORY,
	CMD_PROTECT_PROCESS,
	CMD_REMOTE_CALL,
	CMD_GET_PID,
	CMD_KM_Init,
	CMD_MOUSE_MOVE,
	CMD_MOUSE_OnClick,
	CMD_KEYBOARD_OnClick,
	CMD_HIDE_DEBUG_DRIVER,
	CMD_PROTECT_WINDOWS,
	CMD_UNPROTECE_WINDOWS,
	CMD_UNCOMMN,
	CMD_QUERY_VAD,
	CMD_INJECT_BYAPC,
	CMD_INJECT_BYGENERAL,
	CMD_R3_FUNCTION_ADDRESS,
	CMD_R0_MEMORY_ANALYZE,
	CMD_R3_PROCESS_DETECTION,
	CMD_R0_THREAD_ANALYZE,
	CMD_R0_ENUM_WINDOW,
	CMD_R0_ALLOCMEM,
	CMD_GET_Cr3,
	CMD_HWID_SPOOFER,
	CMD_GET_MAINTHREAD_TLSPOINT,
	CMD_GET_MAINTHREAD_TEBPOINT,
	CMD_START_KERNEL_DWM_DRAW,
	CMD_STOP_KERNEL_DWM_DRAW,
	CMD_Draw_LINE,
	CMD_Draw_Box,
	CMD_Draw_String,
	CMD_Draw_Begin,
	CMD_Draw_End,
	CMD_Draw_Circle,
	CMD_Draw_FillRect,
}CMD;

typedef struct _guard_dispatch_icall_address
{
	int LdrpDispatchUserCallTarget_offset;
	int LdrpDispatchUserCallTargetES_offset;
	int LdrpDispatchUserCallTargetXFG_offset;
	int _NDIS_OBJECT_HEADER_StructSize;
	int _NDIS_NSI_INTERFACE_ENUM_ROS_StructSize;
}guard_dispatch_icall_address, * Pguard_dispatch_icall_address;

typedef struct _OWN_HARDWARE_PTE
{
	ULONG64 pte_value;
	ULONG64 pde_value;
	ULONG64 pdpte_value;
	ULONG64 pxe_value;
}OWN_HARDWARE_PTE, * POWN_HARDWARE_PTE;

typedef struct _ModuleInfo
{
	ULONG64 pid;
	const wchar_t* moduleName;
	ULONG64* Module;
	ULONG64* ModuleSize;
	ULONG64 flags;
	bool Is64bit;
}ModuleInfo, * PModuleInfo;

typedef struct _ReadWriteInfo
{
	ULONG64 pid;
	ULONG64 BaseAddress;
	ULONG64 Buffer;
	ULONG64 size;
	ULONG64 ReadFlags;
}ReadWriteInfo, * PReadWriteInfo;

typedef struct _MyMEMORY_BASIC_INFORMATION {
	PVOID BaseAddress;
	PVOID AllocationBase;
	ULONG AllocationProtect;
#if defined (_WIN64)
	USHORT   PartitionId;
#endif
	SIZE_T RegionSize;
	ULONG State;
	ULONG Protect;
	ULONG Type;
} MyMEMORY_BASIC_INFORMATION, * PMyMEMORY_BASIC_INFORMATION;

typedef struct _QueryMemoryInfo
{
	ULONG64 pid;
	ULONG64 BaseAddress;
	ULONG64* Cr3;
	PMyMEMORY_BASIC_INFORMATION memoryInfo;
	POWN_HARDWARE_PTE pte_info;
	ULONG64* PhysicalAddress;
}QueryMemoryInfo, * PQueryMemoryInfo;

typedef struct _ProtectInfo
{
	ULONG64 pid;
	ULONG64 dstpid;
	ULONG64 NeedClearObject;
}ProtectInfo, * PProtectInfo;

typedef struct _RemoteCallInfo
{
	ULONG64 pid;
	ULONG64 shellcode;
	ULONG64 shellcodeSize;
}RemoteCallInfo, * PRemoteCallInfo;

typedef struct _GetPIDInfo
{
	ULONG64 pid;
	const char* ProcessName;
	const wchar_t* PathName;
	ULONG64 NameSize;
	ULONG64 InheritedID;
	const wchar_t* VadNodeName;
}GetPIDInfo, * PGetPIDInfo;

typedef struct _MouseInfo
{
	USHORT Flags;
	USHORT BFlags;
	LONG LastX;
	LONG LastY;
	int ErrorCode;
	ULONG64 MoveModule;
}MouseInfo, * PMouseInfo;

typedef struct _KeyboardInfo
{
	USHORT Flags;
	USHORT MakeCode;
	ULONG64 Module;
}KeyboardInfo, * PKeyboardInfo;

typedef struct _DebugDriverInfo
{
	ULONG64 DriverName;
	ULONG64 NameSize;
	HANDLE DebugEngine;
}DebugDriverInfo, * PDebugDriverInfo;

typedef struct _ProtectWindowsInfo
{
	HANDLE HWnd;
}ProtectWindowsInfo, * PProtectWindowsInfo;

typedef struct _UnCommonInfo
{
	ULONG FlagsCode;
}UnCommonInfo, * PUnCommonInfo;

typedef struct _QueryVADInfo
{
	ULONG nPid;
	PVOID pBuffer;
	ULONG nCount;
}QueryVADInfo, * PQueryVADInfo;

typedef struct _InjectAPCInfo
{
	HANDLE Pid;
	const wchar_t* dll_name;
	PVOID dll_buffer;
	bool AllocMemFlags;
	int InjectType;
	int WriteType;
	guard_dispatch_icall_address* guard_info;
}InjectAPCInfo, * PInjectAPCInfo;

typedef struct _InjectInfo
{
	HANDLE Pid;
	const wchar_t* dll_name;
	PVOID dll_buffer;
	bool AllocMemFlags;
	int InjectType;
	int WriteType;
	guard_dispatch_icall_address* guard_info;
}InjectInfo, * PInjectInfo;

#define R3_MODULE_NTDLL			0
#define R3_MODULE_KERNEL32		1
typedef struct _R3FunctionAddressInfo
{
	ULONG64 ModuleIndex;
	const char* FunctionName;
	PVOID FunctionAddress;
}R3FunctionAddressInfo, * PR3FunctionAddressInfo;

typedef struct _R0MemCheck
{
	ULONG64 ModuleIndex;
}R0MemCheck, * PR0MemCheck;

typedef struct _R3MemCheck
{
	ULONG nPid;
}R3MemCheck, * PR3MemCheck;

typedef struct _R0EnumWindow
{
	PVOID pbuffer;
}R0EnumWindow, *PR0EnumWindow;

typedef struct _R0AllocMem
{
	ULONG64 PID;
	PVOID MemBuffer;
	SIZE_T MemSize;
	bool MemType;
}R0AllocMem, * PR0AllocMem;

typedef struct _GetCr3
{
	ULONG64 PID;
	ULONG64* Cr3;
	ULONG64* EP_Cr3;
	ULONG64 VirtualAddress;
	POWN_HARDWARE_PTE vir_hp_struct;
	ULONG64* PhysicalAddress;
}GetCr3, *PGetCr3;

typedef struct _HWID_SPOOFER_Info
{
	bool diskEnable;
	bool NicEnable;
	bool SimBiosEnable;
	guard_dispatch_icall_address* guard_info;
}HWID_SPOOFER_Info, * PHWID_SPOOFER_Info;

typedef struct _GET_TLS_POINT
{
	ULONG64 PID;
	ULONG64* TLSPointAddress;
}GET_TLS_POINT, * PGET_TLS_POINT;

typedef struct _GET_TEB_POINT
{
	ULONG64 PID;
	ULONG64* TEBPoint;
}GET_TEB_POINT, * PGET_TEB_POINT;

typedef ULONG(__fastcall* CommCallbackProc)(PCommPackage package);

typedef struct _Draw_LINE
{
	float x1;
	float y1;
	float x2;
	float y2;
	LONG color;
}Draw_LINE, *PDraw_LINE;

typedef struct _Draw_Box
{
	float x;
	float y;
	float w;
	float h;
	LONG color;
}Draw_Box,*PDraw_Box;

typedef struct _Draw_String
{
	float x;
	float y;
	char* Str;
	ULONG Size;
	LONG col;
}Draw_String,*PDraw_String;

typedef struct _Draw_Circle
{
	float centerx;
	float centery;
	float rad;
	float pointCount;
	LONG col;
}Draw_Circle, * PDraw_Circle;

typedef struct _Draw_Fill_Rect
{
	float x;
	float y;
	float w;
	float h;
	unsigned long col;
}Draw_Fill_Rect,*PDraw_Fill_Rect;

typedef struct _Draw_End
{
	bool ret;
}Draw_End, * PDraw_End;
