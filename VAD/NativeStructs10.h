#pragma once
#include <ntifs.h>

typedef struct _MM_GRAPHICS_VAD_FLAGS
{
          ULONG32      Lock : 1;
          ULONG32      LockContended : 1;
          ULONG32      DeleteInProgress : 1;
          ULONG32      NoChange : 1;
          ULONG32      VadType : 3;
          ULONG32      Protection : 5;
          ULONG32      PreferredNode : 7;
          ULONG32      PageSize : 2;
          ULONG32      PrivateMemoryAlwaysSet : 1;
          ULONG32      WriteWatch : 1;
          ULONG32      FixedLargePageSize : 1;
          ULONG32      ZeroFillPagesOptional : 1;
          ULONG32      GraphicsAlwaysSet : 1;
          ULONG32      GraphicsUseCoherentBus : 1;
          ULONG32      GraphicsNoCache : 1;
          ULONG32      GraphicsPageProtection : 3;
}MM_GRAPHICS_VAD_FLAGS, * PMM_GRAPHICS_VAD_FLAGS;

typedef struct _MM_PRIVATE_VAD_FLAGS
{
          ULONG32      Lock : 1;
          ULONG32      LockContended : 1;
          ULONG32      DeleteInProgress : 1;
          ULONG32      NoChange : 1;
          ULONG32      VadType : 3;
          ULONG32      Protection : 5;
          ULONG32      PreferredNode : 7;
          ULONG32      PageSize : 2;
          ULONG32      PrivateMemoryAlwaysSet : 1;
          ULONG32      WriteWatch : 1;
          ULONG32      FixedLargePageSize : 1;
          ULONG32      ZeroFillPagesOptional : 1;
          ULONG32      Graphics : 1;
          ULONG32      Enclave : 1;
          ULONG32      ShadowStack : 1;
          ULONG32      PhysicalMemoryPfnsReferenced : 1;
}MM_PRIVATE_VAD_FLAGS, * PMM_PRIVATE_VAD_FLAGS;


typedef struct _MMVAD_FLAGS
{
          ULONG32      Lock : 1;
          ULONG32      LockContended : 1;
          ULONG32      DeleteInProgress : 1;
          ULONG32      NoChange : 1;
          ULONG32      VadType : 3;
          ULONG32      Protection : 5;
          ULONG32      PreferredNode : 7;
          ULONG32      PageSize : 2;
          ULONG32      PrivateMemory : 1;
}MMVAD_FLAGS, * PMMVAD_FLAGS;

typedef struct _MM_SHARED_VAD_FLAGS
{
          ULONG32      Lock : 1;
          ULONG32      LockContended : 1;
          ULONG32      DeleteInProgress : 1;
          ULONG32      NoChange : 1;
          ULONG32      VadType : 3;
          ULONG32      Protection : 5;
          ULONG32      PreferredNode : 7;
          ULONG32      PageSize : 2;
          ULONG32      PrivateMemoryAlwaysClear : 1;
          ULONG32      PrivateFixup : 1;
          ULONG32      HotPatchAllowed : 2;
}MM_SHARED_VAD_FLAGS, * PMM_SHARED_VAD_FLAGS;

typedef struct _MMVAD_FLAGS2
{
          ULONG32      FileOffset : 24;
          ULONG32      Large : 1;
          ULONG32      TrimBehind : 1;
          ULONG32      Inherit : 1;
          ULONG32      NoValidationNeeded : 1;
          ULONG32      PrivateDemandZero : 1;
          ULONG32      Spare : 3;
}MMVAD_FLAGS2, * PMMVAD_FLAGS2;

typedef struct _MMVAD_SHORT
{
    RTL_BALANCED_NODE VadNode;
    UINT32 StartingVpn;
    UINT32 EndingVpn;
    UCHAR StartingVpnHigh;
    UCHAR EndingVpnHigh;
    UCHAR CommitChargeHigh;
    UCHAR SpareNT64VadUChar;
    INT32 ReferenceCount;
    EX_PUSH_LOCK PushLock;
    struct
    {
        union
        {
            ULONG_PTR flag;
            MM_PRIVATE_VAD_FLAGS PrivateVadFlags;
            MMVAD_FLAGS  VadFlags;
            MM_GRAPHICS_VAD_FLAGS GraphicsVadFlags;
            MM_SHARED_VAD_FLAGS   SharedVadFlags;
        }Flags;

    }u1;

    PVOID EventList;

}MMVAD_SHORT, * PMMVAD_SHORT;

typedef struct _MMADDRESS_NODE
{
    ULONG64 u1;
    struct _MMADDRESS_NODE* LeftChild;
    struct _MMADDRESS_NODE* RightChild;
    ULONG64 StartingVpn;
    ULONG64 EndingVpn;
}MMADDRESS_NODE, * PMMADDRESS_NODE;

typedef struct _MMEXTEND_INFO
{
          UINT64       CommittedSize;
          ULONG32      ReferenceCount;
          UINT8        _PADDING0_[0x4];
}MMEXTEND_INFO, * PMMEXTEND_INFO;
struct _SEGMENT
{
    struct _CONTROL_AREA* ControlArea;
    ULONG TotalNumberOfPtes;
    ULONG SegmentFlags;
    ULONG64 NumberOfCommittedPages;
    ULONG64 SizeOfSegment;
    union
    {
        struct _MMEXTEND_INFO* ExtendInfo;
        void* BasedAddress;
    }u;
    ULONG64 SegmentLock;
    ULONG64 u1;
    ULONG64 u2;
    PVOID* PrototypePte;
    ULONGLONG ThePtes[0x1];
};

typedef struct _EX_FAST_REF
{
    union
    {
        PVOID Object;
        ULONG_PTR RefCnt : 4;
        ULONG_PTR Value;
    };
} EX_FAST_REF, * PEX_FAST_REF;

struct _EX_PUSH_LOCK
{
    union
    {
        struct
        {
            ULONGLONG Locked : 1;
            ULONGLONG Waiting : 1;
            ULONGLONG Waking : 1;
            ULONGLONG MultipleShared : 1;
            ULONGLONG Shared : 60;
        };
        ULONGLONG Value;
        VOID* Ptr;
    };
};

typedef struct _MMSECTION_FLAGS
{
          UINT32       BeingDeleted : 1;
          UINT32       BeingCreated : 1;
          UINT32       BeingPurged : 1;
          UINT32       NoModifiedWriting : 1;
          UINT32       FailAllIo : 1;
          UINT32       Image : 1;
          UINT32       Based : 1;
          UINT32       File : 1;
          UINT32       AttemptingDelete : 1;
          UINT32       PrefetchCreated : 1;
          UINT32       PhysicalMemory : 1;
          UINT32       ImageControlAreaOnRemovableMedia : 1;
          UINT32       Reserve : 1;
          UINT32       Commit : 1;
          UINT32       NoChange : 1;
          UINT32       WasPurged : 1;
          UINT32       UserReference : 1;
          UINT32       GlobalMemory : 1;
          UINT32       DeleteOnClose : 1;
          UINT32       FilePointerNull : 1;
          ULONG32      PreferredNode : 7;
          UINT32       GlobalOnlyPerSession : 1;
          UINT32       UserWritable : 1;
          UINT32       SystemVaAllocated : 1;
          UINT32       PreferredFsCompressionBoundary : 1;
          UINT32       PageSize64K : 1;
}MMSECTION_FLAGS, * PMMSECTION_FLAGS;

struct _MMSECTION_FLAGS2
{
    USHORT PartitionId : 10;
    UCHAR NoCrossPartitionAccess : 1;
    UCHAR SubsectionCrossPartitionReferenceOverflow : 1;
    UCHAR UsingFileExtents : 2;
};

typedef struct _CONTROL_AREA
{
    struct _SEGMENT* Segment;
    union
    {
        struct _LIST_ENTRY ListHead;
        VOID* AweContext;
    };
    ULONGLONG NumberOfSectionReferences;
    ULONGLONG NumberOfPfnReferences;
    ULONGLONG NumberOfMappedViews;
    ULONGLONG NumberOfUserReferences;
    union
    {
        ULONG LongFlags;
        struct _MMSECTION_FLAGS Flags;
    } u;
    union
    {
        ULONG LongFlags;
        struct _MMSECTION_FLAGS2 Flags;
    } u1;
    struct _EX_FAST_REF FilePointer;
    volatile LONG ControlAreaLock;
    ULONG ModifiedWriteCount;
    struct _MI_CONTROL_AREA_WAIT_BLOCK* WaitList;
    union
    {
        struct
        {
            union
            {
                ULONG NumberOfSystemCacheViews;
                ULONG ImageRelocationStartBit;
            };
            union
            {
                volatile LONG WritableUserReferences;
                struct
                {
                    ULONG ImageRelocationSizeIn64k : 16;
                    ULONG SystemImage : 1;
                    ULONG CantMove : 1;
                    ULONG StrongCode : 2;
                    ULONG BitMap : 2;
                    ULONG ImageActive : 1;
                    ULONG ImageBaseOkToReuse : 1;
                };
            };
            union
            {
                ULONG FlushInProgressCount;
                ULONG NumberOfSubsections;
                struct _MI_IMAGE_SECURITY_REFERENCE* SeImageStub;
            };
        } e2;
    } u2;
    struct _EX_PUSH_LOCK FileObjectLock;
    volatile ULONGLONG LockedPages;
    union
    {
        ULONGLONG IoAttributionContext : 61;
        ULONGLONG Spare : 3;
        ULONGLONG ImageCrossPartitionCharge;
        ULONGLONG CommittedPageCount : 36;
    } u3;
}CONTROL_AREA, * PCONTROL_AREA;

struct _MMSUBSECTION_FLAGS
{
    USHORT SubsectionAccessed : 1;
    USHORT Protection : 5;
    USHORT StartingSector4132 : 10;
    USHORT SubsectionStatic : 1;
    USHORT GlobalMemory : 1;
    USHORT Spare : 1;
    USHORT OnDereferenceList : 1;
    USHORT SectorEndOffset : 12;
};

struct _MI_SUBSECTION_ENTRY1
{
    ULONG CrossPartitionReferences : 30;
    ULONG SubsectionMappedLarge : 2;
};

typedef struct _RTL_AVL_TREE
{
          struct _RTL_BALANCED_NODE* Root;
}RTL_AVL_TREE, * PRTL_AVL_TREE;

typedef struct _SUBSECTION
{
    struct _CONTROL_AREA* ControlArea;
    struct _MMPTE* SubsectionBase;
    struct _SUBSECTION* NextSubsection;
    union
    {
        struct _RTL_AVL_TREE GlobalPerSessionHead;
        struct _MI_CONTROL_AREA_WAIT_BLOCK* CreationWaitList;
        struct _MI_PER_SESSION_PROTOS* SessionDriverProtos;
    };
    union
    {
        ULONG LongFlags;
        struct _MMSUBSECTION_FLAGS SubsectionFlags;
    } u;
    ULONG StartingSector;
    ULONG NumberOfFullSectors;
    ULONG PtesInSubsection;
    union
    {
        struct _MI_SUBSECTION_ENTRY1 e1;
        ULONG EntireField;
    } u1;
    ULONG UnusedPtes : 30;
    ULONG ExtentQueryNeeded : 1;
    ULONG DirtyPages : 1;
    char pa[0x14];
    BOOLEAN target;
}SUBSECTION, * PSUBSECTION;

typedef struct _MMVAD
{
    MMVAD_SHORT Core;
    union
    {
        UINT32 LongFlags2;
        MMVAD_FLAGS2 VadFlags2;
    }u2;
    PSUBSECTION Subsection;
    PVOID FirstPrototypePte;
    PVOID LastContiguousPte;
    LIST_ENTRY ViewLinks;
    PEPROCESS VadsProcess;
    PVOID u4;
    PVOID FileObject;
}MMVAD, * PMMVAD;



typedef struct _VAD_INFO_
{
    ULONG_PTR startVpn;
    ULONG_PTR endVpn;
}VAD_INFO, * PVAD_INFO;

typedef struct _ALL_VADS_
{
    ULONG nCnt;
    VAD_INFO VadInfos[1];
}ALL_VADS, * PALL_VADS;

typedef struct _SECTION
{
          struct _RTL_BALANCED_NODE SectionNode;
          UINT64       StartingVpn;
          UINT64       EndingVpn;
          union {
        PCONTROL_AREA   ControlArea;
        PVOID   FileObject;

    }u1;
          UINT64       SizeOfSection;
          union {
        ULONG32 LongFlags;
        MMSECTION_FLAGS Flags;
    }u;

        ULONG32      InitialPageProtection : 12;
        ULONG32      SessionId : 19;
        ULONG32      NoValidationNeeded : 1;

}SECTION, * PSECTION;
