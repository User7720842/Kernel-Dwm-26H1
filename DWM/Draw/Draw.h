#pragma once
#include <ntifs.h>

#define MAX_PEND_SIZE (10)

struct MMI_PEND {
	PVOID64 Pending;
	PULONG64 Pending_Pte;
	ULONG64 OriginEntry;
	USHORT lock;
};

class Draw
{
public:
	static Draw& get()
	{
		static Draw Temp;
		return Temp;
	}

	virtual bool FeatureInit();

	virtual bool UnHook();

	virtual BOOLEAN Mmi_Init();

	virtual MMI_PEND* AcquirePendingPte();

	virtual void ReleasePendingPte(MMI_PEND* pd);

public:
	ULONG64 g_PteBase{};
	ULONG64 g_PdeBase{};
	ULONG64 g_PpeBase{};
	ULONG64 g_PxeBase{};

	MMI_PEND g_pd[MAX_PEND_SIZE] = { 0 };

private:

	virtual void MmiInitReadWritePhysical();

	virtual PVOID AllocateTinyPage();

private:
	bool g_Physical_Inited{};

};
