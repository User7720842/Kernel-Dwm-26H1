#pragma once

class R3MemWC
{
public:

	static R3MemWC& get()
	{
		static R3MemWC Temp;
		return Temp;
	}

	virtual PVOID AllocateWCMemory(ULONG size);

	virtual VOID FreeWCMemory(PVOID pMemory);

	virtual NTSTATUS ShareWCWithUserMode(PVOID pKernelWC, ULONG size, PVOID* ppUserVA);

private:


};
