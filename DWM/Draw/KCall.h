#pragma once
#include <ntifs.h>
struct ProcessContext {
	PVOID user32;
	PVOID ntdll;
	PVOID shell32;
	PVOID PostCall;
	PVOID PreCall;
	ULONG_PTR stack[10];
	bool stackUseStatus[10];
	SHORT stackLock = 0;
	UCHAR* pKCallU;
	bool inited;
};

typedef struct _KBuffer {
	PVOID Address;
	ULONG Size;
}KBuffer, * PKBuffer;

class KCall
{
public:
	static KCall& get()
	{
		static KCall Temp;
		return Temp;
	}

	virtual bool InitializeKCall();

	virtual KBuffer KLoadLibrary(LPCWSTR ModuleFileName);

	virtual KBuffer KLoadLibrary2(LPCWSTR ModuleFileName, ULONG64 BaseAddress);

	virtual VOID KFreeLibrary(KBuffer ModuleHandle);

	virtual PVOID KAllocatePool(SIZE_T Size);

	virtual bool TryInitProcess(ProcessContext* ctx);

	virtual bool TryInitProcessImpl(ProcessContext* ctx);

	virtual PVOID KAllocateHeap(SIZE_T Size);

	virtual VOID KFreePool(PVOID Address, SIZE_T Size);

	virtual ULONG64 KGetRspBase();

	virtual ULONG64 KGetProcessCr3(PEPROCESS Process);

private:
	virtual BOOLEAN KInitMemoryRoutine();

	virtual ULONG64 InternalAlian4K(ULONG64 Size);

	virtual BOOLEAN InternalSetPageProtection(PVOID VirtualAddress, ULONG64 NumberOfBytes, ULONG NewProtect);


public:
	ULONG precall_offset = 0;
	ULONG postcall_offset = 0;
	bool m_kvashadow = false;
	unsigned long m_offset_stack{};

private:

};

namespace rc4 {
	__forceinline void rc4_init(unsigned char* s, const unsigned char* key, unsigned long Len)
	{
		int i = 0, j = 0;
		char k[256] = { 0 };
		unsigned char tmp = 0;

		for (i = 0; i < 256; i++)
		{
			s[i] = i;
			k[i] = key[i % Len];
		}

		for (i = 0; i < 256; i++)
		{
			j = (j + s[i] + k[i]) % 256;
			tmp = s[i];
			s[i] = s[j];
			s[j] = tmp;
		}
	}
	__forceinline void rc4_crypt(unsigned char* s, unsigned char* Data, unsigned long Len)
	{
		int i = 0, j = 0, t = 0;
		unsigned long k = 0;
		unsigned char tmp;

		for (k = 0; k < Len; k++)
		{
			i = (i + 1) % 256;
			j = (j + s[i]) % 256;
			tmp = s[i];
			s[i] = s[j];
			s[j] = tmp;
			t = (s[i] + s[j]) % 256;
			Data[k] ^= s[t];
		}
	}
	__forceinline void rc4impl(unsigned char* Data, unsigned long DataLen, const unsigned char* key, unsigned long keylen) {
		unsigned char s[256] = { 0 };
		rc4_init(s, (unsigned char*)key, keylen);
		rc4_crypt(s, Data, DataLen);
	}
	__forceinline void rc4(unsigned char* Data, unsigned long DataLen);
}

