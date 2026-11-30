#pragma once

struct struobf_test
{
	int a1;
	float a2;
	UINT64 a3;
	int a4;
	int a5;
	int a6;
}OBF_STRUCT;

class IBaseInterface
{
public:
	virtual void testfn0() = 0;
};

class ITestClass : public IBaseInterface
{
public:
	virtual void testfn1() = 0;
	virtual void testfn2() = 0;
	virtual void testfn3() = 0;
	virtual void testfn4() = 0;
};

class Dispatch : public ITestClass
{
public:
	static Dispatch& get()
	{
		static Dispatch Temp;
		return Temp;
	}

	virtual void testfn0() override;
	virtual void testfn1() override;

	virtual void Test(PVOID data);
	virtual void GetModule(PVOID data);
	virtual void ReadMem(PVOID data);
	virtual void WriteMem(PVOID data);
	virtual void QueryMem(PVOID data);
	virtual void ProtectProcess(PVOID data);
	virtual void RemoteCall(PVOID data);
	virtual void GetPid(PVOID data);
	virtual void KmInit(PVOID data);
	virtual void MM(PVOID data);
	virtual void MClick(PVOID data);
	virtual void KClick(PVOID data);
	virtual void HideDebug(PVOID data);
	virtual void ProtectW(PVOID data);
	virtual void UnProtectW(PVOID data);
	virtual void UnCom(PVOID data);
	virtual void QueryVad(PVOID data);
	virtual void InjectByApc(PVOID data);
	virtual void Inject(PVOID data);
	virtual void GetR3FuncAddr(PVOID data);
	virtual void R0MemAnalyze(PVOID data);
	virtual void Process(PVOID data);
	virtual void R0ThreadAnalyze(PVOID data);
	virtual void R0EnumWindow(PVOID data);
	virtual void AllocMem(PVOID data);
	virtual void GetCr3Value(PVOID data);
	virtual void HWID_SPOOFER(PVOID data);
	virtual void GetTLSPoint(PVOID data);
	virtual void GetTebPoint(PVOID data);
	virtual void StartKernelDwm(PVOID data);
	virtual void StopKernelDwm(PVOID data);
	virtual void DrawLine(PVOID data);
	virtual void DrawBox(PVOID data);
	virtual void DrawString(PVOID data);
	virtual void DrawBegine(PVOID data);
	virtual void DrawEnd(PVOID data);
	virtual void DrawCircle(PVOID data);
	virtual void FillRect(PVOID data);

	virtual void testfn2() override;
	virtual void testfn3() override;
	virtual void testfn4() override;

private:
	ULONG_PTR G_TargetCR3 = NULL;
	HANDLE Opid = NULL;
private:
	struct struobf_test obf;
};


