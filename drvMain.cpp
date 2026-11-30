#include "Crypt/Crypter.hpp"

#include <ntifs.h>
#include "Dispatch/Dispatch.h"
#include "Common/Common.h"
#include "PDB Analyze/GloableInitialize.h"
#include "RW/RW.h"
#include "Utils/Utils.h"
#include "PTE/r3Memory.h"
#include "DWM/Draw/Draw.h"


EXTERN_C NTSTATUS DriverEntry(PDRIVER_OBJECT drv, PUNICODE_STRING path)
{
	UNREFERENCED_PARAMETER(drv);
	UNREFERENCED_PARAMETER(path);
	NTSTATUS status = STATUS_SUCCESS;


	if (!Gloable::get().GloableInit()) { return status; }
	if (!Gloable_1_GVar::get().GloableInit()) { return status; }
	if (!NT_SUCCESS(RW::get().InitializeReadMemory())) { return status; }
	if (!Gloable::get().GloableInit2()) { return status; }
	Draw::get().FeatureInit();

	return status;
}
