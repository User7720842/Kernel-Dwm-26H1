#pragma once
#include <fltKernel.h>


#include <fltKernel.h>

#pragma

namespace oxygenPdb {

	class Pdber {

	public:
		Pdber(const wchar_t* moduleName, bool isR3, bool isWow64);
		bool init();
		~Pdber();
		ULONG_PTR GetPointer(const char* name);
		size_t GetOffset(const char* structName, const char* propertyName);
		size_t GetStructEndMember(const char* structName);
		ULONG_PTR GetModuleHandle();
		ULONG_PTR GetModuleSize();
	private:
		char padding[1000];
	};

}
