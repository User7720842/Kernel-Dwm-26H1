#pragma once
#include <ntifs.h>
#include "pmcol.h"

#define DRAW_BUFFER_NEED_SIZE (0x100000)
#define ELEMENT_STRING_MAX_LENGTH (260)
#define ELEMENT_BLOCK_MAX_SIZE (300)

struct TaskShareData {
	ULONG PlaneWidth;
	ULONG PlaneHeight;
	ULONG WindowOffsetX;
	ULONG WindowOffsetY;
	ULONG WindowWidth;
	ULONG WindowHeight;
};
struct TaskBuffer {
	ULONG Magic;
	TaskShareData Share;
	bool have_render_data;
	bool have_sec_render_data;
	ULONG lock;
	ULONG ele_count;
	ULONG SizeOfBuffer;
	UCHAR Data;
};
struct ReleasedTaskBuffer {
	TaskBuffer Task;
	UCHAR DrawBuffer[DRAW_BUFFER_NEED_SIZE];
	ULONG Second_ele_count;
	UCHAR SecondDrawBuffer[DRAW_BUFFER_NEED_SIZE];
};

struct TaskSenderCache {
	ULONG ele_count;
	ULONG SizeOfBuffer;
	UCHAR Data;
};
struct ReleasedTaskSenderCache {
	TaskSenderCache Cache;
	UCHAR DrawBuffer[DRAW_BUFFER_NEED_SIZE];
};
#define TaskElementHeaderSize ((long)&((TaskElement *)0)->Data)
struct TaskElement {
	ULONG SizeOfBlock;
	ULONG Type;
	UCHAR Data;
};
enum ElementType {
	ELEMENT_LINE = 1,
	ELEMENT_CIRCLE,
	ELEMENT_STRING,
	ELEMENT_STROKESTRING,
	ELEMENT_SOILDRECT,
	ELEMENT_SOILDTRIANGLE,
	ELEMENT_SOILDCIRCLE,
	ELEMENT_WSRTING,
};
struct ElementLine {
	float x1;
	float y1;
	float x2;
	float y2;
	unsigned long col;
};
struct ElementCircle {
	float centerx;
	float centery;
	float rad;
	long pointCount;
	unsigned long col;
};

struct ElementString {
	float x;
	float y;
	ULONG size;
	unsigned long col;
	CHAR str;
};

struct ElementWString {
	float x;
	float y;
	ULONG size;
	unsigned long col;
	WCHAR wstr;
};

struct ElementStrokeString {
	float x;
	float y;
	ULONG size;
	unsigned long col;
	unsigned long StrokeCol;
	CHAR str;
};
struct ElementSoildRect {
	float x;
	float y;
	float w;
	float h;
	unsigned long col;
};
struct ElementSoildTriangle {
	float x1;
	float y1;
	float x2;
	float y2;
	float x3;
	float y3;
	unsigned long col;
};
struct ElementSoildCircle {
	float centerx;
	float centery;
	float rad;
	long pointCount;
	unsigned long col;
};

typedef void(*TaskDispatchRoutine)(TaskElement*);

class TaskRecv {
public:
	static TaskRecv& get()
	{
		static TaskRecv Temp;
		return Temp;
	}

	virtual void InitNewTaskBuffer(TaskBuffer& Buffer);

	virtual void UpdateShareData(TaskBuffer& Buffer, TaskShareData& Share);

	virtual void RenderTask(TaskBuffer& Task, TaskDispatchRoutine Dispatch);

	virtual bool ProcessTask(TaskBuffer& Task, TaskDispatchRoutine Dispatch);


private:


};

namespace TaskSender {
	void Begin(TaskSenderCache& Cache);

	bool PresentToTask(TaskBuffer* Task, TaskSenderCache& Cache);

	bool CheckTask(TaskSenderCache& ctx);

	void AddLine(TaskSenderCache& ctx, float x1, float y1, float x2, float y2, unsigned long color);

	void AddBox(TaskSenderCache& ctx, float x, float y, float w, float h, unsigned long col);

	void AddCornBox(TaskSenderCache& ctx, float x, float y, float w, float h, unsigned long col);

	void AddCircle(TaskSenderCache& ctx, float centerx, float centery, float rad, long pointCount, unsigned long col);

	void AddSoildCircle(TaskSenderCache& ctx, float centerx, float centery, float rad, long pointCount, unsigned long col);

	void FillRect(TaskSenderCache& ctx, float x, float y, float w, float h, unsigned long col);

	void AddSoildTriangle(TaskSenderCache& ctx, float x1, float y1, float x2, float y2, float x3, float y3, unsigned long col);

	void AddString(TaskSenderCache& ctx, float x, float y, LPCSTR Str, ULONG Size, unsigned long col);

	void AddWString(TaskSenderCache& ctx, float x, float y, LPCWSTR Str, ULONG Size, unsigned long col);

	void AddStringStroke(TaskSenderCache& ctx, float x, float y, LPCSTR Str, ULONG Size, unsigned long col, unsigned long StrokeColor);

	void AddVerticalHealthLine(TaskSenderCache& ctx, float x, float y, float w, float h, int health, int max_health, unsigned long HealthColor);
}
