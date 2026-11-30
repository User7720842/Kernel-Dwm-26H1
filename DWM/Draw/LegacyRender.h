#include <ntifs.h>
#include "Math.h"

typedef UCHAR uint8_t;
typedef USHORT uint16_t;
typedef ULONG uint32_t;
typedef ULONG64 uint64_t;

class FColor
{
public:
	uint8_t RGBA[4];

	__forceinline FColor(uint8_t R, uint8_t G, uint8_t B, uint8_t A = 255);

	__forceinline FColor(uint32_t val);

	__forceinline auto Get() const;
};

__forceinline size_t mywcslen(LPCWSTR s);

class ByteRender
{
private:
	int w, h;
	bool align;
	uint32_t* Arr;

	struct CharDesc {
		short srcX, srcY;
		short srcW, srcH;
		short xOff, yOff;
		short xAdv;
	};

	int OddNumber(int val) {
		return (val % 2) ? val : val + 1;
	}

	int EvenNumber(int val) {
		return (val % 2) ? val + 1 : val;
	}

	FColor GetPixel(int x, int y) {
		return FColor(Arr[(y * w) + x]);
	}

	FColor ColorBlend(FColor prev, FColor cur);

	__forceinline void SetPixel(int x, int y, FColor color, int br = 0);

	__forceinline void plotQuadRationalBezierWidthSeg(int x0, int y0, int x1, int y1, int x2, int y2, float w, float th, FColor clr);

	__forceinline void plotEllipseRectWidth(int x0, int y0, int x1, int y1, float th, FColor clr);

	__forceinline void plotLineWidth(int x0, int y0, int x1, int y1, FColor clr, float th);



public:
	template<typename T>
	__forceinline void Setup(int Width, int Height, T pixelsArr) {
		w = Width; h = Height;
		Arr = (uint32_t*)pixelsArr;
		align = true;
	}

	int DrawChar(class Font* f, const Vector2& Start, wchar_t ch, const FColor& Color);

	void String(class Font* f, const Vector2& Start, LPCWSTR str, const FColor& Color = FColor(255, 255, 255));

	void StringA(class Font* f, const Vector2& Start, LPCSTR str, const FColor& Color = FColor(255, 255, 255));

	int StringWidth(class Font* f, const wchar_t* str);

	int CharHeight(class Font* f);

	__forceinline void Line(const Vector2& Start, const Vector2& End, const FColor& Color, int Thickness = 1) {
		plotLineWidth(Start.x, Start.y, End.x, End.y, Color, 0);
	}

	void Circle(const Vector2& Start, const FColor& Color, int Radius, int Thickness = 1) {
		auto fix = (EvenNumber(Radius) + Thickness) / 2;
		plotEllipseRectWidth(Start.x - fix, Start.y - fix, Start.x + fix, Start.y + fix, OddNumber(Thickness), Color);
	}

	void FillCircle(const Vector2& Start, const FColor& Color, int Radius) {
		auto fix = EvenNumber(Radius) / 2;
		plotEllipseRectWidth(Start.x - fix, Start.y - fix, Start.x + fix, Start.y + fix, (float)fix, Color);
	}

	void Rectangle(const Vector2& Start, const Vector2& Size, const FColor& Color, int Thickness = 1)
	{
		int fix = Thickness / 2;
		Thickness = OddNumber(Thickness);

		align = false;

		plotLineWidth(Start.x - fix, Start.y, Start.x + Size.x + fix, Start.y, Color, Thickness);
		plotLineWidth(Start.x, Start.y, Start.x, Start.y + Size.y, Color, Thickness);
		plotLineWidth(Start.x + Size.x, Start.y, Start.x + Size.x, Start.y + Size.y, Color, Thickness);
		plotLineWidth(Start.x - fix, Start.y + Size.y, Start.x + Size.x + fix, Start.y + Size.y, Color, Thickness);

		align = true;
	}

	void FillRectangle(const Vector2& arg_Start, const Vector2& arg_Size, const FColor& Color) {
		Rectangle(arg_Start, arg_Size, Color);
		return;
	}

	void FillRoundRectangle(const Vector2& Start, const Vector2& Size, const FColor& Color, int Radius)
	{
		Radius = EvenNumber(Radius);

		FillRectangle(Vector2{ Start.x + Radius, Start.y }, Vector2{ Size.x - Radius * 2, Size.y }, Color);
		FillRectangle(Vector2{ Start.x, Start.y + Radius }, Vector2{ Size.x, Size.y - Radius * 2 }, Color);

		FillCircle(Vector2{ Start.x + Radius, Start.y + Radius }, Color, Radius * 2);
		FillCircle(Vector2{ Start.x + Size.x - Radius, Start.y + Size.y - Radius }, Color, Radius * 2);
		FillCircle(Vector2{ Start.x + Size.x - Radius, Start.y + Radius }, Color, Radius * 2);
		FillCircle(Vector2{ Start.x + Radius, Start.y + Size.y - Radius }, Color, Radius * 2);
	}

	__forceinline void LineY(int x, int y, int d, FColor col) {
		if (d < 0) {
			d = -d;
			y -= d;
		}
		for (int i = 0; i < d + 1; i++) {
			SetPixel(x, y + i, col, 0);
		}
	}
	__forceinline void LineX(int x, int y, int d, FColor col) {
		if (d < 0) {
			d = -d;
			x -= d;
		}
		for (int i = 0; i < d + 1; i++) {
			SetPixel(x + i, y, col, 0);
		}
	}

};
