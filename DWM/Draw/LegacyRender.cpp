#include "LegacyRender.h"
#include "kdxrender.h"
#include "..\..\R3Mem\R3Mem.h"

float roundf(float a) {
	int ia = (int)a;
	float xs = a - (float)ia;
	if (xs >= .5f) {
		return a + 1.f;
	}
	return a;
}

float floorf(float a) {
	int ia = (int)a;
	float xs = a - (float)ia;
	if (xs > 0.f) {
		return a + 1.f;
	}
	return a;
}

FColor::FColor(uint8_t R, uint8_t G, uint8_t B, uint8_t A)
{
	RGBA[0] = R; RGBA[1] = G; RGBA[2] = B; RGBA[3] = A;
}

FColor::FColor(uint32_t val)
{
	*(uint32_t*)&RGBA = val;
}

auto FColor::Get() const
{
	return *(uint32_t*)&RGBA;
}

size_t mywcslen(LPCWSTR s)
{
	size_t len = 0;

	while (s[len] != L'\0')
	{
		if (s[++len] == L'\0')
			return len;
		if (s[++len] == L'\0')
			return len;
		if (s[++len] == L'\0')
			return len;
		++len;
	}

	return len;
}

FColor ByteRender::ColorBlend(FColor prev, FColor cur)
{
	int ca = cur.RGBA[3];
	int pa = prev.RGBA[3];
	float added[] = { cur.RGBA[0], cur.RGBA[1], cur.RGBA[2], (float)ca / 255.f };
	float base[] = { prev.RGBA[0], prev.RGBA[1], prev.RGBA[2], (float)pa / 255.f };

	float mix[4];
	mix[3] = 1 - (1 - added[3]) * (1 - base[3]);
	mix[0] = roundf((added[0] * added[3] / mix[3]) + (base[0] * base[3] * (1 - added[3]) / mix[3]));
	mix[1] = roundf((added[1] * added[3] / mix[3]) + (base[1] * base[3] * (1 - added[3]) / mix[3]));
	mix[2] = roundf((added[2] * added[3] / mix[3]) + (base[2] * base[3] * (1 - added[3]) / mix[3]));

	return FColor(mix[0], mix[1], mix[2], (mix[3] * 255.f));
}

void ByteRender::SetPixel(int x, int y, FColor color, int br)
{
	if ((x >= w) || (y >= h))
		return;
	if (x < 0 || y < 0)
		return;

	PVOID ppix = &Arr[(y * w) + x];

	int pageidx = ((ULONG_PTR)ppix - (ULONG_PTR)Arr) / 0x1000;
	if (pageidx < 0x10000) {
		if (kdxrender::get().pagehit[pageidx] == 0) {
			int edgeidx = (((h * w) + w - 1) * 4) / 0x1000;
			if (pageidx > edgeidx)
				return;
			PVOID prevpix = 0;
			PVOID nextpix = 0;
			if (pageidx == 0) {
				prevpix = ppix;
				nextpix = (PVOID)((ULONG_PTR)ppix + 0x1000);
			}
			else if (pageidx == edgeidx) {
				prevpix = (PVOID)((ULONG_PTR)ppix - 0x1000);
				nextpix = ppix;
			}
			else {
				prevpix = (PVOID)((ULONG_PTR)ppix - 0x1000);
				nextpix = (PVOID)((ULONG_PTR)ppix + 0x1000);
			}
			kdxrender::get().pagevaild[pageidx] = (R3Mem::get().MmiGetPhysicalAddress(ppix) == 0 || R3Mem::get().MmiGetPhysicalAddress(prevpix) == 0 || R3Mem::get().MmiGetPhysicalAddress(nextpix) == 0) ? false : true;
			kdxrender::get().pagehit[pageidx] = 1;
		}


		if (kdxrender::get().pagevaild[pageidx]) {
			if (br)
			{
				auto prevPx = GetPixel(x, y);

				if (prevPx.RGBA[3])
					color = ColorBlend(prevPx, color);
			}
			Arr[(y * w) + x] = color.Get();
		}

	}


}

void ByteRender::plotQuadRationalBezierWidthSeg(int x0, int y0, int x1, int y1, int x2, int y2, float w, float th, FColor clr)
{
	int sx = x2 - x1, sy = y2 - y1;
	int dx = x0 - x2, dy = y0 - y2, xx = x0 - x1, yy = y0 - y1;
	float xy = xx * sy + yy * sx, cur = xx * sy - yy * sx, err, e2, ed;


	if (cur != 0.0 && w > 0.0) {
		if (sx * sx + sy * sy > xx * xx + yy * yy) {
			x2 = x0; x0 -= dx; y2 = y0; y0 -= dy; cur = -cur;
		}
		xx = 2.0 * (4.0 * w * sx * xx + dx * dx);
		yy = 2.0 * (4.0 * w * sy * yy + dy * dy);
		sx = x0 < x2 ? 1 : -1;
		sy = y0 < y2 ? 1 : -1;
		xy = -2.0 * sx * sy * (2.0 * w * xy + dx * dy);

		if (cur * sx * sy < 0) {
			xx = -xx; yy = -yy; cur = -cur; xy = -xy;
		}
		dx = 4.0 * w * (x1 - x0) * sy * cur + xx / 2.0;
		dy = 4.0 * w * (y0 - y1) * sx * cur + yy / 2.0;

		if (w < 0.5 && (dx + xx <= 0 || dy + yy >= 0)) {
			cur = (w + 1.0) / 2.0; w = sqrt(w); xy = 1.0 / (w + 1.0);
			sx = floorf((x0 + 2.0 * w * x1 + x2) * xy / 2.0 + 0.5);
			sy = floorf((y0 + 2.0 * w * y1 + y2) * xy / 2.0 + 0.5);
			dx = floorf((w * x1 + x0) * xy + 0.5); dy = floorf((y1 * w + y0) * xy + 0.5);
			plotQuadRationalBezierWidthSeg(x0, y0, dx, dy, sx, sy, cur, th, clr);
			dx = floorf((w * x1 + x2) * xy + 0.5); dy = floorf((y1 * w + y2) * xy + 0.5);
			return plotQuadRationalBezierWidthSeg(sx, sy, dx, dy, x2, y2, cur, th, clr);
		}
	fail:
		for (err = 0; dy + 2 * yy < 0 && dx + 2 * xx > 0; )
			if (dx + dy + xy < 0) {
				do {
					ed = -dy - 2 * dy * dx * dx / (4. * dy * dy + dx * dx);
					w = (th - 1) * ed;
					x1 = floorf((err - ed - w / 2) / dy);
					e2 = err - x1 * dy - w / 2;
					x1 = x0 - x1 * sx;
					SetPixel(x1, y0, clr, 255 * e2 / ed);
					for (e2 = -w - dy - e2; e2 - dy < ed; e2 -= dy)
						SetPixel(x1 += sx, y0, clr);
					SetPixel(x1 + sx, y0, clr, 255 * e2 / ed);
					if (y0 == y2) return;
					y0 += sy; dy += xy; err += dx; dx += xx;
					if (2 * err + dy > 0) {
						x0 += sx; dx += xy; err += dy; dy += yy;
					}
					if (x0 != x2 && (dx + 2 * xx <= 0 || dy + 2 * yy >= 0))
						if (abs(y2 - y0) > abs(x2 - x0)) goto fail;
						else break;
				} while (dx + dy + xy < 0);
				for (cur = err - dy - w / 2, y1 = y0; cur < ed; y1 += sy, cur += dx) {
					for (e2 = cur, x1 = x0; e2 - dy < ed; e2 -= dy)
						SetPixel(x1 -= sx, y1, clr);
					SetPixel(x1 - sx, y1, clr, 255 * e2 / ed);
				}
			}
			else {
				do {
					ed = dx + 2 * dx * dy * dy / (4. * dx * dx + dy * dy);
					w = (th - 1) * ed;
					y1 = floorf((err + ed + w / 2) / dx);
					e2 = y1 * dx - w / 2 - err;
					y1 = y0 - y1 * sy;
					SetPixel(x0, y1, clr, 255 * e2 / ed);
					for (e2 = dx - e2 - w; e2 + dx < ed; e2 += dx)
						SetPixel(x0, y1 += sy, clr);
					SetPixel(x0, y1 + sy, clr, 255 * e2 / ed);
					if (x0 == x2) return;
					x0 += sx; dx += xy; err += dy; dy += yy;
					if (2 * err + dx < 0) {
						y0 += sy; dy += xy; err += dx; dx += xx;
					}
					if (y0 != y2 && (dx + 2 * xx <= 0 || dy + 2 * yy >= 0))
						if (abs(y2 - y0) <= abs(x2 - x0)) goto fail;
						else break;
				} while (dx + dy + xy >= 0);
				for (cur = -err + dx - w / 2, x1 = x0; cur < ed; x1 += sx, cur -= dy) {
					for (e2 = cur, y1 = y0; e2 + dx < ed; e2 += dx)
						SetPixel(x1, y1 -= sy, clr);
					SetPixel(x1, y1 - sy, clr, 255 * e2 / ed);
				}
			}
	}
}

void ByteRender::plotEllipseRectWidth(int x0, int y0, int x1, int y1, float th, FColor clr)
{
	auto a = abs(x1 - x0), b = abs(y1 - y0);
	auto b1 = (int)b & 1;
	auto a2 = a - 2 * th, b2 = b - 2 * th;
	auto dx = 4 * (a - 1) * b * b, dy = 4 * (b1 - 1) * a * a;
	float i = a + b2, err = b1 * a * a, dx2, dy2, e2, ed;
	if ((th - 1) * (2 * b - th) > a * a) b2 = sqrt(a * (b - a) * i * a2) / (a - th);
	if ((th - 1) * (2 * a - th) > b * b) { a2 = sqrt(b * (a - b) * i * b2) / (b - th); th = (a - a2) / 2; }
	if (x0 > x1) { x0 = x1; x1 += a; }
	if (y0 > y1) y0 = y1;
	if (b2 <= 0) th = a;
	e2 = th - floorf(th); th = x0 + th - e2;
	dx2 = 4 * (a2 + 2 * e2 - 1) * b2 * b2; dy2 = 4 * (b1 - 1) * a2 * a2; e2 = dx2 * e2;
	y0 += ((int)b + 1) >> 1; y1 = y0 - b1;
	a = 8 * a * a; b1 = 8 * b * b; a2 = 8 * a2 * a2; b2 = 8 * b2 * b2;

	do {
		for (;;) {
			if (err < 0 || x0 > x1) { i = x0; break; }
			i = min(dx, dy); ed = max(dx, dy);
			if (y0 == y1 + 1 && 2 * err > dx && a > b1) ed = a / 4;
			else ed += 2 * ed * i * i / (4 * ed * ed + i * i + 1) + 1;
			i = 255 * err / ed;
			SetPixel(x0, y0, clr, i);
			SetPixel(x0, y1, clr, i);
			SetPixel(x1, y0, clr, i);
			SetPixel(x1, y1, clr, i);
			if (err + dy + a < dx) { i = x0 + 1; break; }
			x0++; x1--; err -= dx; dx -= b1;
		}

		for (; i < th && 2 * i <= x0 + x1; i++) {
			SetPixel(i, y0, clr);
			SetPixel(x0 + x1 - i, y0, clr);
			SetPixel(i, y1, clr);
			SetPixel(x0 + x1 - i, y1, clr);
		}

		while (e2 > 0 && x0 + x1 >= 2 * th) {
			i = min(dx2, dy2); ed = max(dx2, dy2);
			if (y0 == y1 + 1 && 2 * e2 > dx2 && a2 > b2) ed = a2 / 4;
			else  ed += 2 * ed * i * i / (4 * ed * ed + i * i);
			i = 255 - 255 * e2 / ed;
			SetPixel(th, y0, clr, i);
			SetPixel(x0 + x1 - th, y0, clr, i);
			SetPixel(th, y1, clr, i);
			SetPixel(x0 + x1 - th, y1, clr, i);
			if (e2 + dy2 + a2 < dx2) break;
			th++; e2 -= dx2; dx2 -= b2;
		}
		e2 += dy2 += a2;
		y0++; y1--; err += dy += a;
	} while (x0 < x1);

}

void ByteRender::plotLineWidth(int x0, int y0, int x1, int y1, FColor clr, float th)
{
	int dx = abs(x1 - x0), sx = x0 < x1 ? (float)1 : (float)-1;
	int dy = abs(y1 - y0), sy = y0 < y1 ? (float)1 : (float)-1;
	float err, e2 = sqrt(dx * dx + dy * dy);

	dx *= 255 / e2; dy *= 255 / e2; th = 255 * (th - 1);

	if (dx < dy) {
		x1 = (int)roundf((e2 + th / 2) / dy);
		err = x1 * dy - th / 2;
		for (x0 -= x1 * sx; ; y0 += sy) {
			SetPixel(x1 = x0, y0, clr, err);
			for (e2 = dy - err - th; e2 + dy < 255; e2 += dy)
				SetPixel(x1 += sx, y0, clr);
			SetPixel(x1 + sx, y0, clr, e2);
			if (y0 == y1) break;
			err += dx;
			if (err > 255) { err -= dy; x0 += sx; }
		}
	}
	else {
		y1 = (int)roundf((e2 + th / 2) / dx);
		err = y1 * dx - th / 2;
		for (y0 -= y1 * sy; ; x0 += sx) {
			SetPixel(x0, y1 = y0, clr, err);
			for (e2 = dx - err - th; e2 + dx < 255; e2 += dx)
				SetPixel(x0, y1 += sy, clr);
			SetPixel(x0, y1 + sy, clr, e2);
			if (x0 == x1) break;
			err += dy;
			if (err > 255) { err -= dx; y0 += sy; }
		}
	}
}

int ByteRender::DrawChar(Font* f, const Vector2& Start, wchar_t ch, const FColor& Color)
{
	CFontInfo* chfont = f->GetChar(ch);
	if (chfont) {
		int w = chfont->Width;
		int h = chfont->Height;
		int top = chfont->Top;
		int sz = (float)chfont->Size / 1.3f;
		unsigned char* pstroke = chfont->bitmap + chfont->bitmap_sz * 3;
		for (int i = 0; i < chfont->stroke_sz; i++) {
			unsigned char* pc = (unsigned char*)pstroke + i * 3;
			int x = pc[0];
			int y = pc[1];
			int a = pc[2];
			FColor col = PM_BLACK;
			col.RGBA[3] = a;
			SetPixel(Start.x + x - 1, Start.y + y - top + sz - 1, col, 1);
		}

		for (int i = 0; i < chfont->bitmap_sz; i++) {
			unsigned char* pc = (unsigned char*)chfont->bitmap + i * 3;
			int x = pc[0];
			int y = pc[1];
			int a = pc[2];
			FColor col = Color;
			col.RGBA[3] = a;
			SetPixel(Start.x + x, Start.y + y - top + sz, col, 1);
		}

		return chfont->Width + chfont->Left;
	}
	return 0;
}

void ByteRender::String(Font* f, const Vector2& Start, LPCWSTR str, const FColor& Color)
{
	int len = mywcslen(str);
	int xoff = 0;
	for (int i = 0; i < len; i++) {
		if (str[i] == (WCHAR)L' ') {
			xoff += f->GetChar(L'9')->Width;
			continue;
		}
		CFontInfo* chfont = f->GetChar(str[i]);
		if (chfont) {
			if (i != 0) {
				xoff += chfont->Left;
			}

			Vector2 pos = Start;
			pos.x += xoff;
			DrawChar(f, pos, str[i], Color);
			xoff += chfont->Width + 1;
		}
	}
}

void ByteRender::StringA(Font* f, const Vector2& Start, LPCSTR str, const FColor& Color)
{
	WCHAR wstr[50];
	kdxrender::get().DxUTF8ToUnicode(str, wstr, 49);
	String(f, Start, wstr, Color);
}

int ByteRender::StringWidth(Font* f, const wchar_t* str)
{
	int len = mywcslen(str);
	int xoff = 0;
	for (int i = 0; i < len; i++) {
		if (str[i] == ' ') {
			xoff += f->GetChar(L'M')->Width;
			continue;
		}
		CFontInfo* chfont = f->GetChar(str[i]);
		if (chfont) {
			if (i != 0) {
				xoff += chfont->Left;
			}
			xoff += chfont->Width + 1;
		}

	}
	return xoff;
}

int ByteRender::CharHeight(Font* f)
{
	auto fp = f->GetChar(L'M');
	if (fp)
		return fp->Height;
	return 0;
}
