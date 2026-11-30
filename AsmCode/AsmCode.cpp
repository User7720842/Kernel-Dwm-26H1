#include "AsmCode.h"

inline int __insn_len_x86(void *insn, enum __bits bits) {
	int len = 0, twobytes = 0, has_modrm = 0;
	enum __bits operand_bits = __b32, addr_bits = bits;
	unsigned char *c = (unsigned char*)insn, modrm, opcode;


	while (*c == 0xf0 || *c == 0xf2 || *c == 0xf3 ||
	       *c == 0x2e || *c == 0x36 || *c == 0x3e || *c == 0x26 ||
	       (*c & 0xfc) == 0x64) {
		if (*c == 0x66)
			operand_bits = __b16;
		if (*c == 0x67)
			addr_bits = bits == __b32 ? __b16 : __b32;
		c++;
		len++;
	}

	if (bits == __b64 && (*c & 0xf0) == 0x40) {
		if (*c & REX_W)
			operand_bits = __b64;
		c++;
		len++;
	}


	if (*c == 0x0f) {
		twobytes = 1;
		c++;
		len++;
	} else if (*c == 0x9b &&
		   ( (c[1] == 0xd9 && (c[2] & Mod_M) != Mod_M && (c[2] & 0x30) == 0x30) ||
		     (c[1] == 0xdb && (c[2] == 0xe2 || c[2] == 0xe3)) ||
		     (c[1] == 0xdd && (c[2] & 0x30) == 0x30) ||
		     (c[1] == 0xdf && c[2] == 0xe0)
			   )) {
		c++;
		len++;
	}

	opcode = *c++;
	len++;


	if (!twobytes &&
	    ((opcode & 0xf4) == 0 || (opcode & 0xf4) == 0x10 ||
	     (opcode & 0xf4) == 0x20 || (opcode & 0xf4) == 0x30 ||
	     opcode == 0x62 || opcode == 0x63 || opcode == 0x69 || opcode == 0x6b ||
	     (opcode & 0xf0) == 0x80 || opcode == 0xc0 || opcode == 0xc1 ||
	     (opcode & 0xfc) == 0xc4 || (opcode & 0xfc) == 0xd0 ||
	     (opcode & 0xf8) == 0xd8 || opcode == 0xf6 || opcode == 0xf7 ||
	     opcode == 0xfe || opcode == 0xff))
		has_modrm = 1;


	if (twobytes) {
		if (!((opcode >= 0x05 && opcode <= 0x09) || opcode == 0x0b ||
		      opcode == 0x0e || (opcode & 0xf8) == 0x30 || opcode == 0x77 ||
		      (opcode & 0xf0) == 0x80 || (opcode >= 0xa0 && opcode <= 0xa2) ||
		      (opcode >= 0xa8 && opcode <= 0xaa) || (opcode & 0xf8) == 0xc8 ||
		      opcode == 0xb9))
			has_modrm = 1;

		if (opcode == 0x38 || opcode == 0x3a) {
			c++;
			len++;
		}

		if (opcode == 0x0f)
			len++;
	}

	if (has_modrm) {
		len++;
		modrm = *c++;
		if (addr_bits != __b16 && (modrm & (Mod_M | RM_M)) == 5)
			len += 4;
		if (addr_bits == __b16 && (modrm & (Mod_M | RM_M)) == 6)
			len += 2;
		if ((modrm & Mod_M) == 0x40)
			len += 1;
		if ((modrm & Mod_M) == 0x80)
			len += addr_bits == __b16 ? 2 : 4;

		if (addr_bits != __b16 && (modrm & Mod_M) != Mod_M && (modrm & RM_M) == 4) {
			len++;
			if ((modrm & Mod_M) == 0 && (*c & Base_M) == 5)
				len += 4;
			c++;
		}
	}

	if (!twobytes) {
		if (((opcode & 7) == 4 && (opcode & 0xf0) <= 0x30) ||
		    opcode == 0x6a || opcode == 0x6b || (opcode & 0xf0) == 0x70 ||
		    opcode == 0x80 || opcode == 0x82 || opcode == 0x83 ||
		    opcode == 0xa8 || (opcode & 0xf8) == 0xb0 || opcode == 0xc0 ||
		    opcode == 0xc1 || opcode == 0xc6 || opcode == 0xcd ||
		    opcode == 0xd4 || opcode == 0xd5 || (opcode & 0xf8) == 0xe0 ||
		    opcode == 0xeb || (opcode == 0xf6 && (modrm & 0x30) == 0))
			len += 1;

		if (opcode == 0xc2 || opcode == 0xca)
			len += 2;

		if (((opcode & 7) == 5 && (opcode & 0xf0) <= 0x30) ||
		    opcode == 0x68 || opcode == 0x69 || opcode == 0x81 ||
		    opcode == 0xa9 || opcode == 0xc7 || opcode == 0xe8 ||
		    opcode == 0xe9)
			len += operand_bits == __b16 ? 2 : 4;

		if ((opcode & 0xf8) == 0xb8 || (opcode == 0xf7 && (modrm & 0x30) == 0))
			len += operand_bits == __b16 ? 2 : operand_bits == __b32 ? 4 : 8;

		if ((opcode & 0xfc) == 0xa0)
			len += addr_bits == __b16 ? 2 : addr_bits == __b32 ? 4 : 8;

		if (opcode == 0xea || opcode == 0x9a)
			len += 2 + (operand_bits == __b16 ? 2 : 4);
		if (opcode == 0xc8)
			len += 3;
	} else {
		if ((opcode & 0xfc) == 0x70 || opcode == 0xa4 ||
		    opcode == 0xac || opcode == 0xba || opcode == 0xc2 ||
		    (opcode >= 0xc4 && opcode <= 0xc6))
			len += 1;

		if ((opcode & 0xf0) == 0x80)
			len += operand_bits == __b16 ? 2 : 4;

		if (opcode == 0x3a)
			len += 1;
	}

	if (len > MAX_INSN_LEN_x86)
		len = 1;

	return len;
}

int insn_len_x86_32(void *insn) {
	return __insn_len_x86(insn, __b32);
}

int insn_len_x86_64(void *insn) {
	return __insn_len_x86(insn, __b64);
}
