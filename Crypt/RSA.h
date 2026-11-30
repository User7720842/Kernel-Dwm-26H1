#pragma once
#include <ntifs.h>
#include <ntddk.h>

struct UINT128
{
    UINT64 hi;
    UINT64 lo;
};

struct RSAI_ENCRYPT_DATA
{
    UINT64 hi;
    UINT64 lo;
};

struct RSAI_PUBLIC
{
    UINT128 n;
    UINT128 e;
};

struct RSAI_PRIVATE
{
    UINT128 n;
    UINT128 d;

    UINT64 p;
    UINT64 q;
    UINT64 dp;
    UINT64 dq;
    UINT64 qinv;
};

struct SIGNED128
{
    int neg;
    UINT128 mag;
};

class RsaImport
{
public:
	static RsaImport& get()
	{
		static RsaImport Temp;
		return Temp;
	}

    virtual bool GenerateKeyPair(RSAI_PRIVATE* PrivateKeyOut, RSAI_PUBLIC* PublicKeyOut);

    virtual void PrintU128Hex(UINT128 x);

    virtual RSAI_ENCRYPT_DATA Encrypt64(UINT64 Data, const RSAI_PRIVATE& PrivateKey);

    virtual UINT64 Decrypt64(RSAI_ENCRYPT_DATA Data, const RSAI_PUBLIC& PublicKey);

    virtual void Test();

private:
    virtual UINT128 MakeU128(UINT64 hi, UINT64 lo);

    virtual UINT128 MakeU128U64(UINT64 x);

    virtual int U128IsZero(UINT128 a);

    virtual int U128Eq(UINT128 a, UINT128 b);

    virtual int U128Lt(UINT128 a, UINT128 b);

    virtual int U128Ge(UINT128 a, UINT128 b);

    virtual UINT128 U128Add(UINT128 a, UINT128 b);

    virtual UINT128 U128Sub(UINT128 a, UINT128 b);

    virtual UINT128 U128Shl1(UINT128 a);

    virtual int U128GetBit(UINT128 a, int bit);

    virtual UINT128 Mul64Wide(UINT64 a, UINT64 b);

    virtual UINT64 GcdU64(UINT64 a, UINT64 b);

    virtual UINT64 AddModU64(UINT64 a, UINT64 b, UINT64 mod);

    virtual  UINT64 MulModU64(UINT64 a, UINT64 b, UINT64 mod);

    virtual UINT64 PowModU64(UINT64 a, UINT64 e, UINT64 mod);

    virtual int IsPrimeU64(UINT64 n);

    virtual UINT64 RandomU64(void);

    virtual void SeedU64(UINT64 seed);

    virtual UINT64 GeneratePrime63Bit(void);

    virtual UINT128 U128DivMod(UINT128 a, UINT128 b, UINT128* rem_out);

    virtual UINT128 U128Mod(UINT128 a, UINT128 mod);

    virtual UINT128 U128Gcd(UINT128 a, UINT128 b);

    virtual SIGNED128 MakeS128(int neg, UINT128 mag);

    virtual SIGNED128 S128Neg(SIGNED128 a);

    virtual SIGNED128 S128Add(SIGNED128 a, SIGNED128 b);

    virtual SIGNED128 S128Sub(SIGNED128 a, SIGNED128 b);

    virtual SIGNED128 S128MulU128Small(SIGNED128 a, UINT128 b);

    virtual UINT128 U128ModInv(UINT128 a, UINT128 mod);

    virtual UINT128 U128ModAdd(UINT128 a, UINT128 b, UINT128 mod);

    virtual UINT128 U128ModMul(UINT128 a, UINT128 b, UINT128 mod);

    virtual UINT128 PowModU128(UINT128 base, UINT128 exp, UINT128 mod);

    virtual UINT64 ModInvPrimeU64(UINT64 a, UINT64 p);

    virtual int GenerateKeyPairInternal(RSAI_PRIVATE* pri, RSAI_PUBLIC* pub, UINT64 seed);
};






