#pragma once

namespace Crypter
{
    template <class _Ty>
    struct remove_reference {
        using type = _Ty;
    };

    template <class _Ty>
    struct remove_reference<_Ty&> {
        using type = _Ty;
    };

    template <class _Ty>
    struct remove_reference<_Ty&&> {
        using type = _Ty;
    };

    template <class _Ty>
    using remove_reference_t = typename remove_reference<_Ty>::type;

    template <class _Ty>
    struct remove_const {
        using type = _Ty;
    };

    template <class _Ty>
    struct remove_const<const _Ty> {
        using type = _Ty;
    };

    template <class _Ty>
    using remove_const_t = typename remove_const<_Ty>::type;

    template<class _Ty>
    using clean_type = remove_const_t<remove_reference_t<_Ty>>;

    template <int _size, char _key1, char _key2, char _key3, typename T>
    class CCrypter
    {
    public:
        __forceinline constexpr CCrypter(T* data)
        {
            this->Crypt(data);
        }

        __forceinline T* _Encrypt()
        {
            if (!this->Encrypted())
                this->Crypt(_storage);

            return _storage;
        }

        __forceinline T* Decrypt()
        {
            if (this->Encrypted())
            {
                this->Crypt(_storage);
            }

            return _storage;
        }

        __forceinline bool Encrypted()
        {
            return _storage[_size - 1] != 0;
        }

        __forceinline void Clear()
        {
            for (int i = 0; i < _size; i++)
            {
                _storage[i] = 0;
            }
        }
    private:
        __forceinline constexpr void Crypt(T* data)
        {
            for (int i = 0; i < _size; i++)
            {
                _storage[i] = data[i] ^ (_key1 + i % (1 + _key2) % (2 + _key3));
            }
        }

        T _storage[_size]{};
    };
}

#define EncryptKey(str, key1, key2, key3) []() { \
			constexpr static auto crypted = Crypter::CCrypter \
				<sizeof(str) / sizeof(str[0]), key1, key2, key3, Crypter::clean_type<decltype(str[0])>>((Crypter::clean_type<decltype(str[0])>*)str); \
					return crypted; }()

#define Encrypt(str) str
