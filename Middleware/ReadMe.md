# Middleware

| Folder | Content | Origin | Used by |
| --- | --- | --- | --- |
| `STSELib/` | STMicroelectronics Secure Element Library | Git submodule ([STSELib](https://github.com/STMicroelectronics/STSELib)) | All examples |
| `STM32_Cryptographic/` | STM32 Cryptographic library (CMOX) | Installed manually from [X-CUBE-CRYPTOLIB](https://www.st.com/en/embedded-software/x-cube-cryptolib.html), see [ReadMe](STM32_Cryptographic/ReadMe.md) | All examples except `03_TLS` |
| `mbedtls/` | Mbed TLS 3.6.8 (TLS 1.3 stack and cryptographic library) | Git submodule ([Mbed-TLS/mbedtls](https://github.com/Mbed-TLS/mbedtls), tag `v3.6.8`) | `03_TLS` |

## Mbed TLS

Mbed TLS is used by the [03_TLS](../Applications/Projects/03_TLS) example, as TLS stack and as host cryptographic library of STSELib.

- Initialize the submodule from the repository root :

```sh
git submodule update --init Middleware/mbedtls
```

- The nested `framework` submodule of Mbed TLS is only needed by the Mbed TLS tests and scripts. It is not needed to build the library.
- Only `mbedtls/library` is compiled. The STM32CubeIDE project of `03_TLS` excludes `mbedtls/3rdparty`, `mbedtls/framework`, `mbedtls/programs` and `mbedtls/tests`, and the other examples exclude the whole `mbedtls` folder.
- The configuration is given by the example (`mbedtls_conf.h`, selected with `MBEDTLS_CONFIG_FILE`).
- STSELib uses Mbed TLS through the mbedTLS cryptographic platform (`stse-crypto-platform`, `mbedTLS` branch). The CMOX examples need the `STM32_Cryptographic` branch : see [Cryptographic platform selection](../Applications/Projects/03_TLS/README.md#cryptographic-platform-selection).
