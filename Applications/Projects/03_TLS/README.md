
# STSAFE-A TLS 1.3 client (mbedTLS)

This project illustrates how to use the STSAFE-A Secure Element and STMicroelectronics Secure Element Library with [Mbed TLS](https://github.com/Mbed-TLS/mbedtls) to build a TLS 1.3 client authenticated by the STSAFE-A120.<br>
When loaded on the target MCU platform, the project runs a TLS 1.3 handshake with mutual authentication, then exchanges application data over the TLS session.<br>
The STSAFE-A120 holds the identity of the TLS client (device certificate and private key) and provides all the random numbers. The private key never leaves the STSAFE-A120.

The project is bare metal (no RTOS, no network stack) : the TLS server is a test server running on the same STM32, connected to the TLS client through an in-memory loopback link.

> [!IMPORTANT]
> This example uses **mbedTLS** as host cryptographic library, instead of the STM32 Cryptographic library (CMOX) used by the other examples.
> The `stse-crypto-platform` submodule must point to the **mbedTLS** cryptographic platform. See [Cryptographic platform selection](#cryptographic-platform-selection).

| TLS operation | Done by |
| --- | --- |
| Random numbers (ClientHello random, ECDHE ephemeral keys, blinding) | STSAFE-A120 (Generate Random, response encrypted by the host session) |
| Client CertificateVerify signature (ECDSA NIST P-256) | STSAFE-A120 (Generate Signature, private key slot 0, command authenticated by the host session) |
| Client certificate | STSAFE-A120 (device certificate, zone 0) |
| ECDHE key exchange (secp256r1), TLS 1.3 key schedule (HKDF), record protection (AES-128-GCM) | STM32 (mbedTLS) |
| Server certificate chain and CertificateVerify verification | STM32 (mbedTLS), test root CA stored in the STM32 |
| Host session (C-MAC, R-MAC, command and response encryption) | STM32 (mbedTLS through the STSELib cryptographic platform) |

The STM32 RNG is not used by mbedTLS : every random number comes from the STSAFE-A120 through the PSA Crypto external random source (`MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG`).
`stse_init()` still starts the STM32 RNG through the host platform (`stse_platform_generate_random_init()`), as in every example of the SDK. Nothing in this example uses it.

```mermaid
sequenceDiagram
    box STM32
    participant CLI as TLS client <br> (mbedTLS)
    participant SRV as TLS test server <br> (mbedTLS)
    end
    box Secure element
    participant STSE as STSAFE-A120
    end
    activate CLI
    note over CLI : Check Generate Random and <br> Generate Signature protection <br> if not configured, display warning message
    CLI ->>+ STSE : Open host session (host keys)
    CLI ->>+ STSE : Read device certificate (zone 0)
    STSE -->>- CLI : Device certificate
    CLI ->>+ STSE : Generate Random
    STSE -->>- CLI : Random (encrypted response)
    note over CLI : Generate ECDHE key pair
    CLI ->> SRV : ClientHello (random, ECDHE public key)
    SRV ->> CLI : ServerHello, EncryptedExtensions, CertificateRequest, <br> Certificate, CertificateVerify, Finished
    note over CLI : Verify server certificate with the test root CA <br> Verify server CertificateVerify <br> Derive TLS 1.3 keys
    CLI ->>+ STSE : Generate Signature (slot 0, transcript hash)
    STSE -->>- CLI : ECDSA signature
    CLI ->> SRV : Certificate (device certificate), CertificateVerify, Finished
    note over SRV : Verify client certificate with the ST CA <br> Verify client CertificateVerify
    CLI ->> SRV : Application data (AES-128-GCM)
    SRV ->> CLI : Application data (AES-128-GCM)
    CLI ->>+ STSE : Close host session
    deactivate CLI
```

The example applicative flowchart is illustrated below :

```mermaid
flowchart TD
    A["MAIN"] --> B["Initialize Apps terminal \n(baudrate = 115200)"]
    B --> C["Print example title and instructions"]
    C --> D["Initialize STSE Handler"]
    D --> E["Get Generate Random and Generate Signature perso info"]
    E --> F["Print warning message in case of commands not protected by the host session"]
    F --> G["Open host session"]
    G --> H["Read device certificate (zone 0)"]
    H --> I["Initialize mbedTLS \n(static heap, PSA Crypto with STSAFE-A120 random)"]
    I --> J["Configure TLS client \n(device certificate, STSAFE-A120 key, test root CA)"]
    J --> K["Configure TLS test server \n(test certificate and key, ST CA)"]
    K --> L["TLS 1.3 handshake over the loopback link"]
    L --> M["Exchange application data"]
    M --> N["Close TLS session and host session"]
    N --> O[endless loop]
```

STSELib API & services used in the example are the following :

- stse_set_default_handler_value
- stse_init
- stsafea_perso_info_get_cmd_AC
- stsafea_perso_info_get_rsp_encrypt_flag
- stsafea_session_clear_context
- stsafea_open_host_session
- stse_get_device_certificate_size
- stse_get_device_certificate
- stse_generate_random
- stse_ecc_generate_signature
- stsafea_close_host_session

## How the STSAFE-A120 is connected to mbedTLS

Two hooks in `main.c` connect mbedTLS to the STSAFE-A120. Neither needs a change in the mbedTLS sources.

- **Random numbers** : `mbedtls_psa_external_get_random()` (`MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG`) calls `stse_generate_random()`. No entropy module and no DRBG are compiled. The TLS layer random callback (`mbedtls_ssl_conf_rng`) uses `psa_generate_random()`.
- **Signature** : `mbedtls_ecdsa_sign()` (`MBEDTLS_ECDSA_SIGN_ALT`) calls `stse_ecc_generate_signature()` on private key slot 0.
  mbedTLS needs a private key object next to the client certificate : the example gives it the public key of the device certificate and a placeholder private scalar (`TLS_STSAFE_KEY_PLACEHOLDER`).
  Only signatures with this placeholder key are sent to the STSAFE-A120. Any other ECDSA signature returns `MBEDTLS_ERR_ECP_FEATURE_UNAVAILABLE`.

> [!NOTE]
> `MBEDTLS_ECDSA_SIGN_ALT` replaces every ECDSA signature of mbedTLS. This is why the loopback test server uses an RSA-2048 key (RSA-PSS signature in TLS 1.3).
> A TLS client talking to a real server does not need RSA, the TLS server, or the test server credentials (see [Connecting to a real TLS server](#connecting-to-a-real-tls-server)).

The mbedTLS configuration is in `mbedtls_conf.h`, selected with the project symbol `MBEDTLS_CONFIG_FILE="mbedtls_conf.h"` :

- TLS 1.3 only, ephemeral (EC)DHE key exchange, cipher suite `TLS_AES_128_GCM_SHA256`, group `secp256r1`
- Signature algorithms : `ecdsa_secp256r1_sha256` (client), `rsa_pss_rsae_sha256` (test server)
- Static heap (`MBEDTLS_MEMORY_BUFFER_ALLOC_C`, 64 kB in `main.c`) and 4 kB TLS record buffers (`MBEDTLS_SSL_IN_CONTENT_LEN`, `MBEDTLS_SSL_OUT_CONTENT_LEN`)
- AES-CBC and AES-CMAC for the STSAFE-A host session (STSELib cryptographic platform)

## Hardware and Software Prerequisites

- [NUCLEO-L452RE - STM32L452RE evaluation board](https://www.st.com/en/evaluation-tools/nucleo-l452re.html)

- [X-NUCLEO-ESE01A1 - STSAFE-A120 Secure element expansion board](https://www.st.com/en/ecosystems/x-nucleo-ese01a1.html)

- [STM32CubeIDE - Integrated Development Environment for STM32](https://www.st.com/en/development-tools/stm32cubeide.html)

- Serial terminal PC software (i.e. Teraterm)

- Mbed TLS 3.6.8 : `Middleware/mbedtls` Git submodule (the X-CUBE-CRYPTOLIB package is not needed for this example)

- STSAFE-A120 configuration :
  - Host keys provisioned with the [02_Host_key_provisioning](../02_Host_key_provisioning) example (same host keys as in `main.c`)
  - Generate Random and Generate Signature commands protected by the host session (see below)

### STSAFE-A120 command protection

For the TLS random numbers and the device key to be protected on the I2C bus, the STSAFE-A120 personalization must set :

| Command | Opcode | Access condition | Encryption |
| --- | --- | --- | --- |
| Generate Random | `0x02` | Free | Response (`ENCRYPT_RSP`) : random numbers and ECDHE private keys do not cross the I2C bus in clear |
| Generate Signature | `0x16` | Host (`AC_HOST_CMAC`) : only the host that owns the host keys can use the device private key | None |

These settings are done with the [02_Command_AC_provisioning](../02_Command_AC_provisioning) example, by editing its `command_AC_table` and `command_encryption_table` before running it.
In that example, opcode `0x02` is labelled `Reset` : it is the Generate Random command (`STSAFEA_CMD_GENERATE_RANDOM`).

If the STSAFE-A120 is not configured this way, the example still runs and displays a warning message.

> [!CAUTION]
> Command access conditions are part of the STSAFE-A120 personalization. Read the STSAFE-A120 documentation before changing them on a device.

## Cryptographic platform selection

STSELib uses the host cryptographic library through the `stse-crypto-platform` submodule. Two implementations exist, on two branches of the same repository :

| Branch | Host cryptographic library | Used by |
| --- | --- | --- |
| `mbedTLS` | Mbed TLS 3.6 (`Middleware/mbedtls` submodule) | `03_TLS` |
| `STM32_Cryptographic` | STM32 Cryptographic library (CMOX, `Middleware/STM32_Cryptographic`) | All other examples |

On this branch of the SDK, the `stse-crypto-platform` submodule records the **mbedTLS** platform. Only one platform can be checked out at a time.

**Build this example** (from the repository root) :

```sh
git submodule update --init stse-crypto-platform Middleware/mbedtls Middleware/STSELib stse-host-platform
```

This checks out the recorded commits : mbedTLS cryptographic platform and Mbed TLS 3.6.8. The `framework` submodule of Mbed TLS is not needed to build the library.

**Build the other examples (CMOX)** : switch the cryptographic platform to the `STM32_Cryptographic` branch, and install CMOX as described in the main [ReadMe](../../../ReadMe.md) :

```sh
git -C stse-crypto-platform fetch origin
git -C stse-crypto-platform checkout STM32_Cryptographic
```

**Come back to this example** :

```sh
git submodule update stse-crypto-platform
```

> [!NOTE]
> - After a switch, refresh the STM32CubeIDE project (**F5**) and rebuild it (**Project > Clean**).
> - `git status` shows `stse-crypto-platform` as modified while the `STM32_Cryptographic` branch is checked out. Do not commit this change.
> - The other examples exclude `Middleware/mbedtls` from their build. This example excludes `Middleware/STM32_Cryptographic` and the non-library folders of Mbed TLS (`3rdparty`, `framework`, `programs`, `tests`).

## Test credentials

`tls_test_credentials.h` contains :

| Data | Use |
| --- | --- |
| `stsafe_a_prod_ca_01_der` | ST CA certificate (same as [01_Device_authentication](../01_Device_authentication)) : trust anchor of the test server, to verify the STSAFE-A120 device certificate |
| `test_root_ca_der` | Test root CA (ECDSA P-256) : trust anchor of the TLS client, stored in the STM32 |
| `test_server_crt_der` | Test server certificate (RSA-2048, `CN=tls-server.stsafe-a-sdk.test`), signed by the test root CA |
| `test_server_key_der` | Test server private key (PKCS#8) |

> [!WARNING]
> The test root CA and the test server key are public test material. They must never be used in a product.

They were generated with OpenSSL :

```sh
# Test root CA : ECDSA P-256, self-signed
openssl ecparam -name prime256v1 -genkey -noout -out test_root_ca.key
openssl req -new -x509 -sha256 -key test_root_ca.key -days 10950 -set_serial 1 \
  -subj "/O=STSAFE-A SDK/CN=STSAFE-A SDK TLS Test Root CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out test_root_ca.crt
# Test server : RSA-2048, signed by the test root CA
openssl genrsa -out test_server.key 2048
openssl req -new -key test_server.key -subj "/O=STSAFE-A SDK/CN=tls-server.stsafe-a-sdk.test" -out test_server.csr
printf "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:tls-server.stsafe-a-sdk.test\n" > test_server.ext
openssl x509 -req -sha256 -in test_server.csr -CA test_root_ca.crt -CAkey test_root_ca.key -set_serial 2 -days 10950 \
  -extfile test_server.ext -out test_server.crt
# DER files converted to C arrays in tls_test_credentials.h
openssl x509 -in test_root_ca.crt -outform DER -out test_root_ca.der
openssl x509 -in test_server.crt -outform DER -out test_server.der
openssl pkey -in test_server.key -outform DER -out test_server_key.der
```

The board has no real-time clock set : `MBEDTLS_HAVE_TIME_DATE` is disabled and certificate validity dates are not checked.

## Connecting to a real TLS server

To use the STSAFE-A120 TLS client with a remote server :

1. Replace `tls_pipe_send()` / `tls_pipe_recv()` by the send / receive functions of the network interface (Ethernet, Wi-Fi or cellular module), in `mbedtls_ssl_set_bio()`.
2. Remove the test server : server context and configuration, `MBEDTLS_SSL_SRV_C`, and if the server does not use RSA, `MBEDTLS_RSA_C`, `MBEDTLS_PKCS1_V21` and `MBEDTLS_X509_RSASSA_PSS_SUPPORT`. Adjust `tls_sig_algs` to the server key.
3. Replace `test_root_ca_der` by the root CA of the server, and `TLS_TEST_SERVER_NAME` by the server host name.
4. Register the ST CA certificate (or the CA of your own device certificates) as trust anchor for client certificates on the server.
5. Enable `MBEDTLS_HAVE_TIME` and `MBEDTLS_HAVE_TIME_DATE` with a time source, to check the certificate validity dates.

## Memory footprint

Measured with GNU Arm Embedded Toolchain 14.2 (STM32CubeIDE project settings, newlib-nano) :

| Configuration | Flash | Static RAM |
| --- | --- | --- |
| Release (`-Os`) | 108 kB | 97 kB (includes the 64 kB mbedTLS heap and 8 kB loopback buffers) |
| Debug (`-O0`) | 227 kB | 97 kB |

The mbedTLS heap peak measured during the handshake is about 42 kB (client and test server together).

## Getting started with the project

- Connect the [X-NUCLEO-ESE01A1](https://www.st.com/en/ecosystems/x-nucleo-ese01a1.html) expansion board on the top of the [NUCLEO-L452RE](https://www.st.com/en/evaluation-tools/nucleo-l452re.html) evaluation board.

- Connect the board to the development computer and Open and configure a terminal software as follow (i.e. Teraterm) : 115200 bauds, 8 bits, no parity, 1 stop bit.

- Check that the `stse-crypto-platform` submodule is on the mbedTLS platform (see [Cryptographic platform selection](#cryptographic-platform-selection)).

- Open the STM32CubeIDE projects located in Application/STM32CubeIDE

- Build the project by clicking the “**Build the active configurations of selected projects\ **” button and verify that no error is reported by the GCC compiler/Linker.

- Launch a debug session then wait the debugger to stop on the first main routine instruction and press Start button to execute the main routine.

> [!NOTE]
> - Power configuation Jumper must be set to 3V3-VCC.
> - The COM port can differ from board to board. Please refer to windows device manager.

<b>Result</b> :

This project reports execution log through the on-board STLINK CDC bridge.
These logs can be analyzed on development computer using a serial terminal application (i.e.: Teraterm).
As example below.

<pre>
----------------------------------------------------------------------------------------------------------------
-                                    STSAFE-A120 TLS 1.3 example (mbedTLS)                                     -
----------------------------------------------------------------------------------------------------------------
- This example illustrates a TLS 1.3 client using the STSAFE-A120 for its identity (device certificate and     -
- private key) and its random numbers. The TLS server is a test server running on the same STM32.              -
----------------------------------------------------------------------------------------------------------------
 - Initialize target STSAFE-A120
 - Host session opened
 - Device certificate read from zone 0 (&lt;size&gt; bytes)
 - TLS client configured
	 - Client certificate (STSAFE-A120) : &lt;device certificate subject&gt;
	 - Client trust anchor : O=STSAFE-A SDK, CN=STSAFE-A SDK TLS Test Root CA
 - TLS test server configured
	 - Server certificate : O=STSAFE-A SDK, CN=tls-server.stsafe-a-sdk.test
	 - Server trust anchor : &lt;ST CA subject&gt;

 - TLS handshake :
	 - Handshake : Successful
	 - Protocol : TLSv1.3
	 - Cipher suite : TLS1-3-AES-128-GCM-SHA256
	 - Server authenticated by the client : O=STSAFE-A SDK, CN=tls-server.stsafe-a-sdk.test
	 - Client authenticated by the server : &lt;device certificate subject&gt;
	 - STSAFE-A120 signatures : 1
	 - STSAFE-A120 random : 600 bytes in 13 command(s)

 - Application data :
	 - Server received : "Hello from the STSAFE-A120 TLS client"
	 - Client received : "Hello from the TLS test server"

 ## TLS 1.3 example : Successful
</pre>

In this loopback example, the test server uses the same random source as the client : the random count includes the random numbers of both sides.

## Troubleshooting

| Error | Cause |
| --- | --- |
| `stse_open_host_session ERROR` / `Host keys not populated` | Host keys not provisioned : run [02_Host_key_provisioning](../02_Host_key_provisioning) |
| `stse_ecc_generate_signature ERROR` | Generate Signature access condition not met (host session not opened or wrong host keys) |
| `server mbedtls_ssl_handshake ERROR : -0x2700`, server verify flags `0x00000008` | Device certificate not issued by the ST CA of `tls_test_credentials.h`, or mbedTLS heap too small (`TLS_HEAP_SIZE`) |
| `client mbedtls_ssl_handshake ERROR : -0x2700`, client verify flags not null | Server certificate not issued by the test root CA, or host name different from `TLS_TEST_SERVER_NAME` |
| Build error in `stse-crypto-platform` (CMOX headers not found) | Cryptographic platform on the `STM32_Cryptographic` branch : see [Cryptographic platform selection](#cryptographic-platform-selection) |
