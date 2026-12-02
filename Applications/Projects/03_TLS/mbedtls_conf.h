/******************************************************************************
 * \file	mbedtls_conf.h
 * \brief   mbedTLS configuration file of the STSAFE-A120 TLS example
 * \author  STMicroelectronics - CS application team
 *
 ******************************************************************************
 * \attention
 *
 * <h2><center>&copy; COPYRIGHT 2022 STMicroelectronics</center></h2>
 *
 * This software is licensed under terms that can be found in the LICENSE file in
 * the root directory of this software component.
 * If no LICENSE file comes with this software, it is provided AS-IS.
 *
 ******************************************************************************
 * \details Selected through MBEDTLS_CONFIG_FILE (project defined symbols).
 *          Minimal configuration for :
 *          - TLS 1.3 client and server (loopback test server), ephemeral (EC)DHE only
 *          - Cipher suite TLS_AES_128_GCM_SHA256, key exchange group secp256r1
 *          - Client authentication with ECDSA P-256 (signature by the STSAFE-A120)
 *          - Test server authentication with RSA-2048 (RSA-PSS)
 *          - STSELib cryptographic platform (stse-crypto-platform, mbedTLS branch)
 ******************************************************************************
 */

#ifndef MBEDTLS_CONF_H
#define MBEDTLS_CONF_H

/************************************************************
 *                SYSTEM SUPPORT (bare metal)
 ************************************************************/
#define MBEDTLS_PLATFORM_C
#define MBEDTLS_PLATFORM_MEMORY
#define MBEDTLS_MEMORY_BUFFER_ALLOC_C /* Static heap given by the application */
#define MBEDTLS_NO_PLATFORM_ENTROPY   /* No OS entropy source */
/* No MBEDTLS_HAVE_TIME / MBEDTLS_HAVE_TIME_DATE : no RTC, certificate validity dates are not checked */

/************************************************************
 *                RANDOM NUMBERS
 ************************************************************/
/* Random numbers are taken from the STSAFE-A120 through mbedtls_psa_external_get_random() (main.c).
 * No entropy module and no DRBG are compiled. */
#define MBEDTLS_PSA_CRYPTO_C
#define MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG

/************************************************************
 *                ASYMMETRIC CRYPTOGRAPHY
 ************************************************************/
#define MBEDTLS_BIGNUM_C
#define MBEDTLS_ECP_C
#define MBEDTLS_ECP_DP_SECP256R1_ENABLED
#define MBEDTLS_ECP_NIST_OPTIM
#define MBEDTLS_ECDH_C
#define MBEDTLS_ECDSA_C
/* ECDSA signature replaced by the STSAFE-A120 Generate Signature command (main.c).
 * MBEDTLS_ECDSA_DETERMINISTIC must stay disabled. */
#define MBEDTLS_ECDSA_SIGN_ALT
/* RSA : test server key (RSA-PSS signature in TLS 1.3) */
#define MBEDTLS_RSA_C
#define MBEDTLS_PKCS1_V21
#define MBEDTLS_X509_RSASSA_PSS_SUPPORT /* Needed by TLS 1.3 to verify RSA-PSS CertificateVerify */

/************************************************************
 *                SYMMETRIC CRYPTOGRAPHY / HASH
 ************************************************************/
#define MBEDTLS_AES_C
#define MBEDTLS_GCM_C
#define MBEDTLS_CIPHER_C
#define MBEDTLS_CIPHER_MODE_CBC /* STSAFE-A host session (C-ENC) */
#define MBEDTLS_CMAC_C          /* STSAFE-A host session (C-MAC / R-MAC) */
#define MBEDTLS_MD_C
#define MBEDTLS_SHA256_C
#define MBEDTLS_HKDF_C

/************************************************************
 *                CERTIFICATES
 ************************************************************/
#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C
#define MBEDTLS_OID_C
#define MBEDTLS_PK_C
#define MBEDTLS_PK_PARSE_C
#define MBEDTLS_X509_USE_C
#define MBEDTLS_X509_CRT_PARSE_C

/************************************************************
 *                TLS
 ************************************************************/
#define MBEDTLS_SSL_TLS_C
#define MBEDTLS_SSL_CLI_C
#define MBEDTLS_SSL_SRV_C /* Loopback test server */
#define MBEDTLS_SSL_PROTO_TLS1_3
#define MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_EPHEMERAL_ENABLED
#define MBEDTLS_SSL_KEEP_PEER_CERTIFICATE
#define MBEDTLS_SSL_SERVER_NAME_INDICATION

/* TLS record buffers (default 16 kB each) reduced for the STM32L452 RAM */
#define MBEDTLS_SSL_IN_CONTENT_LEN 4096
#define MBEDTLS_SSL_OUT_CONTENT_LEN 4096

#endif /* MBEDTLS_CONF_H */

/************************ (C) COPYRIGHT STMicroelectronics *****END OF FILE****/
