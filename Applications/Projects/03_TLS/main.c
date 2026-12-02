/**
 ******************************************************************************
 * @file    main.c
 * @author  CS application team
 * @brief   STSAFE-A120 TLS 1.3 example (mbedTLS)
 ******************************************************************************
 *           			COPYRIGHT 2022 STMicroelectronics
 *
 * This software is licensed under terms that can be found in the LICENSE file in
 * the root directory of this software component.
 * If no LICENSE file comes with this software, it is provided AS-IS.
 *
 ******************************************************************************
 */

/* Includes ------------------------------------------------------------------*/

#include "Apps_utils.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/error.h"
#include "mbedtls/memory_buffer_alloc.h"
#include "mbedtls/pk.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"
#include "psa/crypto.h"
#include "tls_test_credentials.h"

/* Defines -------------------------------------------------------------------*/

#define STSAFE_CERTIFICATE_ZONE_0 0U      /* Device certificate zone */
#define STSAFE_DEVICE_PRIVATE_KEY_SLOT 0U /* Device private key slot (NIST P-256) */
#define STSAFE_CERTIFICATE_MAX_SIZE 1024U
#define STSAFE_RANDOM_MAX_CHUNK 0xFFFFU

/* Value of the placeholder private key given to mbedTLS for the TLS client.
 * The real private key never leaves the STSAFE-A120 slot 0 : mbedtls_ecdsa_sign()
 * below redirects every signature made with this placeholder to the STSAFE-A120. */
#define TLS_STSAFE_KEY_PLACEHOLDER 1

#define TLS_HEAP_SIZE (64U * 1024U)  /* mbedTLS static heap (client + server contexts, ~42 kB peak measured) */
#define TLS_PIPE_SIZE 4096U          /* Loopback buffer size, per direction */
#define TLS_HANDSHAKE_MAX_ROUNDS 50U /* Loopback handshake guard */

#define ENCRYPT_NO 0x00

/* Host keys provisioned by 02_Host_key_provisioning example */
const stsafea_aes_128_host_keys_t host_keys = {

    .host_mac_key = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                     0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF},

    .host_cipher_key = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
                        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF}};

/* Private types -------------------------------------------------------------*/

/* One direction of the in-memory link between the TLS client and the test server */
typedef struct {
    uint8_t data[TLS_PIPE_SIZE];
    size_t length;
} tls_pipe_t;

/* Transport context given to mbedTLS (mbedtls_ssl_set_bio) */
typedef struct {
    tls_pipe_t *pRx;
    tls_pipe_t *pTx;
} tls_link_t;

/* Private variables ---------------------------------------------------------*/

static stse_Handler_t stse_handler;
static stse_session_t host_session_handler;

static uint8_t tls_heap[TLS_HEAP_SIZE];

static tls_pipe_t client_to_server_pipe;
static tls_pipe_t server_to_client_pipe;
static tls_link_t client_link = {&server_to_client_pipe, &client_to_server_pipe};
static tls_link_t server_link = {&client_to_server_pipe, &server_to_client_pipe};

static uint32_t stsafe_random_command_count = 0;
static uint32_t stsafe_random_byte_count = 0;
static uint32_t stsafe_signature_count = 0;

/* TLS 1.3 signature algorithms : ECDSA P-256 for the client (STSAFE-A120 key), RSA-PSS for the test server */
static const uint16_t tls_sig_algs[] = {
    MBEDTLS_TLS1_3_SIG_ECDSA_SECP256R1_SHA256,
    MBEDTLS_TLS1_3_SIG_RSA_PSS_RSAE_SHA256,
    MBEDTLS_TLS1_3_SIG_NONE};

/* TLS 1.3 key exchange group */
static const uint16_t tls_groups[] = {
    MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1,
    MBEDTLS_SSL_IANA_TLS_GROUP_NONE};

/* TLS 1.3 cipher suite */
static const int tls_ciphersuites[] = {
    MBEDTLS_TLS1_3_AES_128_GCM_SHA256,
    0};

/* STSAFE-A120 hooks for mbedTLS ---------------------------------------------*/

/**
 * @brief  Get random bytes from the STSAFE-A120 (Generate Random command)
 * @note   The response is encrypted by the host session when the STSAFE-A120
 *         personalization sets the response encryption flag of Generate Random.
 */
static int stsafe_get_random(uint8_t *pBuffer, size_t length) {
    stse_ReturnCode_t stse_ret;
    PLAT_UI16 chunk;

    while (length > 0U) {
        chunk = (length > STSAFE_RANDOM_MAX_CHUNK) ? STSAFE_RANDOM_MAX_CHUNK : (PLAT_UI16)length;
        stse_ret = stse_generate_random(&stse_handler, pBuffer, chunk);
        if (stse_ret != STSE_OK) {
            printf(PRINT_RED "\n\r ## stse_generate_random ERROR : 0x%04X" PRINT_RESET, stse_ret);
            return -1;
        }
        stsafe_random_command_count++;
        stsafe_random_byte_count += chunk;
        pBuffer += chunk;
        length -= chunk;
    }

    return 0;
}

/**
 * @brief  PSA Crypto random source (MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG)
 * @details Every random number used by mbedTLS (ClientHello random, ECDHE
 *          ephemeral keys, blinding) comes from the STSAFE-A120.
 *          The STM32 RNG is not used by mbedTLS.
 */
psa_status_t mbedtls_psa_external_get_random(mbedtls_psa_external_random_context_t *context,
                                             uint8_t *output, size_t output_size, size_t *output_length) {
    (void)context;

    if (stsafe_get_random(output, output_size) != 0) {
        *output_length = 0;
        return PSA_ERROR_HARDWARE_FAILURE;
    }

    *output_length = output_size;
    return PSA_SUCCESS;
}

/**
 * @brief  Random callback of the TLS layer (mbedtls_ssl_conf_rng), routed to PSA Crypto (STSAFE-A120)
 */
static int tls_rng(void *p_rng, unsigned char *output, size_t output_len) {
    (void)p_rng;

    return (psa_generate_random(output, output_len) == PSA_SUCCESS) ? 0 : MBEDTLS_ERR_SSL_INTERNAL_ERROR;
}

/**
 * @brief  ECDSA signature (MBEDTLS_ECDSA_SIGN_ALT) made by the STSAFE-A120
 * @details Called by mbedTLS for the TLS 1.3 CertificateVerify message of the client.
 *          The digest computed by mbedTLS is signed with the private key of the
 *          STSAFE-A120 slot 0 (Generate Signature command). Only the placeholder
 *          key of the TLS client is accepted.
 */
int mbedtls_ecdsa_sign(mbedtls_ecp_group *grp, mbedtls_mpi *r, mbedtls_mpi *s,
                       const mbedtls_mpi *d, const unsigned char *buf, size_t blen,
                       int (*f_rng)(void *, unsigned char *, size_t), void *p_rng) {
    stse_ReturnCode_t stse_ret;
    PLAT_UI8 signature[STSE_NIST_P_256_PRIVATE_KEY_SIZE * 2U];
    int ret;

    (void)f_rng;
    (void)p_rng;

    if ((grp->id != MBEDTLS_ECP_DP_SECP256R1) ||
        (mbedtls_mpi_cmp_int(d, TLS_STSAFE_KEY_PLACEHOLDER) != 0) ||
        (blen != STSE_NIST_P_256_PRIVATE_KEY_SIZE)) {
        return MBEDTLS_ERR_ECP_FEATURE_UNAVAILABLE;
    }

    stse_ret = stse_ecc_generate_signature(&stse_handler,
                                           STSAFE_DEVICE_PRIVATE_KEY_SLOT,
                                           STSE_ECC_KT_NIST_P_256,
                                           buf,
                                           (PLAT_UI16)blen,
                                           signature);
    if (stse_ret != STSE_OK) {
        printf(PRINT_RED "\n\r ## stse_ecc_generate_signature ERROR : 0x%04X" PRINT_RESET, stse_ret);
        return MBEDTLS_ERR_PLATFORM_HW_ACCEL_FAILED;
    }
    stsafe_signature_count++;

    /* - STSAFE-A120 signature is R|S */
    ret = mbedtls_mpi_read_binary(r, signature, STSE_NIST_P_256_PRIVATE_KEY_SIZE);
    if (ret == 0) {
        ret = mbedtls_mpi_read_binary(s, &signature[STSE_NIST_P_256_PRIVATE_KEY_SIZE], STSE_NIST_P_256_PRIVATE_KEY_SIZE);
    }

    return ret;
}

/* Loopback transport --------------------------------------------------------*/

static int tls_pipe_send(void *ctx, const unsigned char *buf, size_t len) {
    tls_pipe_t *pPipe = ((tls_link_t *)ctx)->pTx;
    size_t room = TLS_PIPE_SIZE - pPipe->length;

    if (room == 0U) {
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    }
    if (len > room) {
        len = room;
    }
    memcpy(&pPipe->data[pPipe->length], buf, len);
    pPipe->length += len;

    return (int)len;
}

static int tls_pipe_recv(void *ctx, unsigned char *buf, size_t len) {
    tls_pipe_t *pPipe = ((tls_link_t *)ctx)->pRx;

    if (pPipe->length == 0U) {
        return MBEDTLS_ERR_SSL_WANT_READ;
    }
    if (len > pPipe->length) {
        len = pPipe->length;
    }
    memcpy(buf, pPipe->data, len);
    memmove(pPipe->data, &pPipe->data[len], pPipe->length - len);
    pPipe->length -= len;

    return (int)len;
}

/* Example helpers -----------------------------------------------------------*/

static void tls_print_error(const char *pFunction, int ret) {
    printf(PRINT_RED "\n\r ## %s ERROR : -0x%04X\n\r" PRINT_RESET, pFunction, (unsigned int)-ret);
}

static void tls_print_certificate_name(const char *pLabel, const mbedtls_x509_crt *pCertificate) {
    char name[128];

    if ((pCertificate != NULL) && (mbedtls_x509_dn_gets(name, sizeof(name), &pCertificate->subject) > 0)) {
        printf("\n\r\t - %s : %s", pLabel, name);
    }
}

/**
 * @brief  Build the mbedTLS private key context of the TLS client
 * @details mbedTLS needs a private key object next to the client certificate.
 *          It gets the public key of the STSAFE-A120 device certificate and the
 *          placeholder scalar TLS_STSAFE_KEY_PLACEHOLDER : the signature itself
 *          is made by the STSAFE-A120 (see mbedtls_ecdsa_sign above).
 */
static int tls_setup_stsafe_key(mbedtls_pk_context *pKey, const mbedtls_x509_crt *pDevice_certificate) {
    uint8_t placeholder[STSE_NIST_P_256_PRIVATE_KEY_SIZE] = {0};
    mbedtls_ecp_keypair *pKeypair;
    int ret;

    if (mbedtls_pk_get_type(&pDevice_certificate->pk) != MBEDTLS_PK_ECKEY ||
        mbedtls_pk_ec(pDevice_certificate->pk)->MBEDTLS_PRIVATE(grp).id != MBEDTLS_ECP_DP_SECP256R1) {
        return MBEDTLS_ERR_PK_TYPE_MISMATCH;
    }

    placeholder[sizeof(placeholder) - 1U] = TLS_STSAFE_KEY_PLACEHOLDER;

    ret = mbedtls_pk_setup(pKey, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY));
    if (ret != 0) {
        return ret;
    }
    pKeypair = mbedtls_pk_ec(*pKey);

    ret = mbedtls_ecp_read_key(MBEDTLS_ECP_DP_SECP256R1, pKeypair, placeholder, sizeof(placeholder));
    if (ret == 0) {
        ret = mbedtls_ecp_copy(&pKeypair->MBEDTLS_PRIVATE(Q), &mbedtls_pk_ec(pDevice_certificate->pk)->MBEDTLS_PRIVATE(Q));
    }

    return ret;
}

/**
 * @brief  Common TLS 1.3 settings of the client and of the test server
 */
static int tls_configure(mbedtls_ssl_config *pConf, int endpoint) {
    int ret;

    ret = mbedtls_ssl_config_defaults(pConf, endpoint, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret != 0) {
        return ret;
    }
    mbedtls_ssl_conf_min_tls_version(pConf, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_max_tls_version(pConf, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_rng(pConf, tls_rng, NULL);
    mbedtls_ssl_conf_ciphersuites(pConf, tls_ciphersuites);
    mbedtls_ssl_conf_groups(pConf, tls_groups);
    mbedtls_ssl_conf_sig_algs(pConf, tls_sig_algs);
    mbedtls_ssl_conf_authmode(pConf, MBEDTLS_SSL_VERIFY_REQUIRED);

    return 0;
}

/**
 * @brief  Run the TLS handshake between the client and the test server over the loopback link
 */
static int tls_loopback_handshake(mbedtls_ssl_context *pClient, mbedtls_ssl_context *pServer) {
    int client_ret = MBEDTLS_ERR_SSL_WANT_READ;
    int server_ret = MBEDTLS_ERR_SSL_WANT_READ;
    uint32_t round;

    for (round = 0; round < TLS_HANDSHAKE_MAX_ROUNDS; round++) {
        if (client_ret != 0) {
            client_ret = mbedtls_ssl_handshake(pClient);
            if ((client_ret != 0) && (client_ret != MBEDTLS_ERR_SSL_WANT_READ) && (client_ret != MBEDTLS_ERR_SSL_WANT_WRITE)) {
                tls_print_error("client mbedtls_ssl_handshake", client_ret);
                return client_ret;
            }
        }
        if (server_ret != 0) {
            server_ret = mbedtls_ssl_handshake(pServer);
            if ((server_ret != 0) && (server_ret != MBEDTLS_ERR_SSL_WANT_READ) && (server_ret != MBEDTLS_ERR_SSL_WANT_WRITE)) {
                tls_print_error("server mbedtls_ssl_handshake", server_ret);
                return server_ret;
            }
        }
        if ((client_ret == 0) && (server_ret == 0)) {
            return 0;
        }
    }

    return MBEDTLS_ERR_SSL_TIMEOUT;
}

/**
 * @brief  Send a message on one TLS endpoint and read it on the other one
 */
static int tls_loopback_exchange(mbedtls_ssl_context *pSender, mbedtls_ssl_context *pReceiver,
                                 const char *pMessage, char *pReceived, size_t received_size) {
    size_t length = strlen(pMessage);
    int ret;

    ret = mbedtls_ssl_write(pSender, (const unsigned char *)pMessage, length);
    if (ret != (int)length) {
        tls_print_error("mbedtls_ssl_write", ret);
        return (ret < 0) ? ret : MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }

    ret = mbedtls_ssl_read(pReceiver, (unsigned char *)pReceived, received_size - 1U);
    if (ret <= 0) {
        tls_print_error("mbedtls_ssl_read", ret);
        return (ret < 0) ? ret : MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    pReceived[ret] = '\0';

    return 0;
}

/**
 * @brief  Main program entry point - STSAFE-A120 TLS 1.3 example (mbedTLS)
 * @details Demonstrates a TLS 1.3 client authenticated by the STSAFE-A120 :
 *          - Checks the protection of Generate Random and Generate Signature commands
 *          - Opens the host session (host keys from 02_Host_key_provisioning)
 *          - Reads the device certificate (zone 0) used as TLS client certificate
 *          - Runs a TLS 1.3 handshake with mutual authentication against a test
 *            server running on the same STM32 (in-memory loopback link) :
 *            * client random numbers and ECDHE keys from the STSAFE-A120 random
 *            * client CertificateVerify signed by the STSAFE-A120 (slot 0)
 *            * server certificate verified against the test root CA stored in the STM32
 *            * client certificate verified by the server against the ST CA
 *          - Exchanges application data over the TLS session
 * @retval Not applicable (infinite loop)
 */
int main(void) {
    stse_ReturnCode_t stse_ret = STSE_API_INVALID_PARAMETER;
    stse_cmd_access_conditions_t signature_protection = STSE_CMD_AC_NEVER;
    PLAT_UI8 random_rsp_encryption_flag = ENCRYPT_NO;
    PLAT_UI16 certificate_size = 0;
    static PLAT_UI8 device_certificate[STSAFE_CERTIFICATE_MAX_SIZE];

    mbedtls_x509_crt client_certificate;   /* STSAFE-A120 device certificate */
    mbedtls_pk_context client_key;         /* Placeholder key : signature made by the STSAFE-A120 */
    mbedtls_x509_crt client_trust_anchor;  /* Test root CA, stored in the STM32 */
    mbedtls_x509_crt server_certificate;   /* Test server certificate */
    mbedtls_pk_context server_key;         /* Test server key */
    mbedtls_x509_crt server_trust_anchor;  /* ST CA (issuer of the STSAFE-A120 device certificate) */
    mbedtls_ssl_config client_conf, server_conf;
    mbedtls_ssl_context client_ssl, server_ssl;
    static char received[128];
    int ret;

    /* Initialize Terminal */
    apps_terminal_init(115200);

    /* Print Example instruction on terminal */
    printf(PRINT_CLEAR_SCREEN);
    printf("----------------------------------------------------------------------------------------------------------------");
    printf("\n\r-                                    STSAFE-A120 TLS 1.3 example (mbedTLS)                                     -");
    printf("\n\r----------------------------------------------------------------------------------------------------------------");
    printf("\n\r- This example illustrates a TLS 1.3 client using the STSAFE-A120 for its identity (device certificate and     -");
    printf("\n\r- private key) and its random numbers. The TLS server is a test server running on the same STM32.              -");
    printf("\n\r----------------------------------------------------------------------------------------------------------------");

    /* ## Initialize STSAFE-A1xx device handler */
    stse_ret = stse_set_default_handler_value(&stse_handler);
    if (stse_ret != STSE_OK) {
        printf(PRINT_RED "\n\r ## stse_set_default_handler_value ERROR : 0x%04X\n\r", stse_ret);
        apps_process_error(stse_ret);
    }

    stse_handler.device_type = STSAFE_A120;
    stse_handler.io.busID = 1;
    stse_handler.io.BusSpeed = 400;

    printf("\n\r - Initialize target STSAFE-A120");
    stse_ret = stse_init(&stse_handler);
    if (stse_ret != STSE_OK) {
        printf(PRINT_RED "\n\r ## stse_init ERROR : 0x%04X\n\r", stse_ret);
        apps_process_error(stse_ret);
    }

    /* ## Command config through perso */
    stsafea_perso_info_get_rsp_encrypt_flag(&stse_handler.perso_info, STSAFEA_CMD_GENERATE_RANDOM, &random_rsp_encryption_flag);
    stsafea_perso_info_get_cmd_AC(&stse_handler.perso_info, STSAFEA_CMD_GENERATE_SIGNATURE, &signature_protection);

    if (random_rsp_encryption_flag == ENCRYPT_NO || signature_protection < STSE_CMD_AC_HOST) {
        printf(PRINT_CYAN "\n\n\r----------------------------------------------------------------------------------------------------------------");
        printf("\n\r-                                             !!!!! WARNING !!!!!                                              -");
        printf("\n\r----------------------------------------------------------------------------------------------------------------");
        if (random_rsp_encryption_flag == ENCRYPT_NO) {
            printf("\n\r- Generate Random response is not encrypted : the TLS random numbers and ECDHE private keys of the client      -");
            printf("\n\r- cross the I2C bus in clear. Set the response encryption flag of Generate Random (see README.md).             -");
        }
        if (signature_protection < STSE_CMD_AC_HOST) {
            printf("\n\r- Generate Signature is not protected by the host session (C-MAC) : any host on the I2C bus can use the        -");
            printf("\n\r- device key. Set the Generate Signature access condition to host (see README.md).                             -");
        }
        printf("\n\r----------------------------------------------------------------------------------------------------------------\n\r" PRINT_RESET);
    }

    /* ## Open Host Session (required for protecting sensitive exchanges over I2C between host and STSAFE-A) */
    stsafea_session_clear_context(&host_session_handler);

    stse_ret = stsafea_open_host_session(
        &stse_handler,                         /* Target STSafe Handler */
        &host_session_handler,                 /* pointer to session handler */
        (uint8_t *)host_keys.host_mac_key,     /* pointer to Host MAC  key to be used by the session */
        (uint8_t *)host_keys.host_cipher_key); /* pointer to Host cipher key to be used by the session */
    if (stse_ret != STSE_OK) {
        printf(PRINT_RED "\n\r - stse_open_host_session ERROR : 0x%04X", stse_ret);
        if (stse_ret == STSE_SERVICE_SESSION_ERROR) {
            printf("\n\r - Host keys not populated through STSE");
        }
        apps_process_error(stse_ret);
    }
    printf("\n\r - Host session opened");

    /* ## Read STSAFE-A120 device certificate (TLS client certificate) */
    stse_ret = stse_get_device_certificate_size(&stse_handler, STSAFE_CERTIFICATE_ZONE_0, &certificate_size);
    if ((stse_ret != STSE_OK) || (certificate_size > sizeof(device_certificate))) {
        printf(PRINT_RED "\n\r ## stse_get_device_certificate_size ERROR : 0x%04X (size %u)\n\r", stse_ret, certificate_size);
        apps_process_error(stse_ret);
    }
    stse_ret = stse_get_device_certificate(&stse_handler, STSAFE_CERTIFICATE_ZONE_0, certificate_size, device_certificate);
    if (stse_ret != STSE_OK) {
        printf(PRINT_RED "\n\r ## stse_get_device_certificate ERROR : 0x%04X\n\r", stse_ret);
        apps_process_error(stse_ret);
    }
    printf("\n\r - Device certificate read from zone %u (%u bytes)", STSAFE_CERTIFICATE_ZONE_0, certificate_size);

    /* ## Initialize mbedTLS (static heap, PSA Crypto with STSAFE-A120 random) */
    mbedtls_memory_buffer_alloc_init(tls_heap, sizeof(tls_heap));
    if (psa_crypto_init() != PSA_SUCCESS) {
        printf(PRINT_RED "\n\r ## psa_crypto_init ERROR\n\r");
        apps_process_error(0);
    }

    mbedtls_x509_crt_init(&client_certificate);
    mbedtls_pk_init(&client_key);
    mbedtls_x509_crt_init(&client_trust_anchor);
    mbedtls_x509_crt_init(&server_certificate);
    mbedtls_pk_init(&server_key);
    mbedtls_x509_crt_init(&server_trust_anchor);
    mbedtls_ssl_config_init(&client_conf);
    mbedtls_ssl_config_init(&server_conf);
    mbedtls_ssl_init(&client_ssl);
    mbedtls_ssl_init(&server_ssl);

    /* ## TLS client : STSAFE-A120 identity, test root CA as trust anchor */
    ret = mbedtls_x509_crt_parse_der(&client_certificate, device_certificate, certificate_size);
    if (ret == 0) {
        ret = tls_setup_stsafe_key(&client_key, &client_certificate);
    }
    if (ret == 0) {
        ret = mbedtls_x509_crt_parse_der(&client_trust_anchor, test_root_ca_der, sizeof(test_root_ca_der));
    }
    if (ret == 0) {
        ret = tls_configure(&client_conf, MBEDTLS_SSL_IS_CLIENT);
    }
    if (ret == 0) {
        mbedtls_ssl_conf_ca_chain(&client_conf, &client_trust_anchor, NULL);
        ret = mbedtls_ssl_conf_own_cert(&client_conf, &client_certificate, &client_key);
    }
    if (ret == 0) {
        ret = mbedtls_ssl_setup(&client_ssl, &client_conf);
    }
    if (ret == 0) {
        ret = mbedtls_ssl_set_hostname(&client_ssl, TLS_TEST_SERVER_NAME);
    }
    if (ret != 0) {
        tls_print_error("TLS client setup", ret);
        apps_process_error(ret);
    }
    mbedtls_ssl_set_bio(&client_ssl, &client_link, tls_pipe_send, tls_pipe_recv, NULL);
    printf("\n\r - TLS client configured");
    tls_print_certificate_name("Client certificate (STSAFE-A120)", &client_certificate);
    tls_print_certificate_name("Client trust anchor", &client_trust_anchor);

    /* ## Test TLS server : test credentials, ST CA as trust anchor for the client certificate */
    ret = mbedtls_x509_crt_parse_der(&server_certificate, test_server_crt_der, sizeof(test_server_crt_der));
    if (ret == 0) {
        ret = mbedtls_pk_parse_key(&server_key, test_server_key_der, sizeof(test_server_key_der), NULL, 0, tls_rng, NULL);
    }
    if (ret == 0) {
        ret = mbedtls_x509_crt_parse_der(&server_trust_anchor, stsafe_a_prod_ca_01_der, sizeof(stsafe_a_prod_ca_01_der));
    }
    if (ret == 0) {
        ret = tls_configure(&server_conf, MBEDTLS_SSL_IS_SERVER);
    }
    if (ret == 0) {
        mbedtls_ssl_conf_ca_chain(&server_conf, &server_trust_anchor, NULL);
        ret = mbedtls_ssl_conf_own_cert(&server_conf, &server_certificate, &server_key);
    }
    if (ret == 0) {
        ret = mbedtls_ssl_setup(&server_ssl, &server_conf);
    }
    if (ret != 0) {
        tls_print_error("TLS test server setup", ret);
        apps_process_error(ret);
    }
    mbedtls_ssl_set_bio(&server_ssl, &server_link, tls_pipe_send, tls_pipe_recv, NULL);
    printf("\n\r - TLS test server configured");
    tls_print_certificate_name("Server certificate", &server_certificate);
    tls_print_certificate_name("Server trust anchor", &server_trust_anchor);

    /* ## TLS 1.3 handshake with mutual authentication */
    printf("\n\n\r - TLS handshake :");
    ret = tls_loopback_handshake(&client_ssl, &server_ssl);
    if (ret != 0) {
        printf(PRINT_RED "\n\r ## TLS handshake : Failed (client verify flags 0x%08lX, server verify flags 0x%08lX)\n\r" PRINT_RESET,
               (unsigned long)mbedtls_ssl_get_verify_result(&client_ssl),
               (unsigned long)mbedtls_ssl_get_verify_result(&server_ssl));
        apps_process_error(ret);
    }
    printf(PRINT_GREEN "\n\r\t - Handshake : Successful" PRINT_RESET);
    printf("\n\r\t - Protocol : %s", mbedtls_ssl_get_version(&client_ssl));
    printf("\n\r\t - Cipher suite : %s", mbedtls_ssl_get_ciphersuite(&client_ssl));
    tls_print_certificate_name("Server authenticated by the client", mbedtls_ssl_get_peer_cert(&client_ssl));
    tls_print_certificate_name("Client authenticated by the server", mbedtls_ssl_get_peer_cert(&server_ssl));
    printf("\n\r\t - STSAFE-A120 signatures : %lu", (unsigned long)stsafe_signature_count);
    printf("\n\r\t - STSAFE-A120 random : %lu bytes in %lu command(s)",
           (unsigned long)stsafe_random_byte_count, (unsigned long)stsafe_random_command_count);

    /* ## Application data over the TLS session */
    printf("\n\n\r - Application data :");
    ret = tls_loopback_exchange(&client_ssl, &server_ssl, "Hello from the STSAFE-A120 TLS client", received, sizeof(received));
    if (ret == 0) {
        printf("\n\r\t - Server received : \"%s\"", received);
        ret = tls_loopback_exchange(&server_ssl, &client_ssl, "Hello from the TLS test server", received, sizeof(received));
    }
    if (ret == 0) {
        printf("\n\r\t - Client received : \"%s\"", received);
    } else {
        apps_process_error(ret);
    }

    /* ## Close TLS session and host session */
    mbedtls_ssl_close_notify(&client_ssl);
    mbedtls_ssl_close_notify(&server_ssl);

    mbedtls_ssl_free(&client_ssl);
    mbedtls_ssl_free(&server_ssl);
    mbedtls_ssl_config_free(&client_conf);
    mbedtls_ssl_config_free(&server_conf);
    mbedtls_x509_crt_free(&client_certificate);
    mbedtls_x509_crt_free(&client_trust_anchor);
    mbedtls_x509_crt_free(&server_certificate);
    mbedtls_x509_crt_free(&server_trust_anchor);
    mbedtls_pk_free(&client_key);
    mbedtls_pk_free(&server_key);
    mbedtls_psa_crypto_free();

    stsafea_close_host_session(&host_session_handler);

    printf(PRINT_GREEN "\n\n\r ## TLS 1.3 example : Successful\n\r" PRINT_RESET);

    while (1) {
        // infinite loop
    }

    return 0;
}
