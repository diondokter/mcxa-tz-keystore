/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */
#include "fsl_device_registers.h"
#include "fsl_debug_console.h"
#include "board.h"
#include "app.h"
#include "mcuxCL_clns_romapi.h"

/*******************************************************************************
 * Definitions
 ******************************************************************************/

#define MCUXCLRANDOM_NCINIT_WACPU_SIZE    ( 0U )
#define MCUXCLRANDOMMODES_INIT_WACPU_SIZE ( 288U )

/* MLDSA-87 work area sizes */
#define MCUXCLMLDSA_MLDSA87_KEYGEN_SIZEOF_WA_CPU ( 3716U )
#define MCUXCLMLDSA_MLDSA87_SIGN_SIZEOF_WA_CPU   ( 9408U )
#define MCUXCLMLDSA_MLDSA87_VERIFY_SIZEOF_WA_CPU ( 3312U )
#define MCUXCLMLDSA_MLDSA87_WORKAREASIZE_MAX     ( 9408U )

#define MAX_CPUWA_SIZE MCUXCLMLDSA_MLDSA87_WORKAREASIZE_MAX

#define MAX_PKCWA_SIZE MCUXCLMLDSA_MLDSA87_WORKAREASIZE_MAX

#define MCUXCLEXAMPLE_STATUS_ERROR ( 42 )

// always allocate a minimum size buffer to avoid issues
// The size is given in bytes and allocated in words
#define MCUXCLEXAMPLE_ALLOCATE_RNG_CTXT(rngCtxLength) (rngCtxLength?((rngCtxLength + sizeof(uint32_t) - 1u) / sizeof(uint32_t)):1u)

#define ALIGNED __attribute__((aligned(4)))

/*******************************************************************************
 * Variables
 ******************************************************************************/

/**
* @brief Sample test vector: Message
*/
const ALIGNED uint8_t message[32U] = {
    0xf8U, 0x5dU, 0x86U, 0x8aU, 0xe9U, 0xdbU, 0xc2U, 0x45U, 0x83U, 0x4fU,
    0x78U, 0x18U, 0x38U, 0x27U, 0xf6U, 0xcdU, 0x87U, 0xffU, 0x19U, 0x92U,
    0x85U, 0x3eU, 0x60U, 0xb7U, 0x8dU, 0x25U, 0x40U, 0xdcU, 0x6fU, 0x14U,
    0xc2U, 0xc6U
};

/**
* @brief Sample test vector: Context
*/
static const ALIGNED uint8_t userContext[32U] = {
    0x98U, 0xcaU, 0xc8U, 0xb0U, 0x08U, 0x62U, 0x55U, 0x42U, 0x3fU, 0x4fU,
    0x02U, 0x69U, 0xc9U, 0xb8U, 0x71U, 0x88U, 0xbdU, 0x4dU, 0x43U, 0xceU,
    0x8eU, 0x3dU, 0xc7U, 0x05U, 0xbfU, 0x34U, 0xbbU, 0x29U, 0xb0U, 0xb4U,
    0xc6U, 0xd1U
};

/*******************************************************************************
 * Code
 ******************************************************************************/
static inline bool mcuxClExample_Session_InitAndSetResourceCtx(
                        mcuxClSession_Handle_t pSession,
                        void *pResourceCtx)
{

    MCUX_CL_ROMAPI_FUNCTION_CALL(ri_status, mcuxClResource_init(
    /* mcuxClResource_Context_t * pResourceCtx:              */ pResourceCtx,
    /* mcuxClResource_MutexAcquire_Callback_t pMutexAcquire: */ NULL,
    /* mcuxClResource_MutexRelease_Callback_t pMutexRelease: */ NULL));
    if(MCUXCLRESOURCE_STATUS_OK != ri_status)
    {
        return false;
    }

    MCUX_CL_ROMAPI_FUNCTION_CALL(ssr_status, mcuxClSession_setResource(
    /* mcuxClSession_Handle_t session:           */ pSession,
    /* mcuxClResource_Context_t * pResourceCtx:  */ pResourceCtx));
    if(MCUXCLSESSION_STATUS_OK != ssr_status)
    {
        return false;
    }

    return true;
}

static inline bool mcuxClExample_Session_Clean(void *pSession)
{
    MCUX_CL_ROMAPI_FUNCTION_CALL(cleanup_result, mcuxClSession_cleanup(pSession));

    if(MCUXCLSESSION_STATUS_OK != cleanup_result)
    {
        return false;
    }

    return true;
}

int MLDSA87Pure_keygen_sign_verify_example(void)
{
    /******************************************/
    /* Set up the environment                 */
    /******************************************/

    /* Setup one session to be used by all functions called */
    mcuxClSession_Descriptor_t sessionDesc;
    mcuxClSession_Handle_t session = &sessionDesc;

    uint8_t cpuWaBuffer[MAX_CPUWA_SIZE];

    MCUX_CL_ROMAPI_FUNCTION_CALL(sessionResult, mcuxClSession_init(
    /* mcuxClSession_Handle_t session:      */ session,
    /* uint32_t * const cpuWaBuffer:        */ (uint32_t *)cpuWaBuffer,
    /* uint32_t cpuWaSize:                  */ sizeof(cpuWaBuffer),
    /* uint32_t * const pkcWaBuffer:        */ (uint32_t *)PKC_RAM_ADDR,
    /* uint32_t pkcWaSize:                  */ MAX_PKCWA_SIZE
    ));
    if(MCUXCLSESSION_STATUS_OK != sessionResult)
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    uint32_t resCtx[MCUXCLRESOURCE_CONTEXT_SIZE/sizeof(uint32_t)];
    if (!mcuxClExample_Session_InitAndSetResourceCtx(session, (void *)resCtx))
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    /******************************************/
    /* Initialize private and public key      */
    /******************************************/
    /* Allocate space for and initialize private key handle for an ML-DSA-87 private key */
    ALIGNED uint32_t privKeyDesc[MCUXCLCORE_NUM_OF_CPUWORDS_CEIL(MCUXCLKEY_DESCRIPTOR_SIZE)];
    mcuxClKey_Handle_t privKey = (mcuxClKey_Handle_t) &privKeyDesc;
    ALIGNED uint32_t pPrivateKeyData[MCUXCLCORE_NUM_OF_CPUWORDS_CEIL(MCUXCLMLDSA_MLDSA87_SK_LEN)];

    MCUX_CL_ROMAPI_FUNCTION_CALL(ki_priv_status, mcuxClKey_init(
    /* mcuxClSession_Handle_t session: */ session,
    /* mcuxClKey_Handle_t key:         */ privKey,
    /* mcuxClKey_Type_t type:          */ mcuxClKey_Type_MlDsa87_Private,
    /* uint8_t* pKeyData:              */ (uint8_t *)pPrivateKeyData,
    /* uint32_t keyDataLength:         */ sizeof(pPrivateKeyData)
    ));

    if(MCUXCLKEY_STATUS_OK != ki_priv_status)
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    /* Allocate space for and initialize public key handle for an ML-DSA-87 public key */
    ALIGNED uint32_t pubKeyDesc[MCUXCLCORE_NUM_OF_CPUWORDS_CEIL(MCUXCLKEY_DESCRIPTOR_SIZE)];
    mcuxClKey_Handle_t pubKey = (mcuxClKey_Handle_t) &pubKeyDesc;
    ALIGNED uint32_t pPublicKeyData[MCUXCLCORE_NUM_OF_CPUWORDS_CEIL(MCUXCLMLDSA_MLDSA87_PK_LEN)];

    MCUX_CL_ROMAPI_FUNCTION_CALL(ki_pub_status, mcuxClKey_init(
    /* mcuxClSession_Handle_t session: */ session,
    /* mcuxClKey_Handle_t key:         */ pubKey,
    /* mcuxClKey_Type_t type:          */ mcuxClKey_Type_MlDsa87_Public,
    /* uint8_t* pKeyData:              */ (uint8_t *)pPublicKeyData,
    /* uint32_t keyDataLength:         */ sizeof(pPublicKeyData))
    );

    if(MCUXCLKEY_STATUS_OK != ki_pub_status)
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    /******************************************/
    /* Initialize RNG                         */
    /******************************************/
    /* Initialize the RNG context and Initialize the PRNG */
    uint32_t context[MCUXCLEXAMPLE_ALLOCATE_RNG_CTXT(MCUXCLRANDOMMODES_CTR_DRBG_AES256_CONTEXT_SIZE)] = {0};
    mcuxClRandom_Context_t pRng_ctx = (mcuxClRandom_Context_t)context;

    /* Initialize the RNG context */
    MCUX_CL_ROMAPI_FUNCTION_CALL(randomInit_result, mcuxClRandom_init(session,
                                                                      pRng_ctx,
                                                                      mcuxClRandomModes_Mode_CtrDrbg_AES256_DRG3));
    if(MCUXCLRANDOM_STATUS_OK != randomInit_result)
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    /* Initialize the PRNG */
    MCUX_CL_ROMAPI_FUNCTION_CALL(prngInit_result, mcuxClRandom_ncInit(session));
    if(MCUXCLRANDOM_STATUS_OK != prngInit_result)
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    /******************************************************************************/
    /* Key pair generation                                                        */
    /******************************************************************************/

    MCUX_CL_ROMAPI_FUNCTION_CALL(gkp_status, mcuxClKey_generate_keypair(
    /* mcuxClSession_Handle_t session:    */ session,
    /* mcuxClKey_Generation_t generation: */ mcuxClKey_keyGeneration_MlDsa87,
    /* mcuxClKey_Handle_t privKey:        */ privKey,
    /* mcuxClKey_Handle_t pubKey:         */ pubKey
    ));

    if(MCUXCLKEY_STATUS_OK != gkp_status)
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    /******************************************************************************/
    /* Set up mode constructor for signature generation and verification          */
    /******************************************************************************/

    /* Create the signature mode */
    uint8_t signatureModeBytes[MCUXCLSIGNATURE_MODE_SIZE];
    void * pSignatureMode = (void *)signatureModeBytes;

    /* Create the protocol descriptor */
    uint8_t mlDsaProtocolDescriptorBytes[MCUXCLMLDSA_SIGNATURE_PROTOCOLDESCRIPTOR_SIZE];
    void *pMlDsaProtocolDescriptor = (void *)mlDsaProtocolDescriptorBytes;

    /* Create the mode constructor */
    MCUX_CL_ROMAPI_FUNCTION_CALL(mode_status, mcuxClMlDsa_SignatureModeConstructor(
    /* mcuxClSignature_ModeDescriptor_t *pSignatureMode:               */ pSignatureMode,
    /* mcuxClMlDsa_SignatureProtocolDescriptor_t *pProtocolDescriptor: */ pMlDsaProtocolDescriptor,
    /* mcuxClMlDsa_Options_t options:                                  */ MCUXCLMLDSA_MODE_87 | MCUXCLMLDSA_MODE_PURE,
    /* const void* const pPreHashAlgo:                                 */ NULL,
    /* mcuxCl_InputBuffer_t ctx:                                       */ NULL,
    /* uint32_t ctxLength:                                             */ 0U
    ));

    if(MCUXCLSIGNATURE_STATUS_OK != mode_status)
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    /******************************************************************************/
    /* Signature generation and verification                                      */
    /******************************************************************************/

    /* Buffer for the signature */
    uint8_t signature[MCUXCLMLDSA_MLDSA87_SIG_LEN] = {0U};
    uint32_t signatureSize;
    uint32_t* const pSignatureSize = &signatureSize;

    MCUXCLBUFFER_INIT_RO(msgBuf, NULL, message, sizeof(message));
    MCUXCLBUFFER_INIT(sigBuf, NULL, signature, sizeof(signature));

    /* Generate Signature */
    MCUX_CL_ROMAPI_FUNCTION_CALL(result_Sign, mcuxClSignature_sign(
    /* mcuxClSession_Handle_t session:   */ session,
    /* mcuxClKey_Handle_t key:           */ privKey,
    /* mcuxClSignature_Mode_t mode:      */ pSignatureMode,
    /* mcuxCl_InputBuffer_t pIn:         */ msgBuf,
    /* uint32_t inSize:                  */ sizeof(message),
    /* mcuxCl_Buffer_t pSignature:       */ sigBuf,
    /* uint32_t* const pSignatureSize:   */ pSignatureSize
    ));

    if(MCUXCLSIGNATURE_STATUS_OK != result_Sign)
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    /* Verify Signature */
    MCUX_CL_ROMAPI_FUNCTION_CALL(result_Verify, mcuxClSignature_verify(
    /* mcuxClSession_Handle_t session:  */ session,
    /* mcuxClKey_Handle_t key:          */ pubKey,
    /* mcuxClSignature_Mode_t mode:     */ pSignatureMode,
    /* mcuxCl_InputBuffer_t pIn:        */ msgBuf,
    /* uint32_t inSize:                 */ sizeof(message),
    /* mcuxCl_InputBuffer_t pSignature: */ sigBuf,
    /* uint32_t signatureSize:          */ signatureSize
    ));

    if(MCUXCLSIGNATURE_STATUS_OK != result_Verify)
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    mcuxClExample_Session_Clean(session);

    return 0;
}


int MLDSA87PreHash_Shake256_keygen_sign_verify_example(void)
{
    /******************************************/
    /* Set up the environment                 */
    /******************************************/

    /* Setup one session to be used by all functions called */
    mcuxClSession_Descriptor_t sessionDesc;
    mcuxClSession_Handle_t session = &sessionDesc;

    uint8_t cpuWaBuffer[MAX_CPUWA_SIZE];

    MCUX_CL_ROMAPI_FUNCTION_CALL(sessionResult, mcuxClSession_init(
    /* mcuxClSession_Handle_t session:      */ session,
    /* uint32_t * const cpuWaBuffer:        */ (uint32_t *)cpuWaBuffer,
    /* uint32_t cpuWaSize:                  */ sizeof(cpuWaBuffer),
    /* uint32_t * const pkcWaBuffer:        */ (uint32_t *)PKC_RAM_ADDR,
    /* uint32_t pkcWaSize:                  */ MAX_PKCWA_SIZE
    ));

    if(MCUXCLSESSION_STATUS_OK != sessionResult)
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    uint32_t resCtx[MCUXCLRESOURCE_CONTEXT_SIZE/sizeof(uint32_t)];
    if (!mcuxClExample_Session_InitAndSetResourceCtx(session, (void *)resCtx))
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    /******************************************/
    /* Initialize private and public key      */
    /******************************************/
    /* Allocate space for and initialize private key handle for a ML-DSA-87 private key */
    ALIGNED uint32_t privKeyDesc[MCUXCLCORE_NUM_OF_CPUWORDS_CEIL(MCUXCLKEY_DESCRIPTOR_SIZE)];
    mcuxClKey_Handle_t privKey = (mcuxClKey_Handle_t) &privKeyDesc;
    ALIGNED uint32_t pPrivateKeyData[MCUXCLCORE_NUM_OF_CPUWORDS_CEIL(MCUXCLMLDSA_MLDSA87_SK_LEN)];

    MCUX_CL_ROMAPI_FUNCTION_CALL(ki_priv_status, mcuxClKey_init(
    /* mcuxClSession_Handle_t session: */ session,
    /* mcuxClKey_Handle_t key:         */ privKey,
    /* mcuxClKey_Type_t type:          */ mcuxClKey_Type_MlDsa87_Private,
    /* uint8_t* pKeyData:              */ (uint8_t *)pPrivateKeyData,
    /* uint32_t keyDataLength:         */ sizeof(pPrivateKeyData)
    ));

    if(MCUXCLKEY_STATUS_OK != ki_priv_status)
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    /* Allocate space for and initialize public key handle for a ML-DSA-87 public key */
    ALIGNED uint32_t pubKeyDesc[MCUXCLCORE_NUM_OF_CPUWORDS_CEIL(MCUXCLKEY_DESCRIPTOR_SIZE)];
    mcuxClKey_Handle_t pubKey = (mcuxClKey_Handle_t) &pubKeyDesc;
    ALIGNED uint32_t pPublicKeyData[MCUXCLCORE_NUM_OF_CPUWORDS_CEIL(MCUXCLMLDSA_MLDSA87_PK_LEN)];

    MCUX_CL_ROMAPI_FUNCTION_CALL(ki_pub_status, mcuxClKey_init(
    /* mcuxClSession_Handle_t session: */ session,
    /* mcuxClKey_Handle_t key:         */ pubKey,
    /* mcuxClKey_Type_t type:          */ mcuxClKey_Type_MlDsa87_Public,
    /* uint8_t* pKeyData:              */ (uint8_t *)pPublicKeyData,
    /* uint32_t keyDataLength:         */ sizeof(pPublicKeyData))
    );

    if(MCUXCLKEY_STATUS_OK != ki_pub_status)
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    /******************************************/
    /* Initialize RNG                         */
    /******************************************/
    /* Initialize the RNG context and Initialize the PRNG */
    uint32_t context[MCUXCLEXAMPLE_ALLOCATE_RNG_CTXT(MCUXCLRANDOMMODES_CTR_DRBG_AES256_CONTEXT_SIZE)] = {0};
    mcuxClRandom_Context_t pRng_ctx = (mcuxClRandom_Context_t)context;

    /* Initialize the RNG context */
    MCUX_CL_ROMAPI_FUNCTION_CALL(randomInit_result, mcuxClRandom_init(session,
                                                                      pRng_ctx,
                                                                      mcuxClRandomModes_Mode_CtrDrbg_AES256_DRG3));
    if(MCUXCLRANDOM_STATUS_OK != randomInit_result)
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    /* Initialize the PRNG */
    MCUX_CL_ROMAPI_FUNCTION_CALL(prngInit_result, mcuxClRandom_ncInit(session));
    if(MCUXCLRANDOM_STATUS_OK != prngInit_result)
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    /******************************************************************************/
    /* Key pair generation                                                        */
    /******************************************************************************/

    MCUX_CL_ROMAPI_FUNCTION_CALL(gkp_status, mcuxClKey_generate_keypair(
    /* mcuxClSession_Handle_t session:    */ session,
    /* mcuxClKey_Generation_t generation: */ mcuxClKey_keyGeneration_MlDsa87,
    /* mcuxClKey_Handle_t privKey:        */ privKey,
    /* mcuxClKey_Handle_t pubKey:         */ pubKey
    ));

    if(MCUXCLKEY_STATUS_OK != gkp_status)
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    /******************************************************************************/
    /* Set up mode constructor for signature generation and verification          */
    /******************************************************************************/

    /* Create the signature mode */
    uint8_t signatureModeBytes[MCUXCLSIGNATURE_MODE_SIZE];
    void * pSignatureMode = (void *)signatureModeBytes;

    /* Create the protocol descriptor */
    uint8_t mlDsaProtocolDescriptorBytes[MCUXCLMLDSA_SIGNATURE_PROTOCOLDESCRIPTOR_SIZE];
    void *pMlDsaProtocolDescriptor = (void *)mlDsaProtocolDescriptorBytes;

    /* Create the mode constructor */
    MCUX_CL_ROMAPI_FUNCTION_CALL(mode_status, mcuxClMlDsa_SignatureModeConstructor(
    /* mcuxClSignature_ModeDescriptor_t *pSignatureMode:               */ pSignatureMode,
    /* mcuxClMlDsa_SignatureProtocolDescriptor_t *pProtocolDescriptor: */ pMlDsaProtocolDescriptor,
    /* mcuxClMlDsa_Options_t options:                                  */ MCUXCLMLDSA_MODE_87 | MCUXCLMLDSA_MODE_PREHASH,
    /* const void* const pPreHashAlgo:                                 */ mcuxClXof_Algorithm_Shake_256,
    /* mcuxCl_InputBuffer_t ctx:                                       */ NULL,
    /* uint32_t ctxLength:                                             */ 0U
    ));

    if(MCUXCLSIGNATURE_STATUS_OK != mode_status)
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    /******************************************************************************/
    /* Signature generation and verification                                      */
    /******************************************************************************/

    /* Buffer for the signature */
    ALIGNED uint8_t signature[MCUXCLMLDSA_MLDSA87_SIG_LEN] = {0U};
    uint32_t signatureSize;
    uint32_t* const pSignatureSize = &signatureSize;

    MCUXCLBUFFER_INIT_RO(msgBuf, NULL, message, sizeof(message));
    MCUXCLBUFFER_INIT(sigBuf, NULL, signature, sizeof(signature));

    /* Generate Signature */
    MCUX_CL_ROMAPI_FUNCTION_CALL(result_Sign, mcuxClSignature_sign(
    /* mcuxClSession_Handle_t session:   */ session,
    /* mcuxClKey_Handle_t key:           */ privKey,
    /* mcuxClSignature_Mode_t mode:      */ pSignatureMode,
    /* mcuxCl_InputBuffer_t pIn:         */ msgBuf,
    /* uint32_t inSize:                  */ sizeof(message),
    /* mcuxCl_Buffer_t pSignature:       */ sigBuf,
    /* uint32_t* const pSignatureSize:   */ pSignatureSize
    ));

    if(MCUXCLSIGNATURE_STATUS_OK != result_Sign)
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    /* Verify Signature */
    MCUX_CL_ROMAPI_FUNCTION_CALL(result_Verify, mcuxClSignature_verify(
    /* mcuxClSession_Handle_t session:  */ session,
    /* mcuxClKey_Handle_t key:          */ pubKey,
    /* mcuxClSignature_Mode_t mode:     */ pSignatureMode,
    /* mcuxCl_InputBuffer_t pIn:        */ msgBuf,
    /* uint32_t inSize:                 */ sizeof(message),
    /* mcuxCl_InputBuffer_t pSignature: */ sigBuf,
    /* uint32_t signatureSize:          */ signatureSize
    ));

    if(MCUXCLSIGNATURE_STATUS_OK != result_Verify)
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    mcuxClExample_Session_Clean(session);

    return 0;
}


int MLDSA87PreHash_Shake256_Ctx_keygen_sign_verify_example(void)
{
    /******************************************/
    /* Set up the environment                 */
    /******************************************/

    /* Setup one session to be used by all functions called */
    mcuxClSession_Descriptor_t sessionDesc;
    mcuxClSession_Handle_t session = &sessionDesc;

    uint8_t cpuWaBuffer[MAX_CPUWA_SIZE];

    MCUX_CL_ROMAPI_FUNCTION_CALL(sessionResult, mcuxClSession_init(
    /* mcuxClSession_Handle_t session:      */ session,
    /* uint32_t * const cpuWaBuffer:        */ (uint32_t *)cpuWaBuffer,
    /* uint32_t cpuWaSize:                  */ sizeof(cpuWaBuffer),
    /* uint32_t * const pkcWaBuffer:        */ (uint32_t *)PKC_RAM_ADDR,
    /* uint32_t pkcWaSize:                  */ MAX_PKCWA_SIZE
    ));

    if(MCUXCLSESSION_STATUS_OK != sessionResult)
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    uint32_t resCtx[MCUXCLRESOURCE_CONTEXT_SIZE/sizeof(uint32_t)];
    if (!mcuxClExample_Session_InitAndSetResourceCtx(session, (void *)resCtx))
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    /******************************************/
    /* Initialize private and public key      */
    /******************************************/
    /* Allocate space for and initialize private key handle for a ML-DSA-87 private key */
    ALIGNED uint32_t privKeyDesc[MCUXCLCORE_NUM_OF_CPUWORDS_CEIL(MCUXCLKEY_DESCRIPTOR_SIZE)];
    mcuxClKey_Handle_t privKey = (mcuxClKey_Handle_t) &privKeyDesc;
    ALIGNED uint32_t pPrivateKeyData[MCUXCLCORE_NUM_OF_CPUWORDS_CEIL(MCUXCLMLDSA_MLDSA87_SK_LEN)];

    MCUX_CL_ROMAPI_FUNCTION_CALL(ki_priv_status, mcuxClKey_init(
    /* mcuxClSession_Handle_t session: */ session,
    /* mcuxClKey_Handle_t key:         */ privKey,
    /* mcuxClKey_Type_t type:          */ mcuxClKey_Type_MlDsa87_Private,
    /* uint8_t* pKeyData:              */ (uint8_t *)pPrivateKeyData,
    /* uint32_t keyDataLength:         */ sizeof(pPrivateKeyData)
    ));

    if(MCUXCLKEY_STATUS_OK != ki_priv_status)
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    /* Allocate space for and initialize public key handle for a ML-DSA-87 public key */
    ALIGNED uint32_t pubKeyDesc[MCUXCLCORE_NUM_OF_CPUWORDS_CEIL(MCUXCLKEY_DESCRIPTOR_SIZE)];
    mcuxClKey_Handle_t pubKey = (mcuxClKey_Handle_t) &pubKeyDesc;
    ALIGNED uint32_t pPublicKeyData[MCUXCLCORE_NUM_OF_CPUWORDS_CEIL(MCUXCLMLDSA_MLDSA87_PK_LEN)];

    MCUX_CL_ROMAPI_FUNCTION_CALL(ki_pub_status, mcuxClKey_init(
    /* mcuxClSession_Handle_t session: */ session,
    /* mcuxClKey_Handle_t key:         */ pubKey,
    /* mcuxClKey_Type_t type:          */ mcuxClKey_Type_MlDsa87_Public,
    /* uint8_t* pKeyData:              */ (uint8_t *)pPublicKeyData,
    /* uint32_t keyDataLength:         */ sizeof(pPublicKeyData))
    );

    if(MCUXCLKEY_STATUS_OK != ki_pub_status)
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    /******************************************/
    /* Initialize RNG                         */
    /******************************************/
    /* Initialize the RNG context and Initialize the PRNG */
    uint32_t context[MCUXCLEXAMPLE_ALLOCATE_RNG_CTXT(MCUXCLRANDOMMODES_CTR_DRBG_AES256_CONTEXT_SIZE)] = {0};
    mcuxClRandom_Context_t pRng_ctx = (mcuxClRandom_Context_t)context;

    /* Initialize the RNG context */
    MCUX_CL_ROMAPI_FUNCTION_CALL(randomInit_result, mcuxClRandom_init(session,
                                                                      pRng_ctx,
                                                                      mcuxClRandomModes_Mode_CtrDrbg_AES256_DRG3));
    if(MCUXCLRANDOM_STATUS_OK != randomInit_result)
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    /* Initialize the PRNG */
    MCUX_CL_ROMAPI_FUNCTION_CALL(prngInit_result, mcuxClRandom_ncInit(session));
    if(MCUXCLRANDOM_STATUS_OK != prngInit_result)
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    /******************************************************************************/
    /* Key pair generation                                                        */
    /******************************************************************************/

    MCUX_CL_ROMAPI_FUNCTION_CALL(gkp_status, mcuxClKey_generate_keypair(
    /* mcuxClSession_Handle_t session:    */ session,
    /* mcuxClKey_Generation_t generation: */ mcuxClKey_keyGeneration_MlDsa87,
    /* mcuxClKey_Handle_t privKey:        */ privKey,
    /* mcuxClKey_Handle_t pubKey:         */ pubKey
    ));

    if(MCUXCLKEY_STATUS_OK != gkp_status)
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    /******************************************************************************/
    /* Set up mode constructor for signature generation and verification          */
    /******************************************************************************/

    /* Create the signature mode */
    uint8_t signatureModeBytes[MCUXCLSIGNATURE_MODE_SIZE];
    void * pSignatureMode = (void *)signatureModeBytes;

    /* Create the protocol descriptor */
    uint8_t mlDsaProtocolDescriptorBytes[MCUXCLMLDSA_SIGNATURE_PROTOCOLDESCRIPTOR_SIZE];
    void *pMlDsaProtocolDescriptor = (void *)mlDsaProtocolDescriptorBytes;

    /* Buffer for context */
    MCUXCLBUFFER_INIT_RO(ctxBuf, NULL, userContext, sizeof(userContext));

    /* Create the mode constructor */
    MCUX_CL_ROMAPI_FUNCTION_CALL(mode_status, mcuxClMlDsa_SignatureModeConstructor(
    /* mcuxClSignature_ModeDescriptor_t *pSignatureMode:               */ pSignatureMode,
    /* mcuxClMlDsa_SignatureProtocolDescriptor_t *pProtocolDescriptor: */ pMlDsaProtocolDescriptor,
    /* mcuxClMlDsa_Options_t options:                                  */ MCUXCLMLDSA_MODE_87 | MCUXCLMLDSA_MODE_PREHASH,
    /* const void* const pPreHashAlgo:                                 */ mcuxClXof_Algorithm_Shake_256,
    /* mcuxCl_InputBuffer_t ctx:                                       */ ctxBuf,
    /* uint32_t ctxLength:                                             */ sizeof(userContext)
    ));

    if(MCUXCLSIGNATURE_STATUS_OK != mode_status)
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    /******************************************************************************/
    /* Signature generation and verification                                      */
    /******************************************************************************/

    /* Buffer for the signature */
    ALIGNED uint8_t signature[MCUXCLMLDSA_MLDSA87_SIG_LEN] = {0U};
    uint32_t signatureSize;
    uint32_t* const pSignatureSize = &signatureSize;

    MCUXCLBUFFER_INIT_RO(msgBuf, NULL, message, sizeof(message));
    MCUXCLBUFFER_INIT(sigBuf, NULL, signature, sizeof(signature));

    /* Generate Signature */
    MCUX_CL_ROMAPI_FUNCTION_CALL(result_Sign, mcuxClSignature_sign(
    /* mcuxClSession_Handle_t session:   */ session,
    /* mcuxClKey_Handle_t key:           */ privKey,
    /* mcuxClSignature_Mode_t mode:      */ pSignatureMode,
    /* mcuxCl_InputBuffer_t pIn:         */ msgBuf,
    /* uint32_t inSize:                  */ sizeof(message),
    /* mcuxCl_Buffer_t pSignature:       */ sigBuf,
    /* uint32_t* const pSignatureSize:   */ pSignatureSize
    ));

    if(MCUXCLSIGNATURE_STATUS_OK != result_Sign)
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    /* Verify Signature */
    MCUX_CL_ROMAPI_FUNCTION_CALL(result_Verify, mcuxClSignature_verify(
    /* mcuxClSession_Handle_t session:  */ session,
    /* mcuxClKey_Handle_t key:          */ pubKey,
    /* mcuxClSignature_Mode_t mode:     */ pSignatureMode,
    /* mcuxCl_InputBuffer_t pIn:        */ msgBuf,
    /* uint32_t inSize:                 */ sizeof(message),
    /* mcuxCl_InputBuffer_t pSignature: */ sigBuf,
    /* uint32_t signatureSize:          */ signatureSize
    ));

    if(MCUXCLSIGNATURE_STATUS_OK != result_Verify)
    {
        return MCUXCLEXAMPLE_STATUS_ERROR;
    }

    mcuxClExample_Session_Clean(session);

    return 0;
}

/*!
 * @brief Main function
 */
int main(void)
{
    char ch;
    uint8_t pass = 0;
    uint8_t fail = 0;

    /* Init board hardware. */
    BOARD_InitHardware();

    /* Enable SGI and related HW */
    if (SGI_PowerDownWakeupInit(SGI0) != kStatus_Success)
    {
        PRINTF("\r\nSGI init failed\r\n");
    }

    /* Enable PKC and related HW */
    if (PKC_PowerDownWakeupInit(PKC0) != kStatus_Success)
    {
        PRINTF("\r\nPKC init failed\r\n");
    }

    PRINTF("\r\nSGI PKC MLDSA-87 example via ROM API\r\n");
    PRINTF("\r\n============================\r\n");

    PRINTF("MLDSA-87 Pure with key generation:");
    if(MLDSA87Pure_keygen_sign_verify_example() == 0)
    {
        pass++;
        PRINTF("pass \r\n");
    }
    else
    {
        fail++;
        PRINTF("fail \r\n");
    }

    PRINTF("MLDSA-87 Pre-Hash Shake256 with key generation:");
    if(MLDSA87PreHash_Shake256_keygen_sign_verify_example() == 0)
    {
        pass++;
        PRINTF("pass \r\n");
    }
    else
    {
        fail++;
        PRINTF("fail \r\n");
    }

    PRINTF("MLDSA-87 Pre-Hash Shake256 with context and key generation:");
    if(MLDSA87PreHash_Shake256_Ctx_keygen_sign_verify_example() == 0)
    {
        pass++;
        PRINTF("pass \r\n");
    }
    else
    {
        fail++;
        PRINTF("fail \r\n");
    }

    PRINTF("\r\n============================\r\n");
    PRINTF("RESULT: ");
    if(fail == 0)
    {
        PRINTF("All %d test PASS!!\r\n", pass);
    }
    else
    {
        PRINTF("%d / %d test PASSED, %d FAILED!!\r\n", pass, pass + fail, fail);
    }

    PRINTF("SGI PKC example END \r\n");
    while (1)
    {
        ch = GETCHAR();
        PUTCHAR(ch);
    }
}
