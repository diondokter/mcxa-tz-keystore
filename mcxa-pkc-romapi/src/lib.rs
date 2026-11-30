#![no_std]

use core::ffi::c_void;

#[repr(transparent)]
#[derive(Debug)]
pub struct McuxClSessionDescriptor([u8; 88]);
impl McuxClSessionDescriptor {
    pub const fn new() -> Self {
        Self([0; _])
    }
}
pub type McuxClSessionHandle = *mut McuxClSessionDescriptor;

#[repr(u32)]
pub enum McuxClKeyType {
    /**
     * @brief Key type pointer for public ML-DSA-87 keys.
     */
    MlDsa87Public = 0x11007040,
    /**
     * @brief Key type pointer for private ML-DSA-87 keys.
     */
    MlDsa87Private = 0x1100bebc,
    /**
     * @brief Key type pointer for private ECC keys for Weierstrass curve NIST P-384.
     */
    WeierEccNistP384Priv = 0x110072a0,
    /**
     * @brief Key type pointer for public ECC Weierstrass keys for Weierstrass curve NIST P-384.
     *
     * @note This key type is used for ECDSA signature verification operations ONLY.
     */
    WeierEccNistP384PubForVerify = 0x1303fe64,
    /**
     * @brief Key type pointer for public ECC Weierstrass keys for Weierstrass curve NIST P-384.
     *
     * @note This key type is used for ECC key generation operations ONLY.
     */
    WeierEccNistP384PubForKeygen = 0x11007ec0,
}

type McuxKeyGeneration = *const core::ffi::c_void;
/**
 * @brief ECDSA Key generation algorithm
 */
pub const MCUX_CL_KEY_GENERATION_ECDSA: McuxKeyGeneration = 0x11007204 as _;
/**
 * @brief ML-DSA-87 Key generation algorithm
 */
pub const MCUX_CL_KEY_KEY_GENERATION_ML_DSA87: McuxKeyGeneration = 0x110072b0 as _;

type McuxClSignatureMode = *const core::ffi::c_void;
/**
 * @brief Opaque ECDSA mode descriptor. Cannot be pulled from ROM/IFR.
 */
pub static MCUX_CL_SIGNATURE_MODE_DESCRIPTOR_ECDSA: [u32; 5] = [
    0x1100c629, /* mcuxClEcc_ECDSA_GenerateSignature */
    0x3CCA,     /* MCUX_CSSL_FP_FUNCID_mcuxClEcc_ECDSA_GenerateSignature */
    0x130314d5, /* mcuxClEcc_ECDSA_VerifySignature */
    0x5574,     /* MCUX_CSSL_FP_FUNCID_mcuxClEcc_ECDSA_VerifySignature */
    0x11008008, /* mcuxClEcc_ECDSA_ProtocolDescriptor */
];
/**
 * @brief ECDSA Signature mode
 */
pub const MCUX_CL_SIGNATURE_MODE_ECDSA: McuxClSignatureMode =
    (&raw const MCUX_CL_SIGNATURE_MODE_DESCRIPTOR_ECDSA) as McuxClSignatureMode;

#[repr(transparent)]
pub struct McuxClKeyDescriptor([u32; 16]);
impl McuxClKeyDescriptor {
    pub const fn new() -> Self {
        Self([0; _])
    }
}
pub type McuxClKeyHandle = *mut McuxClKeyDescriptor;

#[repr(transparent)]
pub struct McuxClRandomDescriptor([u32; 18]);
impl McuxClRandomDescriptor {
    pub const fn new() -> Self {
        Self([0; _])
    }
}
pub type McuxClRandomContext = *mut McuxClRandomDescriptor;

/**
 * @brief Random operation mode descriptor structure
 *
 * This structure is used to store all information needed in the top level Random DRBG functions,
 * determines which mode the DRBG shall be operated in (normal, test or patch mode) and specifies
 * pointers to functions implementing the DRBG in the chosen operation mode.
 */
#[derive(Debug)]
#[allow(unused)]
 struct McuxClRandomOperationModeDescriptor {
    /* Function pointers for DRBG functions */
    ///< Function to be called for DRBG instantiation depending on the chosen operationMode
    init_function: fn(),
    ///< Function to be called for DRBG reseeding depending on the chosen operationMode
    reseed_function: fn(),
    ///< Function to be called for DRBG random number generation depending on the chosen operationMode
    generate_function: fn(),
    ///< Function to be called for DRBG self testing depending on the chosen operationMode
    selftest_function: fn(),
    /* Protection tokens for DRBG functions */
    ///< Protection token of DRBG init function
    protection_token_init_function: u32,
    ///< Protection token of DRBG reseed function
    protection_token_reseed_function: u32,
    ///< Protection token of DRBG generate function
    protection_token_generate_function: u32,
    ///< Protection token of DRBG selftest function
    protection_token_selftest_function: u32,

    /* Operation mode definition */
    ///< operationMode
    operation_mode: u32,
}

/**
 * @brief Random mode descriptor structure
 *
 * This structure stores all information needed to operate a DRBG in the chosen mode.
 */
#[derive(Debug)]
#[repr(C)]
pub struct McuxClRandomModeDescriptor {
    ///< pointer to top level information about the DRBG mode operated in (NORMALMODE, TESTMODE, PATCHMODE)
    p_operation_mode: &'static McuxClRandomOperationModeDescriptor,
    ///< pointer to DRBG specific information depending on the chosen mode
    p_drbg_mode: *const c_void,
    ///< auxiliary parameter depending on the chosen mode                              
    aux_param: *mut u32,
    ///< size of context                     
    context_size: u32,
    ///< supported security strength of DRBG                                 
    security_strength: u16,
}
pub type McuxClRandomMode = *const McuxClRandomModeDescriptor;

#[repr(transparent)]
struct SessionStatus(u64);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionError {
    /// Error occurred during Session operation
    Error,
    /// Required HW is unavailable
    HwUnavailable,
    Unknown,
}
impl From<SessionStatus> for Result<(), SessionError> {
    fn from(value: SessionStatus) -> Self {
        match value.0 as u32 {
            0x0EEE2E03 => Ok(()),
            0x0EEE5330 => Err(SessionError::Error),
            0x0EEE5334 => Err(SessionError::HwUnavailable),
            _ => Err(SessionError::Error),
        }
    }
}

#[repr(transparent)]
struct KeyStatus(u64);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    Unknown,
}
impl From<KeyStatus> for Result<(), KeyError> {
    fn from(value: KeyStatus) -> Self {
        match value.0 as u32 {
            0x07772E03 => Ok(()),
            _ => Err(KeyError::Unknown),
        }
    }
}

#[repr(transparent)]
struct RandomStatus(u64);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RandomError {
    Error,
}
impl From<RandomStatus> for Result<(), RandomError> {
    fn from(value: RandomStatus) -> Self {
        match value.0 as u32 {
            0x0BBB2E03 => Ok(()),
            _ => Err(RandomError::Error),
        }
    }
}

#[repr(transparent)]
pub struct SignatureStatus(u64);

#[repr(transparent)]
struct ResourceStatus(u64);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceError {
    /// Resource request failed
    Unavailable,
    /// Error occurred during Resource operation
    Error,
    /// Fault attack detected
    FaultAttack,
    Unknown,
}
impl From<ResourceStatus> for Result<(), ResourceError> {
    fn from(value: ResourceStatus) -> Self {
        match value.0 as u32 {
            0x0CCC2E03 => Ok(()),
            0x0CCC5334 => Err(ResourceError::Unavailable),
            0x0CCC5330 => Err(ResourceError::Error),
            0x0CCCF0F0 => Err(ResourceError::FaultAttack),
            _ => Err(ResourceError::Unknown),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Session(SessionError),
    Key(KeyError),
    Random(RandomError),
    Resource(ResourceError),
}

impl From<RandomError> for Error {
    fn from(v: RandomError) -> Self {
        Self::Random(v)
    }
}

impl From<ResourceError> for Error {
    fn from(v: ResourceError) -> Self {
        Self::Resource(v)
    }
}

impl From<KeyError> for Error {
    fn from(v: KeyError) -> Self {
        Self::Key(v)
    }
}

impl From<SessionError> for Error {
    fn from(v: SessionError) -> Self {
        Self::Session(v)
    }
}

/** @brief The PKC RAM secure address */
pub const PKC_RAM_ADDR: u32 = 0x30002000;

/** @brief The PKC RAM size */
pub const PKC_RAM_SIZE: u32 = 0x1000;

/// &mcuxClRandomModes_mdCtrDrbg_AES256_DRG3
pub const MCUX_CL_RANDOM_MODES_MODE_CTR_DRBG_AES256_DRG3: McuxClRandomMode = 0x1100be7c as _;

pub unsafe fn mcux_cl_session_init(
    session: McuxClSessionHandle,
    cpu_workarea_buffer: *mut u32,
    cpu_workarea_length: u32,
) -> Result<(), SessionError> {
    unsafe {
        core::mem::transmute::<
            *const (),
            fn(McuxClSessionHandle, *mut u32, u32, *mut u32, u32) -> SessionStatus,
        >(0x1301ff69 as _)(
            session,
            cpu_workarea_buffer,
            cpu_workarea_length,
            PKC_RAM_ADDR as *mut _,
            PKC_RAM_SIZE,
        )
        .into()
    }
}

pub unsafe fn mcux_cl_session_cleanup(session: McuxClSessionHandle) -> Result<(), SessionError> {
    unsafe {
        core::mem::transmute::<*const (), fn(McuxClSessionHandle) -> SessionStatus>(0x13020031 as _)(
            session,
        ).into()
    }
}

pub unsafe fn mcux_cl_key_init(
    session: McuxClSessionHandle,
    key: McuxClKeyHandle,
    key_type: McuxClKeyType,
    key_data: *const u8,
    key_data_length: u32,
) -> Result<(), KeyError> {
    unsafe {
        core::mem::transmute::<
            *const (),
            fn(McuxClSessionHandle, McuxClKeyHandle, *const c_void, *const u8, u32) -> KeyStatus,
        >(0x130217c5 as _)(
            session,
            key,
            key_type as u32 as *const c_void,
            key_data,
            key_data_length,
        )
        .into()
    }
}

pub unsafe fn mcux_cl_key_generate_keypair(
    session: McuxClSessionHandle,
    generation: McuxKeyGeneration,
    priv_key: McuxClKeyHandle,
    pub_key: McuxClKeyHandle,
) -> Result<(), KeyError> {
    unsafe {
        core::mem::transmute::<
            *const (),
            fn(
                McuxClSessionHandle,
                McuxKeyGeneration,
                McuxClKeyHandle,
                McuxClKeyHandle,
            ) -> KeyStatus,
        >(0x130217c5 as _)(session, generation, priv_key, pub_key)
        .into()
    }
}

pub unsafe fn mcux_cl_random_init(
    session: McuxClSessionHandle,
    context: McuxClRandomContext,
    mode: McuxClRandomMode,
) -> Result<(), RandomError> {
    unsafe {
        core::mem::transmute::<
            *const (),
            fn(McuxClSessionHandle, McuxClRandomContext, McuxClRandomMode) -> RandomStatus,
        >(0x110077ed as _)(session, context, mode)
        .into()
    }
}

pub unsafe fn mcux_cl_random_nc_init(session: McuxClSessionHandle) -> Result<(), RandomError> {
    unsafe {
        core::mem::transmute::<*const (), fn(McuxClSessionHandle) -> RandomStatus>(0x1303ce81 as _)(
            session,
        )
        .into()
    }
}

pub unsafe fn mcux_cl_random_reseed(session: McuxClSessionHandle) -> Result<(), RandomError> {
    unsafe {
        core::mem::transmute::<*const (), fn(McuxClSessionHandle) -> RandomStatus>(0x1100eda9 as _)(
            session,
        )
        .into()
    }
}

pub unsafe fn mcux_cl_random_generate(
    session: McuxClSessionHandle,
    buffer: *mut u8,
    len: u32,
) -> Result<(), RandomError> {
    unsafe {
        core::mem::transmute::<*const (), fn(McuxClSessionHandle, *mut u8, u32) -> RandomStatus>(
            0x1100797d as _,
        )(session, buffer, len)
        .into()
    }
}

pub unsafe fn mcux_cl_random_uninit(session: McuxClSessionHandle) -> Result<(), RandomError> {
    unsafe {
        core::mem::transmute::<*const (), fn(McuxClSessionHandle) -> RandomStatus>(0x1100b521 as _)(
            session,
        )
        .into()
    }
}

/**
 * @param[in]  pSession                  Pointer to #mcuxClSession_Descriptor
 * @param[in]  key                       Key handle for the input key (word-aligned)
 * @param[in]  mode                      Signature mode descriptor
 * @param[in]  pIn                       Pointer to buffer, which contains the message digest to be signed
 * @param[in]  inSize                    Size of the message digest to be signed
 * @param[out] pSignature                Pointer to buffer, which contains the result (signature)
 * @param[out] pSignatureSize            Will be set to the number of bytes of data that have been written to the pSignature buffer
 *
 * @return A code-flow protected error code (see @ref MCUXCLSIGNATURE_STATUS_)
 * @retval #MCUXCLSIGNATURE_STATUS_OK     if signature is generated successfully;
 *
 * @attention This function uses DRBG and PRNG. Caller needs to check if DRBG and PRNG are ready.
 */
pub unsafe fn mcux_cl_signature_sign(
    session: McuxClSessionHandle,
    key: McuxClKeyHandle,
    mode: McuxClSignatureMode,
    input: *const u8,
    input_size: u32,
    signature: *mut u8,
    signature_size: *mut u32,
) -> SignatureStatus {
    unsafe {
        core::mem::transmute::<
            *const (),
            fn(
                McuxClSessionHandle,
                McuxClKeyHandle,
                McuxClSignatureMode,
                *const u8,
                u32,
                *mut u8,
                *mut u32,
            ) -> SignatureStatus,
        >(0x1100a5af as _)(
            session,
            key,
            mode,
            input,
            input_size,
            signature,
            signature_size,
        )
    }
}

pub unsafe fn mcux_cl_signature_verify(
    session: McuxClSessionHandle,
    key: McuxClKeyHandle,
    mode: McuxClSignatureMode,
    input: *const u8,
    input_size: u32,
    signature: *const u8,
    signature_size: u32,
) -> SignatureStatus {
    unsafe {
        core::mem::transmute::<
            *const (),
            fn(
                McuxClSessionHandle,
                McuxClKeyHandle,
                McuxClSignatureMode,
                *const u8,
                u32,
                *const u8,
                u32,
            ) -> SignatureStatus,
        >(0x1303b031 as _)(
            session,
            key,
            mode,
            input,
            input_size,
            signature,
            signature_size,
        )
    }
}

pub unsafe fn mcux_cl_resource_init(
    resource_ctx: *mut c_void,
    mutex_acquire: *mut c_void,
    mutex_release: *mut c_void,
) -> Result<(), ResourceError> {
    unsafe {
        core::mem::transmute::<
            *const (),
            fn(
                *mut c_void,
                *mut c_void,
                *mut c_void,
            ) -> ResourceStatus,
        >(0x130201d5 as _)(
            resource_ctx,
            mutex_acquire,
            mutex_release,
        ).into()
    }
}

pub unsafe fn mcux_cl_session_set_resource(
    session: McuxClSessionHandle,
    resource_ctx: *mut c_void,
) -> Result<(), SessionError> {
    unsafe {
        core::mem::transmute::<*const (), fn(McuxClSessionHandle, *mut c_void) -> SessionStatus>(
            0x1301fffd as _,
        )(session, resource_ctx)
        .into()
    }
}
