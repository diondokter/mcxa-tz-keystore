#![no_std]
#![no_main]

use core::{ffi::c_void, ptr::null_mut};

use defmt_rtt as _;
use embassy_executor::Spawner;
use embassy_mcxa::{
    self as hal,
    clocks::periph_helpers::NoConfig,
    crc::{Crc, Crc16},
    glikey::Glikey,
    sgi::Sgi,
    trng::Trng,
};
use embassy_time::Timer;
use hal::gpio::{DriveStrength, Level, Output, SlewRate};
use panic_probe as _;

#[embassy_executor::main]
async fn main(_spawner: Spawner) {
    let p = hal::init(hal::config::Config::default());

    defmt::info!("tz test: {}", mcxa_tz_keystore::test(5));

    let mut trng = hal::trng::Trng::new_blocking(p.TRNG0, Default::default());
    let mut sgi = hal::sgi::Sgi::new_blocking(p.SGI0).unwrap();
    let mut crc = hal::crc::Crc::new_ccitt_zero(p.CRC0);
    let mut glikey = hal::glikey::Glikey::new(p.GLIKEY0).unwrap();
    pkc_power_down_wakeup_init(&mut glikey);
    if let Err(e) = mldsa87_pure_keygen_sign_verify_example(&mut trng, &mut sgi, &mut crc) {
        defmt::error!("{}", defmt::Debug2Format(&e));
    }

    let mut red = Output::new(p.P2_14, Level::High, DriveStrength::Normal, SlewRate::Fast);
    let mut green = Output::new(p.P2_22, Level::High, DriveStrength::Normal, SlewRate::Fast);
    let mut blue = Output::new(p.P2_23, Level::High, DriveStrength::Normal, SlewRate::Fast);

    loop {
        defmt::info!("Toggle LEDs");

        red.toggle();
        Timer::after_millis(500).await;

        red.toggle();
        green.toggle();
        Timer::after_millis(500).await;

        green.toggle();
        blue.toggle();
        Timer::after_millis(500).await;
        blue.toggle();

        Timer::after_millis(500).await;
    }
}

fn pkc_power_down_wakeup_init(glikey: &mut Glikey<'static>) {
    unsafe {
        // Turn on and forget the wake guard (to make sure it never turns off again)
        // Not suitable for production! We need a HAL PKC driver
        core::mem::forget(
            hal::clocks::enable_and_reset::<hal::peripherals::PKC0>(&NoConfig).unwrap(),
        );

        glikey
            .enable_write(embassy_mcxa::glikey::Target::SramExecute)
            .unwrap();
        // TODO: We probably need to do more here
        glikey.disable_write().unwrap();

        // Zeroize the PKC RAM
        for i in 0..mcxa_pkc_romapi::PKC_RAM_SIZE as usize / size_of::<u32>() {
            (mcxa_pkc_romapi::PKC_RAM_ADDR as *mut u32).add(i).write(0);
        }
    }
}

fn mldsa87_pure_keygen_sign_verify_example(
    trng: &mut Trng<'static, hal::trng::Blocking>,
    sgi: &mut Sgi<'static, hal::sgi::Blocking>,
    crc: &mut Crc<'static, Crc16>,
) -> Result<(), mcxa_pkc_romapi::Error> {
    // Trng, SGI & CRC must be initialized and we need exclusive access,
    // but we don't use the HAL driver
    let _ = (trng, sgi, crc);

    unsafe {
        defmt::info!("Set up the environment");

        /* Setup one session to be used by all functions called */
        let mut session_desc = mcxa_pkc_romapi::McuxClSessionDescriptor::new();
        let session = &raw mut session_desc;

        const MCUXCLMLDSA_MLDSA87_WORKAREASIZE_MAX: usize = 9408;
        let mut cpu_wa_buffer =
            [0u32; MCUXCLMLDSA_MLDSA87_WORKAREASIZE_MAX / core::mem::size_of::<u32>()];

        mcxa_pkc_romapi::mcux_cl_session_init(
            session,
            cpu_wa_buffer.as_mut_ptr(),
            cpu_wa_buffer.len() as u32,
        )?;

        const MCUXCLRESOURCE_CONTEXT_SIZE: usize = 120;
        let mut res_ctx = [0u32; MCUXCLRESOURCE_CONTEXT_SIZE / core::mem::size_of::<u32>()];
        mcux_cl_example_session_init_and_set_resource_ctx(session, res_ctx.as_mut_ptr().cast())?;

        defmt::info!("Initialize private and public key");

        /* Allocate space for and initialize private key handle for an ML-DSA-87 private key */
        let mut priv_key_desc = mcxa_pkc_romapi::McuxClKeyDescriptor::new();
        let priv_key: mcxa_pkc_romapi::McuxClKeyHandle = &raw mut priv_key_desc;
        let private_key_data = [0u32; 4896usize.div_ceil(size_of::<u32>())];

        mcxa_pkc_romapi::mcux_cl_key_init(
            session,
            priv_key,
            mcxa_pkc_romapi::McuxClKeyType::MlDsa87Private,
            private_key_data.as_ptr().cast(),
            size_of_val(&private_key_data) as u32,
        )?;

        let mut pub_key_desc = mcxa_pkc_romapi::McuxClKeyDescriptor::new();
        let pub_key: mcxa_pkc_romapi::McuxClKeyHandle = &raw mut pub_key_desc;
        let public_key_data = [0u32; 2592usize.div_ceil(size_of::<u32>())];

        mcxa_pkc_romapi::mcux_cl_key_init(
            session,
            pub_key,
            mcxa_pkc_romapi::McuxClKeyType::MlDsa87Public,
            public_key_data.as_ptr().cast(),
            size_of_val(&public_key_data) as u32,
        )?;

        defmt::info!("Initialize RNG");

        /* Initialize the RNG context and Initialize the PRNG */
        let mut context = mcxa_pkc_romapi::McuxClRandomDescriptor::new();
        let rng_ctx: mcxa_pkc_romapi::McuxClRandomContext = &raw mut context;

        defmt::info!(
            "mode: {}",
            defmt::Debug2Format(&*mcxa_pkc_romapi::MCUX_CL_RANDOM_MODES_MODE_CTR_DRBG_AES256_DRG3)
        );

        /* Initialize the RNG context */
        mcxa_pkc_romapi::mcux_cl_random_init(
            session,
            rng_ctx,
            mcxa_pkc_romapi::MCUX_CL_RANDOM_MODES_MODE_CTR_DRBG_AES256_DRG3,
        )?;

        /* Initialize the PRNG */
        mcxa_pkc_romapi::mcux_cl_random_nc_init(session)?;
    }

    Ok(())
}

unsafe fn mcux_cl_example_session_init_and_set_resource_ctx(
    session: mcxa_pkc_romapi::McuxClSessionHandle,
    resource_ctx: *mut c_void,
) -> Result<(), mcxa_pkc_romapi::Error> {
    unsafe {
        mcxa_pkc_romapi::mcux_cl_resource_init(resource_ctx, null_mut(), null_mut())?;
        mcxa_pkc_romapi::mcux_cl_session_set_resource(session, resource_ctx)?;
    }
    Ok(())
}
