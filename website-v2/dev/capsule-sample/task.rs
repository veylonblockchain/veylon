//! Sample capsule task for the Veylon developer testnet: count the primes up to n.
//! Build: rustc --edition 2021 --target wasm32-unknown-unknown --crate-type cdylib -C opt-level=s -C panic=abort -C strip=symbols task.rs
#![no_std]

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[no_mangle]
pub extern "C" fn run(n: i32) -> i32 {
    let mut count = 0;
    let mut k = 2;
    while k <= n {
        let mut d = 2;
        let mut prime = 1;
        while d * d <= k {
            if k % d == 0 {
                prime = 0;
                break;
            }
            d += 1;
        }
        count += prime;
        k += 1;
    }
    count
}
