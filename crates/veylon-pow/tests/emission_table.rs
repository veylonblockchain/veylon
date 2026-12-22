//! The mainnet emission schedule, computed with the consensus function `subsidy` itself.
//! Run with `--nocapture` to print the yearly table used in docs/ECONOMICS.md.
use veylon_pow::{subsidy, PowParams};

const UNIT: u64 = 1_000_000_000;
const CAP: u64 = 1_000_000_000 * UNIT;
/// Blocks in a Julian year at the 10 s target.
const YEAR: u64 = 3_155_760;

#[test]
fn mainnet_emission_table() {
    let p = PowParams::mainnet_final();
    assert_eq!(p.target_block_ms, 10_000);
    let mut reserve = CAP;
    let mut h = 0u64;
    let mut mined_prev = 0u64;
    println!("CSV,year,height,reward_per_block_vey,mined_in_year_vey,mined_total_vey,percent_of_cap");
    for year in 1..=20u64 {
        while h < year * YEAR {
            h += 1;
            let s = subsidy(&p, h, reserve);
            reserve -= s;
        }
        let mined = CAP - reserve;
        println!(
            "CSV,{year},{h},{:.6},{:.0},{:.0},{:.3}",
            subsidy(&p, h + 1, reserve) as f64 / UNIT as f64,
            (mined - mined_prev) as f64 / UNIT as f64,
            mined as f64 / UNIT as f64,
            mined as f64 / CAP as f64 * 100.0
        );
        mined_prev = mined;
        assert!(mined < CAP);
    }
    // Smooth decay, 4-year half-life: after 20 years most, but not all, of the cap is out.
    let pct = (CAP - reserve) as f64 / CAP as f64 * 100.0;
    assert!(pct > 95.0 && pct < 97.5, "{pct}");

    // Checkpoints used to compare against the live chain and to find when the reward gets small.
    let mut reserve = CAP;
    let mut mined_at_4794 = 0u64;
    let mut thresholds = vec![10 * UNIT, UNIT, UNIT / 10, UNIT / 100];
    let mut peak = (0u64, 0u64);
    let mut h = 0u64;
    loop {
        h += 1;
        let s = subsidy(&p, h, reserve);
        reserve -= s;
        if s > peak.0 {
            peak = (s, h);
        }
        if h == 4_794 {
            mined_at_4794 = CAP - reserve;
        }
        if h > p.slow_start_blocks {
            if let Some(&t) = thresholds.first() {
                if s < t {
                    println!("BELOW,{},{h},{:.2}", t as f64 / UNIT as f64, h as f64 / YEAR as f64);
                    thresholds.remove(0);
                }
            }
        }
        if thresholds.is_empty() {
            break;
        }
    }
    println!("PEAK,{:.4},{},{:.3}", peak.0 as f64 / UNIT as f64, peak.1, peak.1 as f64 / YEAR as f64);
    println!("MINED_AT_4794,{:.6}", mined_at_4794 as f64 / UNIT as f64);
    println!("NEXT_AFTER_4794,{:.9}", {
        let r = CAP - mined_at_4794;
        subsidy(&p, 4_795, r) as f64 / UNIT as f64
    });
}
