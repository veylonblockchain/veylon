//! GPU path for QV-RAM v1: the same latency-bound walk as `veylon_pow::ram::hash`, as an OpenCL
//! kernel. The dataset (2 GiB on mainnet) lives in device memory; each work item hashes one
//! nonce. Bit-exactness against the CPU reference is tested. On this build box it runs on PoCL
//! (OpenCL on the CPU) — no GPU hardware was available to measure a real GPU.
use ocl::{flags, Buffer, ProQue};
use veylon_pow::ram::{Dataset, RamParams};
use std::sync::Arc;

pub const KERNEL_SRC: &str = include_str!("qvram.cl");

pub struct GpuMiner {
    pq: ProQue,
    dataset: Buffer<u64>,
    state: Buffer<u64>,
    nstate: u64,
    keys: Buffer<u32>,
    pre: Buffer<u32>,
    found: Buffer<u64>,
    dump: Buffer<u32>,
    p: RamParams,
    pub batch: usize,
    pub device_name: String,
}

fn words32(b: &[u8; 32]) -> Vec<u32> {
    b.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect()
}

impl GpuMiner {
    /// `device_index` among all OpenCL devices of the first platform that has any.
    pub fn new(p: &RamParams, dataset: &Arc<Dataset>, state: &[[u8; 32]], batch: usize, device_index: usize) -> ocl::Result<GpuMiner> {
        let platform = ocl::Platform::default();
        let devs = ocl::Device::list_all(platform)?;
        let dev = *devs.get(device_index).ok_or_else(|| ocl::Error::from("no such OpenCL device"))?;
        let pq = ProQue::builder().platform(platform).device(dev).src(KERNEL_SRC).dims(batch).build()?;
        let ds = Buffer::<u64>::builder().queue(pq.queue().clone()).flags(flags::MEM_READ_ONLY).len(dataset.words().len()).copy_host_slice(dataset.words()).build()?;
        let mut sw: Vec<u64> = state.iter().flat_map(|l| l.chunks(8).map(|c| u64::from_le_bytes(c.try_into().unwrap()))).collect();
        let nstate = state.len() as u64;
        if sw.is_empty() {
            sw.push(0);
        }
        let st = Buffer::<u64>::builder().queue(pq.queue().clone()).flags(flags::MEM_READ_ONLY).len(sw.len()).copy_host_slice(&sw).build()?;
        let (hk, fk) = veylon_pow::ram::hash_keys();
        let kw: Vec<u32> = words32(&hk).into_iter().chain(words32(&fk)).collect();
        let keys = Buffer::<u32>::builder().queue(pq.queue().clone()).len(16).copy_host_slice(&kw).build()?;
        let pre = Buffer::<u32>::builder().queue(pq.queue().clone()).len(8).build()?;
        let found = Buffer::<u64>::builder().queue(pq.queue().clone()).len(16).build()?;
        let dump = Buffer::<u32>::builder().queue(pq.queue().clone()).len(batch * 8).build()?;
        let device_name = dev.name().unwrap_or_default();
        Ok(GpuMiner { pq, dataset: ds, state: st, nstate, keys, pre, found, dump, p: p.clone(), batch, device_name })
    }

    fn run(&mut self, pre: &[u8; 32], start: u64, difficulty: u64, dump: bool) -> ocl::Result<Vec<u64>> {
        self.pre.write(&words32(pre)).enq()?;
        self.found.write(&vec![0u64; 16]).enq()?;
        let t = u128::MAX / difficulty.max(1) as u128;
        let k = self
            .pq
            .kernel_builder("qvram")
            .arg(&self.dataset)
            .arg((self.p.dataset_items() - 1) as u64)
            .arg(&self.state)
            .arg(self.nstate)
            .arg(self.p.state_every)
            .arg(self.p.accesses)
            .arg(&self.pre)
            .arg(&self.keys)
            .arg(start)
            .arg((t >> 64) as u64)
            .arg(t as u64)
            .arg(&self.found)
            .arg(&self.dump)
            .arg(dump as u32)
            .global_work_size(self.batch)
            .build()?;
        unsafe { k.enq()? };
        let mut f = vec![0u64; 16];
        self.found.read(&mut f).enq()?;
        let n = (f[0] as usize).min(15);
        Ok(f[1..1 + n].to_vec())
    }

    /// Hash `batch` nonces from `start`; returns nonces meeting `difficulty`.
    pub fn search(&mut self, pre: &[u8; 32], start: u64, difficulty: u64) -> ocl::Result<Vec<u64>> {
        self.run(pre, start, difficulty, false)
    }

    /// Full 32-byte hashes of `batch` nonces from `start` (for bit-exactness tests).
    pub fn hashes(&mut self, pre: &[u8; 32], start: u64) -> ocl::Result<Vec<[u8; 32]>> {
        self.run(pre, start, u64::MAX, true)?;
        let mut w = vec![0u32; self.batch * 8];
        self.dump.read(&mut w).enq()?;
        Ok(w.chunks(8).map(|c| {
            let mut h = [0u8; 32];
            for (i, x) in c.iter().enumerate() {
                h[i * 4..i * 4 + 4].copy_from_slice(&x.to_le_bytes());
            }
            h
        }).collect())
    }
}

/// Is any OpenCL device present?
pub fn available() -> bool {
    std::panic::catch_unwind(ocl::Platform::list)
        .ok()
        .and_then(|list| {
            list.first()
                .map(|p| ocl::Device::list_all(p).map(|d| !d.is_empty()).unwrap_or(false))
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use veylon_pow::ram::*;

    #[test]
    fn opencl_kernel_matches_cpu_reference() {
        if !available() {
            eprintln!("no OpenCL device; skipping");
            return;
        }
        let p = RamParams { cache_mib: 1, dataset_mib: 4, accesses: 256, ..RamParams::devnet() };
        let c = Arc::new(Cache::new(&[9; 32], &p));
        let d = Arc::new(Dataset::new(&c, &p, 4));
        let state: Vec<[u8; 32]> = (0..777u32).map(|i| blake3::hash(&i.to_le_bytes()).into()).collect();
        let inp = RamInput { src: Arc::new(Source::Full(d.clone())), state: Arc::new(state.clone()) };
        let mut g = GpuMiner::new(&p, &d, &state, 256, 0).unwrap();
        let pre = [3u8; 32];
        let gh = g.hashes(&pre, 1000).unwrap();
        for (i, h) in gh.iter().enumerate() {
            assert_eq!(*h, hash(&p, &inp, &pre, 1000 + i as u64), "nonce {}", 1000 + i);
        }
        // search agrees with meets()
        let found = g.search(&pre, 0, 64).unwrap();
        assert!(!found.is_empty());
        for n in found {
            assert!(veylon_pow::meets(&hash(&p, &inp, &pre, n), 64));
        }
        // empty state view also matches
        let inp0 = RamInput { src: Arc::new(Source::Full(d.clone())), state: Arc::new(vec![]) };
        let mut g0 = GpuMiner::new(&p, &d, &[], 32, 0).unwrap();
        for (i, h) in g0.hashes(&pre, 5).unwrap().iter().enumerate() {
            assert_eq!(*h, hash(&p, &inp0, &pre, 5 + i as u64));
        }
    }
}
