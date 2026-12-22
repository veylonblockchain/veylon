//! A capsule task runs in a WebAssembly interpreter with no imports at all: no files, no network,
//! no clock. Fuel bounds the processor time, a store limiter bounds memory.

use wasmi::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

pub const DEFAULT_FUEL: u64 = 200_000_000;
pub const DEFAULT_MEM: u64 = 16 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub output: Option<i32>,
    pub fuel_used: u64,
    pub error: Option<String>,
}

/// Run the exported `run(i32) -> i32` of a task module under `fuel` and `mem` limits.
pub fn run(wasm: &[u8], input: i32, fuel: u64, mem: u64) -> Outcome {
    let fuel = fuel.min(1_000_000_000);
    let refused = |e: String| Outcome { output: None, fuel_used: 0, error: Some(e) };
    if wasm.len() > crate::MAX_TASK {
        return refused(format!("task is larger than {} bytes", crate::MAX_TASK));
    }
    let mut cfg = Config::default();
    cfg.consume_fuel(true);
    cfg.set_max_recursion_depth(512);
    let engine = Engine::new(&cfg);
    let module = match Module::new(&engine, wasm) {
        Ok(m) => m,
        Err(e) => return refused(format!("not a valid module: {e}")),
    };
    if module.imports().next().is_some() {
        return refused("the task asks for host functions; capsule tasks get none".into());
    }
    let limits = StoreLimitsBuilder::new()
        .memory_size(mem.min(64 * 1024 * 1024) as usize)
        .memories(1)
        .tables(1)
        .table_elements(10_000)
        .instances(1)
        .build();
    let mut store: Store<StoreLimits> = Store::new(&engine, limits);
    store.limiter(|l| l);
    if let Err(e) = store.set_fuel(fuel) {
        return refused(e.to_string());
    }
    let result = Linker::<StoreLimits>::new(&engine)
        .instantiate_and_start(&mut store, &module)
        .and_then(|i| i.get_typed_func::<i32, i32>(&store, "run"))
        .and_then(|f| f.call(&mut store, input));
    let fuel_used = fuel.saturating_sub(store.get_fuel().unwrap_or(0));
    match result {
        Ok(v) => Outcome { output: Some(v), fuel_used, error: None },
        Err(e) => {
            let text = e.to_string();
            let why = if text.contains("fuel") { "stopped: processor limit (fuel) used up".to_string() } else { format!("stopped: {text}") };
            Outcome { output: None, fuel_used, error: Some(why) }
        }
    }
}
