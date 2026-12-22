use super::*;

fn node(id: &str, browser: bool) -> Candidate {
    Candidate { id: id.into(), browser, free: 1 << 20, weight: 1024 }
}

#[test]
fn eight_server_nodes_each_get_one_fragment() {
    let nodes: Vec<Candidate> = (1..=8).map(|i| node(&format!("node-{i}"), false)).collect();
    let placed = place("abc", 1000, &(0..8).collect::<Vec<_>>(), &[], &nodes);
    assert_eq!(placed.len(), 8);
    assert_eq!(placed.iter().map(|p| &p.1).collect::<BTreeSet<_>>().len(), 8, "one fragment per node");
    // any four nodes may vanish: four distinct fragments remain
    for mask in 0u32..256 {
        if mask.count_ones() == 4 {
            let left = placed.iter().filter(|(_, n)| mask & (1 << (n[5..].parse::<u32>().unwrap() - 1)) != 0).count();
            assert_eq!(left, 4);
        }
    }
}

#[test]
fn placement_respects_space_and_the_browser_cap() {
    let mut nodes: Vec<Candidate> = (1..=2).map(|i| node(&format!("node-{i}"), false)).collect();
    nodes.extend((1..=20).map(|i| node(&format!("phone-{i}"), true)));
    let placed = place("abc", 1000, &(0..8).collect::<Vec<_>>(), &[], &nodes);
    assert_eq!(placed.len(), 8);
    assert!(placed.iter().filter(|(_, n)| n.starts_with("phone")).count() <= BROWSER_CAP);
    let full = vec![Candidate { free: 999, ..node("node-1", false) }];
    assert!(place("abc", 1000, &[0], &[], &full).is_empty(), "the owner's disk limit is never crossed");
}

#[test]
fn an_extra_copy_is_dropped_from_the_busiest_node() {
    let held: Vec<(usize, String)> = [(0, "a"), (1, "a"), (0, "b")].iter().map(|(i, n)| (*i, n.to_string())).collect();
    assert_eq!(extra_copy(&held), Some((0, "a".into())));
    assert_eq!(extra_copy(&held[..2]), None);
}

#[test]
fn a_damaged_or_missing_chunk_fails_the_audit() {
    let data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
    let h = chunk_hashes(&data);
    assert_eq!(h.len(), 5);
    assert!(chunk_ok(&h, 2, &data[2048..3072]));
    let mut bad = data[2048..3072].to_vec();
    bad[7] ^= 1;
    assert!(!chunk_ok(&h, 2, &bad));
    assert!(!chunk_ok(&h, 3, &data[2048..3072]), "an old answer does not fit another question");
    assert!(!chunk_ok(&h, 9, b""));
}

#[test]
fn one_wrong_answer_is_outvoted_and_one_answer_is_not_enough() {
    assert_eq!(majority(&[Some(7), Some(7)]), Some(7));
    assert_eq!(majority(&[Some(7), Some(8)]), None);
    assert_eq!(majority(&[Some(7), Some(8), Some(7)]), Some(7));
    assert_eq!(majority(&[Some(7)]), None);
    assert_eq!(majority(&[Some(7), None]), None);
}

#[test]
fn rewards_follow_proven_work_only() {
    let a = Work { audit_kib: 10, serve_kib: 10, repair_kib: 0, fuel_m: 0 };
    let b = Work { audit_kib: 10, serve_kib: 0, repair_kib: 25, fuel_m: 0 };
    assert_eq!(split_reward(1000, &[a.points(), b.points(), 0]), vec![250, 750, 0]);
    assert_eq!(split_reward(1000, &[0, 0]), vec![0, 0]);
}

#[test]
fn erasure_coding_beats_two_copies_at_the_same_space() {
    for p in [0.05, 0.1, 0.2, 0.3] {
        assert!(loss_probability(4, 8, p) < loss_probability(1, 2, p), "p={p}");
    }
    assert!((loss_probability(1, 2, 0.2) - 0.04).abs() < 1e-12);
    assert!((loss_probability(4, 8, 0.2) - 0.010406).abs() < 1e-5);
}

fn run(src: &str, input: i32) -> sandbox::Outcome {
    sandbox::run(&wat::parse_str(src).expect("wat"), input, 2_000_000, 1 << 20)
}

#[test]
fn a_good_task_runs_and_reports_fuel() {
    let o = run(r#"(module (func (export "run") (param i32) (result i32) local.get 0 i32.const 3 i32.mul))"#, 14);
    assert_eq!(o.output, Some(42));
    assert!(o.fuel_used > 0 && o.error.is_none());
}

#[test]
fn hostile_an_endless_loop_runs_out_of_fuel() {
    let o = run(r#"(module (func (export "run") (param i32) (result i32) (loop $l br $l) i32.const 0))"#, 1);
    assert_eq!(o.output, None);
    assert!(o.error.unwrap().contains("fuel"));
    assert!(o.fuel_used <= 2_000_000);
}

#[test]
fn hostile_a_memory_bomb_is_refused() {
    let grow = run(r#"(module (memory 1) (func (export "run") (param i32) (result i32) i32.const 60000 memory.grow))"#, 1);
    assert_eq!(grow.output, Some(-1), "growing past the limit fails inside the sandbox");
    let born_big = run(r#"(module (memory 4000) (func (export "run") (param i32) (result i32) local.get 0))"#, 1);
    assert_eq!(born_big.output, None);
}

#[test]
fn hostile_host_functions_recursion_and_junk_are_refused() {
    let imp = run(r#"(module (import "env" "open_file" (func)) (func (export "run") (param i32) (result i32) local.get 0))"#, 1);
    assert!(imp.error.unwrap().contains("host functions"));
    let deep = run(r#"(module (func $r (export "run") (param i32) (result i32) local.get 0 call $r))"#, 1);
    assert_eq!(deep.output, None);
    let trap = run(r#"(module (func (export "run") (param i32) (result i32) unreachable))"#, 1);
    assert_eq!(trap.output, None);
    let none = run(r#"(module (func (export "other")))"#, 1);
    assert_eq!(none.output, None);
    assert!(sandbox::run(b"not wasm", 1, 1000, 1 << 20).error.is_some());
}

#[test]
fn the_connection_limit_stops_a_node_for_the_rest_of_the_minute() {
    let l = Limits { disk_kb: 64, cpu_mfuel_min: 0, net_kb_min: 64 };
    assert!(l.allows_net(0, 64 * 1024));
    assert!(!l.allows_net(0, 64 * 1024 + 1));
    assert!(!l.allows_net(64 * 1024, 1));
    assert!(!l.allows_net(u64::MAX, 1));
}
